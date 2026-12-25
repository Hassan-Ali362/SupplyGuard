"""Checks of Dockerfiles, Compose files and exported images.

Everything is read as text or data: nothing is built, pulled or run. Values that look like
secrets are never put into a finding, only the name of the variable."""

import json
import re
import shlex
import tarfile
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml
from packaging.utils import canonicalize_name
from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from supplyguard.ingestion import IngestionError
from supplyguard.ingestion.manifests import DetectedManifest
from supplyguard.intel import advisories
from supplyguard.intel.distro import end_of_life
from supplyguard.intel.osv import OsvClient, OsvUnavailable, osv_ecosystem
from supplyguard.intel.semver import scheme_for
from supplyguard.logging import log
from supplyguard.models import (
    ContainerFinding,
    Dependency,
    Finding,
    SbomComponent,
    Scan,
    ScanEvent,
)
from supplyguard.scanning.analysis import load_advisories, match_package
from supplyguard.security.ratelimit import get_redis

_MAX_FILE = 1024 * 1024
_MAX_FINDINGS = 2000
LEVELS = ("high", "medium", "low")
IMAGE_PATH = "(image)"

# id: (severity, title, why, what to do)
RULES: dict[str, tuple[str, str, str, str]] = {
    "base-image-eol": (
        "high",
        "Base image is no longer supported",
        "The release this image is based on no longer gets security fixes.",
        "Move to a supported release and test the image again.",
    ),
    "base-image-floating": (
        "medium",
        "Base image version is not fixed",
        "Without a tag, or with 'latest', each build can use a different image.",
        "Name a specific version, or pin the image by digest.",
    ),
    "runs-as-root": (
        "medium",
        "Container runs as root",
        "No other user is set. Unless the start command switches to one, a flaw in the "
        "application has root rights in the container.",
        "Create a user without privileges and select it with USER in the last stage.",
    ),
    "secret-in-image": (
        "high",
        "Possible secret in a build variable",
        "ENV and ARG values stay readable in the image or its history.",
        "Pass secrets at run time or with a build secret mount, and replace this one.",
    ),
    "download-to-shell": (
        "medium",
        "Downloaded script is run directly",
        "Whoever controls that address, or the connection to it, controls the build.",
        "Download a fixed version, check its checksum, then run it.",
    ),
    "tls-check-off": (
        "medium",
        "Certificate check is turned off",
        "The download can be replaced on the way without anyone noticing.",
        "Remove the option and fix the certificate problem instead.",
    ),
    "remote-add": (
        "low",
        "ADD fetches a remote file",
        "The content is not verified and can change between builds.",
        "Use ADD with --checksum, or download the file and verify it.",
    ),
    "world-writable": (
        "low",
        "Files are made writable for everyone",
        "Any process in the container can change these files.",
        "Give only the user that needs them access.",
    ),
    "privileged": (
        "high",
        "Service runs privileged",
        "A privileged container has nearly full control of the host.",
        "Remove 'privileged' and add only the capabilities that are needed.",
    ),
    "docker-socket": (
        "high",
        "Docker socket is mounted",
        "Whoever controls this service can control Docker, and with it the host.",
        "Remove the mount, or put a proxy that filters requests in between.",
    ),
    "host-namespace": (
        "medium",
        "Service shares a host namespace",
        "Sharing the host's network, processes or IPC weakens the isolation of the container.",
        "Use Docker networks and publish only the ports that are needed.",
    ),
    "strong-capability": (
        "medium",
        "Service gets a powerful capability",
        "This capability can be enough to break out of the container.",
        "Drop it, or use a narrower one.",
    ),
    "secret-in-compose": (
        "medium",
        "Possible secret in a Compose file",
        "The value is readable by everyone who can read the file.",
        "Read it from an .env file that is not committed, or use Compose secrets.",
    ),
}
_SECRET_NAME = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)"
    r"(?:$|_(?:KEY|VALUE))",
    re.I,
)
_STRONG = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_ADMIN"}


@dataclass(frozen=True)
class Hit:
    rule_id: str
    path: str
    line: int
    detail: str = ""


def _hides_value(name: str, value: str) -> bool:
    """A literal value under a secret-sounding name. References and blanks are fine, and so
    are paths, which is how *_FILE style settings and mounted secrets look."""
    value = value.strip().strip("\"'")
    return bool(_SECRET_NAME.search(name) and value and "$" not in value and value[0] != "/")


# -- Image references ----------------------------------------------------------------------


@dataclass(frozen=True)
class ImageRef:
    name: str  # without registry defaults: "python", "ghcr.io/acme/app"
    tag: str | None
    digest: str | None


def parse_image(text: str) -> ImageRef:
    rest, _, digest = text.partition("@")
    head, _, last = rest.rpartition("/")
    base, _, tag = last.partition(":")
    name = f"{head}/{base}" if head else base
    for prefix in ("docker.io/", "index.docker.io/", "library/"):
        name = name.removeprefix(prefix)
    return ImageRef(name, tag or None, digest or None)


def _judge_image(text: str, path: str, line: int) -> tuple[dict[str, Any], list[Hit]]:
    ref = parse_image(text)
    hits = []
    ended = end_of_life(ref.name, ref.tag) if ref.tag else None
    # Images such as python:3.12-buster also name the distribution they are built on.
    if ended is None and ref.tag:
        for word in ref.tag.split("-")[1:]:
            family = "alpine" if word.startswith("alpine") else "debian"
            found = end_of_life(family, word.removeprefix("alpine"))
            if found and not word.isdigit():
                ended = (f"{family} {found[0]}", found[1])
    if ended:
        hits.append(Hit("base-image-eol", path, line, f"{text}: support ended {ended[1]}"))
    if ref.digest is None and ref.tag in (None, "latest"):
        hits.append(Hit("base-image-floating", path, line, text))
    info = {
        "image": text[:300],
        "path": path,
        "line": line,
        "pinned": ref.digest is not None,
        "ended": ended[1].isoformat() if ended else None,
    }
    return info, hits


# -- Dockerfile ------------------------------------------------------------------------------


def _instructions(text: str) -> Iterator[tuple[int, str, str]]:
    """(line, KEYWORD, arguments); joins continued lines and skips here-documents."""
    lines = text.splitlines()
    escape = "\\"
    if lines and (m := re.match(r"#\s*escape\s*=\s*(\S)", lines[0], re.I)):
        escape = m.group(1)
    i = 0
    while i < len(lines):
        start, joined = i + 1, ""
        while i < len(lines):
            line = lines[i].strip()
            i += 1
            if line.startswith("#") or (not line and joined):
                continue
            if line.endswith(escape):
                joined += line[:-1] + " "
                continue
            joined += line
            break
        keyword, _, args = joined.strip().partition(" ")
        if not keyword:
            continue
        for _dash, _quote, word in re.findall(r"<<(-?)([\"']?)([A-Za-z_]\w*)\2", args):
            body = []
            while i < len(lines) and lines[i].strip() != word:
                body.append(lines[i])
                i += 1
            i += 1
            args += "\n" + "\n".join(body)
        yield start, keyword.upper(), args.strip()


def _variables(args: str) -> list[tuple[str, str]]:
    """NAME=value pairs of ENV and ARG, including the old "ENV NAME value"."""
    if "=" not in args.split(" ", 1)[0]:
        name, _, value = args.partition(" ")
        return [(name, value)]
    try:
        words = shlex.split(args)
    except ValueError:
        words = args.split()
    return [(n, v) for n, eq, v in (w.partition("=") for w in words) if eq]


def _fill(text: str, defaults: dict[str, str]) -> str | None:
    """Replace build arguments by their defaults; None if one has none."""
    missing = False

    def value(m: re.Match[str]) -> str:
        nonlocal missing
        name = m.group(1) or m.group(3)
        found = defaults.get(name) or m.group(2)
        missing = missing or not found
        return found or ""

    done = re.sub(r"\$\{(\w+)(?::?-([^}]*))?\}|\$(\w+)", value, text)
    return None if missing or "$" in done else done


def check_dockerfile(text: str, path: str) -> tuple[list[dict[str, Any]], list[Hit]]:
    images: list[dict[str, Any]] = []
    hits: list[Hit] = []
    defaults: dict[str, str] = {}
    stages: set[str] = set()
    users: dict[str, str | None] = {}  # stage name -> the user it ends with
    user: str | None = None
    last_from, current = 0, ""
    for line, keyword, args in _instructions(text):
        if keyword == "FROM":
            words = [w for w in args.split() if not w.startswith("--")]
            if not words:
                continue
            last_from, source = line, words[0]
            image = _fill(source, defaults)
            user = users.get(source.lower())  # a stage built on another one keeps its user
            current = words[2].lower() if len(words) > 2 and words[1].upper() == "AS" else ""
            if image and image.lower() not in stages and image != "scratch":
                info, found = _judge_image(image, path, line)
                images.append(info)
                hits += found
            if current:
                stages.add(current)
                users[current] = user
        elif keyword == "USER":
            user = args.split()[0] if args else None
            if current:
                users[current] = user
        elif keyword in ("ENV", "ARG"):
            for name, value in _variables(args):
                if keyword == "ARG" and not last_from:
                    defaults[name] = value.strip("\"'")
                if _hides_value(name, value):
                    hits.append(Hit("secret-in-image", path, line, name))
        elif keyword == "ADD" and re.search(r"(?:^|\s|\")https?://", args):
            if "--checksum=" not in args:
                hits.append(Hit("remote-add", path, line))
        elif keyword == "RUN":
            if re.search(
                r"\b(?:curl|wget)\b[^\n;&]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|da)?sh\b", args
            ):
                hits.append(Hit("download-to-shell", path, line))
            if re.search(
                r"\bcurl\b[^\n;&|]*\s(?:-[a-zA-Z]*k[a-zA-Z]*|--insecure)(?=\s|$)"
                r"|\bwget\b[^\n;&|]*--no-check-certificate",
                args,
            ):
                hits.append(Hit("tls-check-off", path, line))
            if re.search(r"\bchmod\s+(?:-\w+\s+)*(?:0?777|a\+rwx)\b", args):
                hits.append(Hit("world-writable", path, line))
    if last_from and (user is None or user.split(":")[0] in ("root", "0")):
        hits.append(Hit("runs-as-root", path, last_from, "" if user is None else f"USER {user}"))
    return images, hits


# -- Compose -----------------------------------------------------------------------------------


def _mapping(node: yaml.Node | None, depth: int = 0) -> dict[str, yaml.Node]:
    """Keys of a mapping, with one level of "<<" merges. Works on nodes, which keep line
    numbers and never copy an alias, so nested aliases cannot grow."""
    if not isinstance(node, yaml.MappingNode):
        return {}
    own: dict[str, yaml.Node] = {}
    merged: dict[str, yaml.Node] = {}
    for key, value in node.value:
        if key.value == "<<" and depth < 3:
            for part in value.value if isinstance(value, yaml.SequenceNode) else [value]:
                merged |= _mapping(part, depth + 1)
        elif isinstance(key.value, str):
            own[key.value] = value
    return merged | own


def _items(node: yaml.Node | None) -> list[yaml.Node]:
    return node.value if isinstance(node, yaml.SequenceNode) else []


def _scalar(node: yaml.Node | None) -> str:
    return node.value if isinstance(node, yaml.ScalarNode) else ""


def check_compose(text: str, path: str) -> tuple[list[dict[str, Any]], list[Hit]]:
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    images: list[dict[str, Any]] = []
    hits: list[Hit] = []

    def hit(rule: str, node: yaml.Node, detail: str) -> None:
        hits.append(Hit(rule, path, node.start_mark.line + 1, detail))

    for name, node in _mapping(_mapping(root).get("services")).items():
        service = _mapping(node)
        image = service.get("image")
        # With "build" the image name is what gets built, not where it comes from.
        if image is not None and "build" not in service:
            reference = _fill(_scalar(image), {})
            if reference:
                info, found = _judge_image(reference, path, image.start_mark.line + 1)
                images.append(info)
                hits += found
        flag = service.get("privileged")
        if flag is not None and _scalar(flag).lower() == "true":
            hit("privileged", flag, f"service {name}")
        for volume in _items(service.get("volumes")):
            source = _scalar(volume).split(":")[0] or _scalar(_mapping(volume).get("source"))
            if source.rstrip("/").endswith("docker.sock"):
                hit("docker-socket", volume, f"service {name}")
        for key in ("network_mode", "pid", "ipc"):
            if _scalar(service.get(key)) == "host":
                hit("host-namespace", service[key], f"service {name}: {key}")
        for capability in _items(service.get("cap_add")):
            if (cap := _scalar(capability).upper().removeprefix("CAP_")) in _STRONG:
                hit("strong-capability", capability, f"service {name}: {cap}")
        environment = service.get("environment")
        pairs = [(k, _scalar(v), v) for k, v in _mapping(environment).items()]
        for entry in _items(environment):
            key, _, value = _scalar(entry).partition("=")
            pairs.append((key, value, entry))
        for key, value, where in pairs:
            if _hides_value(key, value):
                hit("secret-in-compose", where, f"service {name}: {key}")
    return images, hits


# -- Stage for repositories ----------------------------------------------------------------------


def _event(db: Session, scan: Scan, stage: str, message: str, level: str = "info", **data: Any):
    db.add(ScanEvent(scan_id=scan.id, stage=stage, level=level, message=message, data=data))


def _store(
    db: Session, scan: Scan, hits: list[Hit], images: list[dict[str, Any]], **extra: Any
) -> None:
    hits = list(dict.fromkeys(hits))
    rows = []
    for h in hits[:_MAX_FINDINGS]:
        severity, title, message, remediation = RULES[h.rule_id]
        rows.append(
            {
                "organization_id": scan.organization_id,
                "scan_id": scan.id,
                "rule_id": h.rule_id,
                "title": title,
                "message": (f"{message} ({h.detail})" if h.detail else message)
                .replace("\x00", "")
                .strip()[:1000],
                "remediation": remediation,
                "severity": severity,
                "path": h.path[:1024],
                "line": h.line,
            }
        )
    if rows:
        db.execute(insert(ContainerFinding), rows)
    levels = Counter(r["severity"] for r in rows)
    scan.summary = {
        **(scan.summary or {}),
        "containers": {
            "status": "incomplete" if extra.get("unreadable") else "complete",
            "findings": len(hits),
            "by_severity": {s: levels[s] for s in LEVELS},
            "base_images": images[:100],
            **extra,
        },
    }


def scan_container_files(
    db: Session, scan: Scan, source_root: Path, manifests: list[DetectedManifest]
) -> bool:
    images: list[dict[str, Any]] = []
    hits: list[Hit] = []
    unreadable: list[str] = []
    files = [m for m in manifests if m.kind == "container"]
    for m in files:
        try:
            file = source_root / m.path
            if file.is_symlink() or m.size_bytes > _MAX_FILE:
                raise ValueError("not a regular file, or too large")
            text = file.read_text("utf-8", errors="replace")
            found = (check_compose if m.tool == "compose" else check_dockerfile)(text, m.path)
        except (OSError, ValueError, yaml.YAMLError, RecursionError):
            unreadable.append(m.path)
            continue
        images += found[0]
        hits += found[1]
    _store(db, scan, hits, images, files=len(files), unreadable=unreadable[:50])
    _event(
        db,
        scan,
        "containers",
        f"{len(files)} container files checked: {len(hits)} risky settings"
        if files
        else "No Dockerfile or Compose file",
        findings=len(hits),
    )
    if unreadable:
        _event(
            db,
            scan,
            "containers",
            f"{len(unreadable)} container files could not be read",
            level="warn",
            files=unreadable[:50],
        )
    return not unreadable


# -- Exported images -------------------------------------------------------------------------


def _not_an_image(why: str) -> IngestionError:
    return IngestionError(
        "not_an_image", f"This is not an image exported with `docker save` ({why})"
    )


def read_image_config(archive: Path) -> dict[str, Any]:
    """The image's own settings from a `docker save` archive. Nothing is extracted."""

    def load(tar: tarfile.TarFile, wanted: str, limit: int) -> Any:
        for count, member in enumerate(tar):
            if count > 20_000:
                raise _not_an_image("too many entries")
            if member.name.removeprefix("./") == wanted:
                if not member.isreg() or member.size > limit:
                    raise _not_an_image(f"unusable {wanted[:80]}")
                handle = tar.extractfile(member)
                return json.loads(handle.read(limit)) if handle else None
        raise _not_an_image(f"no {wanted[:80]}")

    try:
        with tarfile.open(archive, "r:") as tar:
            manifest = load(tar, "manifest.json", _MAX_FILE)
        if not isinstance(manifest, list) or not manifest:
            raise _not_an_image("unusable manifest.json")
        if len(manifest) > 1:
            raise _not_an_image("it holds several images; export one at a time")
        with tarfile.open(archive, "r:") as tar:
            config = load(tar, str(manifest[0]["Config"]), 5 * _MAX_FILE)
    except (tarfile.TarError, OSError, ValueError, KeyError, TypeError, EOFError) as exc:
        raise _not_an_image("damaged or another format") from exc
    if not isinstance(config, dict):
        raise _not_an_image("unusable settings")
    settings = config.get("config")
    settings = settings if isinstance(settings, dict) else {}
    tags = manifest[0].get("RepoTags")
    return {
        "tag": str(tags[0])[:300] if isinstance(tags, list) and tags else None,
        "created": str(config.get("created") or "")[:40] or None,
        "platform": "/".join(str(config[k])[:20] for k in ("os", "architecture") if config.get(k)),
        "user": str(settings.get("User") or "")[:100],
        "env": [str(e) for e in settings.get("Env") or []][:500],
    }


def check_image_settings(db: Session, scan: Scan, archive: Path) -> None:
    config = read_image_config(archive)
    hits = []
    if config["user"].split(":")[0] in ("", "root", "0"):
        hits.append(Hit("runs-as-root", IMAGE_PATH, 0))
    for entry in config["env"]:
        name, _, value = entry.partition("=")
        if _hides_value(name, value):
            hits.append(Hit("secret-in-image", IMAGE_PATH, 0, name))
    system = db.scalar(
        select(SbomComponent)
        .where(SbomComponent.scan_id == scan.id, SbomComponent.kind == "operating-system")
        .limit(1)
    )
    ended = end_of_life(system.name, system.version) if system and system.version else None
    if ended:
        hits.append(
            Hit(
                "base-image-eol",
                IMAGE_PATH,
                0,
                f"{system.name} {system.version}: support ended {ended[1]}",
            )
        )
    details = {k: config[k] for k in ("tag", "created", "platform")}
    details["system"] = f"{system.name} {system.version or ''}".strip() if system else None
    details["runs_as"] = config["user"] or "root"
    _store(db, scan, hits, [], image=details)
    _event(db, scan, "containers", f"Image settings checked: {len(hits)} risky settings")


_TYPES = {
    "npm": "npm",
    "pypi": "pypi",
    "golang": "go",
    "cargo": "cargo",
    "nuget": "nuget",
    "gem": "rubygems",
    "composer": "packagist",
}


@dataclass
class ImagePackage:
    key: tuple[str, str, str]  # (ecosystem, name, version) as advisories name it
    installed: set[str]  # what is installed, e.g. several packages built from one source
    purl: str
    locations: list[str]


def _go_release(version: str) -> str:
    """The Go toolchain's own notation as the semver OSV uses: go1.26rc1 -> 1.26.0-rc.1."""
    m = re.match(r"go(\d+\.\d+)(\.\d+)?(?:(rc|beta)(\d+))?(?![\w.])", version)
    if not m:
        return version
    return m.group(1) + (m.group(2) or ".0") + (f"-{m.group(3)}.{m.group(4)}" if m.group(3) else "")


def image_packages(
    components: list[SbomComponent],
) -> tuple[dict[tuple[str, str, str], ImagePackage], Counter[str]]:
    """Packages that can be looked up, and how many cannot, by type.

    Distributions publish advisories per source package, so openssl stands for libssl3."""
    found: dict[tuple[str, str, str], ImagePackage] = {}
    skipped: Counter[str] = Counter()
    for c in components:
        if not c.purl or not c.version:
            if c.kind == "library":
                skipped["other"] += 1
            continue
        kind = c.package_type or "other"
        query = dict(
            part.split("=", 1) for part in c.purl.partition("?")[2].split("&") if "=" in part
        )
        query = {k: unquote(v) for k, v in query.items()}
        name, version = c.name, c.version
        if kind in _TYPES:
            ecosystem = _TYPES[kind]
            if ecosystem == "pypi":
                name = canonicalize_name(name)
            if ecosystem == "go" and name == "stdlib":
                version = _go_release(version)
        else:
            family, _, release = query.get("distro", "").partition("-")
            parts = release.split(".")
            if family == "debian" and parts[0].isdigit():
                ecosystem = f"debian:{parts[0]}"
            elif family in ("alpine", "ubuntu") and len(parts) >= 2:
                ecosystem = f"{family}:{parts[0]}.{parts[1]}"
            else:
                skipped[kind] += 1
                continue
            if source := query.get("upstream"):
                name, _, source_version = source.partition("@")
                version = source_version or version
            name = name.rpartition("/")[2]
        # OSV answers a version it cannot read with every advisory of the package.
        readable = scheme_for(osv_ecosystem(ecosystem)).parse(version) is not None
        if len(name) > 200 or len(version) > 100 or not readable:
            skipped[kind] += 1
            continue
        key = (ecosystem, name, version)
        entry = found.setdefault(key, ImagePackage(key, set(), c.purl, []))
        entry.installed.add(c.name.rpartition("/")[2] if ":" in ecosystem else c.name)
        entry.locations += [x for x in c.locations if x not in entry.locations][:5]
    return found, skipped


def _remedy(package: ImagePackage, fixed: list[str], malicious: bool) -> dict[str, Any]:
    ecosystem, name, version = package.key
    notes = [
        "Presence of this package in the image does not show that the vulnerable code is "
        "reachable or exploitable."
    ]
    if malicious:
        summary = f"Remove {name}@{version}: it is listed as a malicious package."
        steps = ["Treat systems that ran this image as potentially compromised."]
        return {"action": "remove", "summary": summary, "steps": steps, "notes": notes}
    if not fixed:
        return {
            "action": "no_fix",
            "summary": f"No fixed version of {name} is published for this advisory.",
            "steps": ["Remove the package if the application does not need it, or keep watching."],
            "notes": notes,
        }
    step = (
        "Rebuild the image on a current base image and let it install package updates."
        if ":" in ecosystem
        else "Update it where the image's build installs it, then rebuild the image."
    )
    return {
        "action": "upgrade",
        "target_version": fixed[0],
        "summary": f"Upgrade {name} from {version} to {fixed[0]} or later.",
        "steps": [step],
        "notes": notes,
    }


def analyse_image_packages(db: Session, scan: Scan) -> bool:
    """Match the image's packages against OSV.dev. Returns False if that is incomplete."""
    components = list(db.scalars(select(SbomComponent).where(SbomComponent.scan_id == scan.id)))
    packages, skipped = image_packages(components)
    if skipped:
        listed = ", ".join(f"{n} {t}" for t, n in skipped.most_common(8))
        _event(
            db,
            scan,
            "vulnerabilities",
            f"Not checked, because their type, release or version is not supported: {listed}",
            level="warn",
        )
    ids: dict[tuple[str, str, str], Any] = {}
    for key, package in packages.items():
        dep = Dependency(
            scan_id=scan.id,
            ecosystem=key[0],
            name=key[1],
            version=key[2],
            purl=package.purl[:512],
            sources=package.locations[:20],
        )
        db.add(dep)
        ids[key] = dep
    db.flush()
    scan.summary = {
        **(scan.summary or {}),
        "dependencies": {
            "total": len(packages),
            "direct": 0,
            "transitive": 0,
            "dev_only": 0,
            "local": 0,
            "projects": 0,
            "lockfiles": [],
            "manifests_not_analysed": [],
            "unpinned": 0,
            "not_checked": dict(skipped),
            "complete": True,  # the list itself; not_checked says what was not looked up
        },
    }
    db.commit()
    base = {"source": "osv.dev", "packages_checked": len(packages)}
    try:
        with OsvClient(cache=get_redis()) as client:
            hits = client.query(packages)
            wanted = {v["id"]: v.get("modified", "") for vs in hits.values() for v in vs}
            records = load_advisories(db, client, wanted)
    except OsvUnavailable as exc:
        log.warning("osv.unavailable", scan_id=str(scan.id), error=str(exc))
        db.rollback()
        scan.summary = {
            **scan.summary,
            "vulnerabilities": base | {"status": "unavailable", "packages_checked": 0},
        }
        _event(
            db,
            scan,
            "vulnerabilities",
            "The vulnerability database (OSV.dev) could not be reached, so nothing is known.",
            level="error",
        )
        return False

    counts = dict.fromkeys(advisories.SEVERITIES, 0)
    missing: set[str] = set()
    notices: list[dict[str, str | None]] = []
    vulnerable: set[tuple[str, str, str]] = set()
    malicious = fixable = withdrawn = 0
    for key, vulns in hits.items():
        package, dep = packages[key], db.merge(ids[key], load=True)
        result = match_package(key, vulns, records)
        notices += result.notices
        missing |= result.missing
        withdrawn += result.withdrawn
        for advisory, vuln, check, twins in result.matches:
            db.add(
                Finding(
                    organization_id=scan.organization_id,
                    scan_id=scan.id,
                    dependency_id=dep.id,
                    advisory_id=advisory.id,
                    kind="malicious" if advisory.is_malicious else "vulnerability",
                    severity=advisory.severity,
                    fixed_versions=check.fixed[:20],
                    affected_ranges=check.ranges[:20],
                    example_path=[f"{key[1]}@{key[2]}"],
                    path_count=1,
                    evidence={
                        "source": "osv.dev",
                        "osv_modified": vuln.get("modified"),
                        "also_reported_as": twins,
                        "range_check": {
                            True: "confirmed",
                            False: "not_confirmed",
                            None: "not_evaluable",
                        }[check.confirmed],
                        "paths": [],
                        "paths_truncated": False,
                        "is_direct": False,
                        "dev_only": False,
                        "depth": None,
                        "lockfiles": [],
                        "installed": sorted(package.installed)[:50],
                        "locations": package.locations[:20],
                    },
                    remediation=_remedy(package, check.fixed, advisory.is_malicious),
                )
            )
            counts[advisory.severity] += 1
            malicious += advisory.is_malicious
            fixable += bool(check.fixed)
            vulnerable.add(key)
    total = sum(counts.values())
    scan.summary = {
        **scan.summary,
        "vulnerabilities": base
        | {
            "status": "incomplete" if missing else "complete",
            "checked_at": scan.started_at.isoformat() if scan.started_at else None,
            "findings": total,
            "by_severity": counts,
            "vulnerable_packages": len(vulnerable),
            "fixable": fixable,
            "malicious": malicious,
            "withdrawn_skipped": withdrawn,
            "notices": sorted(notices, key=lambda n: (n["package"] or "", n["id"] or ""))[:200],
            "advisories_missing": sorted(missing)[:50],
        },
    }
    _event(
        db,
        scan,
        "vulnerabilities",
        f"Checked {len(packages)} packages against OSV.dev: {total} findings, {fixable} with a fix",
        findings=total,
        packages=len(packages),
    )
    return not missing and not skipped
