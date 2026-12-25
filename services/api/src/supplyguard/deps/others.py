"""Dart (pubspec.lock), Elixir (mix.lock) and Swift (Package.resolved)."""

import json
import re
from typing import Any

import yaml

from supplyguard.deps.model import LockfileError, LockGraph, Package
from supplyguard.intel import semver

ROOT = "."
# Every value stays text, so a version like 1.10 is not read as a number.
_Loader = getattr(yaml, "CBaseLoader", yaml.BaseLoader)
_PUB_HOSTS = ("https://pub.dev", "https://pub.dartlang.org")


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _start(path: str, tool: str, ecosystem: str, name: str = "") -> LockGraph:
    graph = LockGraph(path, tool, ecosystem=ecosystem)
    graph.add(Package(ROOT, name, "0.0.0", local=True, root=True, first_party=True))
    return graph


def parse_pubspec_lock(text: str, path: str) -> LockGraph:
    """Lists every package, but not what brings a transitive one in."""
    try:
        data = yaml.load(text, Loader=_Loader)  # noqa: S506 - builds only text, lists, dicts
    except (yaml.YAMLError, RecursionError) as exc:
        raise LockfileError(f"{path} is not valid YAML") from exc
    packages = _dict(data).get("packages")
    if not isinstance(packages, dict) and "sdks" not in _dict(data):
        raise LockfileError(f"{path} is not a Dart lockfile")
    graph = _start(path, "pub", "pub")
    for name, entry in _dict(packages).items():
        entry = _dict(entry)
        version, source = entry.get("version"), entry.get("source")
        if not isinstance(version, str):
            raise LockfileError(f"{path} has a package without a version")
        description = _dict(entry.get("description"))
        public = source == "hosted" and str(description.get("url")).rstrip("/") in _PUB_HOSTS
        checksum = description.get("sha256")
        package = graph.add(
            Package(
                name,
                name,
                version,
                local=not public or semver.parse(version) is None,
                first_party=source == "path",
                integrity=f"sha256:{checksum}" if public and checksum else None,
            )
        )
        relation = str(entry.get("dependency"))
        kind = {"direct main": "prod", "direct overridden": "prod", "direct dev": "dev"}
        graph.link(ROOT, package.key, kind.get(relation, "indirect"), None)
    return graph


_MIX_ENTRY = re.compile(r'^\s*"([^"]+)":\s*\{:(\w+),\s*(.*)$')
_MIX_HEX = re.compile(r':"?([\w.-]+)"?,\s*"([^"]+)"')
_MIX_CHILD = re.compile(r'\{:(\w+),\s*"([^"]*)",\s*\[([^\]]*)\]\}')
_MIX_REPO = re.compile(r'\],\s*"([^"]+)"(?:,\s*"[^"]*")?\s*\},?\s*$')
_MIX_WANTED = re.compile(r"\{\s*:(\w+)\s*,([^{}]*)\}")
_MIX_ONLY = re.compile(r"\bonly:\s*(\[[^\]]*\]|:\w+)")


def parse_mix_lock(text: str, path: str, mix_files: list[str]) -> LockGraph:
    """`mix_files`: text of the project's mix.exs files. They are programs, so they are
    only searched for {:name, …} entries of packages that the lockfile lists."""
    body = [line for line in text.splitlines() if line.strip()]
    if not body or not body[0].lstrip().startswith("%{"):
        raise LockfileError(f"{path} is not an Elixir lockfile")
    graph = _start(path, "mix", "hex")
    children: list[tuple[str, str, str, str]] = []
    keys: dict[str, str] = {}
    lines = text.replace("%{", "", 1).splitlines()
    for line in lines:
        if line.strip() in ("", "}"):
            continue
        m = _MIX_ENTRY.match(line)
        if m is None:
            raise LockfileError(f"{path} has a line that could not be read")
        app, source, rest = m.groups()
        hexed = _MIX_HEX.match(rest) if source == "hex" else None
        if source == "hex" and hexed is None:
            raise LockfileError(f"{path} has a package without a version")
        if hexed is None:  # git or path
            package = graph.add(Package(app, app, "0.0.0", local=True))
        else:
            name, version = hexed.groups()
            repo = _MIX_REPO.search(rest)
            public = repo is None or repo.group(1) == "hexpm"
            local = not public or semver.parse(version) is None
            package = graph.add(Package(app, name, version, local=local))
            for child, spec, options in _MIX_CHILD.findall(rest):
                kind = "optional" if "optional: true" in options else "prod"
                children.append((app, child, spec, kind))
        keys[app] = package.key
    reached: set[str] = set()
    for parent, child, spec, kind in children:
        if child in keys:
            graph.link(parent, child, kind, spec)
            if kind != "optional":
                reached.add(child)
        elif kind != "optional":
            graph.unresolved.append(f"{parent} -> {child}@{spec}")
    direct: dict[str, bool] = {}
    for mix in mix_files:
        code = "\n".join(line.split(" #")[0] for line in mix.splitlines())
        code = "\n".join(line for line in code.splitlines() if not line.lstrip().startswith("#"))
        for app, options in _MIX_WANTED.findall(code):
            if app in keys:
                only = _MIX_ONLY.search(options)
                names = set(re.findall(r":(\w+)", only.group(1))) if only else set()
                dev = bool(names) and names <= {"dev", "test", "docs", "ci"}
                direct[app] = direct.get(app, True) and dev
    for app in keys:
        if app in direct:
            graph.link(ROOT, app, "dev" if direct[app] else "prod", None)
        elif app not in reached:
            graph.link(ROOT, app, "indirect", None)
    return graph


_SWIFT_URL = re.compile(r"""\burl:\s*"([^"]+)\"""")


def swift_name(location: str) -> str | None:
    """https://github.com/apple/swift-nio.git -> github.com/apple/swift-nio, as OSV writes it."""
    m = re.fullmatch(
        r"(?:(?:https?|ssh|git)://)?(?:[\w.-]+@)?([\w.-]+\.[a-z]+)(?::\d+)?[/:]([\w./~-]+)",
        location.strip(),
        re.IGNORECASE,
    )
    if m is None:
        return None
    return f"{m.group(1)}/{m.group(2).strip('/').removesuffix('.git')}".lower()


def parse_package_resolved(text: str, path: str, package_swift: str | None) -> LockGraph:
    try:
        data = _dict(json.loads(text))
    except (ValueError, RecursionError) as exc:
        raise LockfileError(f"{path} is not valid JSON") from exc
    pins = data.get("pins") or _dict(data.get("object")).get("pins")
    if not isinstance(pins, list):
        if "version" not in data:
            raise LockfileError(f"{path} is not a Swift lockfile")
        pins = []
    graph = _start(path, "swiftpm", "swift")
    direct = {swift_name(u) for u in _SWIFT_URL.findall(package_swift or "")}
    for pin in map(_dict, pins):
        location = pin.get("location") or pin.get("repositoryURL")
        label = pin.get("identity") or pin.get("package")
        if not isinstance(location or label, str):
            raise LockfileError(f"{path} has a package without a name")
        state = _dict(pin.get("state"))
        version = state.get("version")
        name = swift_name(str(location))
        # Pinned to a branch or commit, or not from a Git host: no version to look up.
        known = isinstance(version, str) and semver.parse(version) is not None and name is not None
        shown = version or str(state.get("revision") or "unknown")[:12]
        package = graph.add(Package(name or str(label), name or str(label), shown, local=not known))
        graph.link(ROOT, package.key, "prod" if name in direct else "indirect", None)
    return graph
