"""Dependency and vulnerability stages of the scan pipeline.

Lockfiles are read as data only; nothing is installed or executed. A package.json
without a lockfile is reported, not analysed: guessing the installed versions from
ranges would produce findings for versions that may not be installed.
"""

import json
import posixpath
import re
import time
import tomllib
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import insert, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from supplyguard.config import get_settings
from supplyguard.deps.bun import parse_bun_lock
from supplyguard.deps.bundler import parse_gemfile_lock
from supplyguard.deps.cargo import crate_name, declared_kinds, parse_cargo_lock
from supplyguard.deps.composer import parse_composer_lock, required
from supplyguard.deps.golang import parse_go_mod
from supplyguard.deps.graph import Ident, ScanGraph, merge
from supplyguard.deps.maven import MavenResolver, parse_gradle_lock
from supplyguard.deps.model import LockfileError, LockGraph
from supplyguard.deps.npm import parse_package_lock
from supplyguard.deps.nuget import parse_packages_config, parse_packages_lock, parse_project
from supplyguard.deps.others import parse_mix_lock, parse_package_resolved, parse_pubspec_lock
from supplyguard.deps.pnpm import parse_pnpm_lock
from supplyguard.deps.python import (
    declared_dependencies,
    parse_pdm_lock,
    parse_pipfile_lock,
    parse_poetry_lock,
    parse_requirements,
    parse_uv_lock,
)
from supplyguard.deps.yarn import parse_yarn_lock
from supplyguard.deps.yarnberry import parse_yarn_berry_lock
from supplyguard.ingestion.manifests import DetectedManifest
from supplyguard.intel import advisories
from supplyguard.intel.osv import OsvClient, OsvUnavailable, osv_ecosystem
from supplyguard.logging import log
from supplyguard.models import Advisory, Dependency, DependencyEdge, Finding, Scan, ScanEvent
from supplyguard.scoring import risk
from supplyguard.scoring.risk import MODEL
from supplyguard.security.ratelimit import get_redis
from supplyguard.simulation.registry import Registry, RegistryUnavailable

_MAX_PACKAGE_JSON_BYTES = 5 * 1024 * 1024
_NAME_MAX, _VERSION_MAX = 214, 128
_MAX_NOTES = 50
_POM_SECONDS = 180  # for all pom.xml files of a scan together
_POM_CACHE_SECONDS = 7 * 86400  # published POMs never change


def open_registry() -> Registry:
    """Replaced in tests."""
    return Registry(budget=10_000)


@dataclass
class Project:
    """The snapshot's files that parsers look at besides the lockfile itself."""

    root: Path
    manifests: list[DetectedManifest]
    maven: MavenResolver | None = None

    def paths(self, ecosystem: str, *names: str) -> list[str]:
        """Shallowest first."""
        found = [
            m.path
            for m in self.manifests
            if m.ecosystem == ecosystem
            and m.kind == "manifest"
            and (not names or posixpath.basename(m.path) in names)
        ]
        return sorted(found, key=lambda p: (p.count("/"), p))

    def read(self, relative: str) -> str | None:
        return _read_text(self.root, relative)

    def texts(self, paths: list[str]) -> list[str]:
        return [t for p in paths if (t := self.read(p)) is not None]


def _pom_fetcher(registry: Registry):  # noqa: ANN202
    deadline = time.monotonic() + _POM_SECONDS

    def fetch(group: str, artifact: str, version: str) -> str:
        key = f"maven:pom:{group}:{artifact}:{version}"
        try:
            cached = get_redis().get(key)
        except Exception:  # the cache is an optimisation
            cached = None
        if cached:
            return cached.decode() if isinstance(cached, bytes) else cached
        if time.monotonic() > deadline:
            raise RegistryUnavailable("reading POM files took too long")
        text = registry.maven_pom(group, artifact, version)
        try:
            get_redis().set(key, text, ex=_POM_CACHE_SECONDS)
        except Exception:
            log.warning("pom.cache_unavailable")
        return text

    return fetch


@dataclass
class DependencyResult:
    graph: ScanGraph
    ids: dict[Ident, uuid.UUID]
    tools: dict[str, str]  # lockfile path -> tool
    complete: bool  # every supported lockfile parsed
    # Files or entries that exist but could not be checked (unsupported format, no exact
    # versions). The scan still did all it can, but its score is only a lower bound.
    has_unchecked: bool
    lockfiles: list[dict[str, Any]] = field(default_factory=list)


def _event(db: Session, scan: Scan, stage: str, message: str, level: str = "info", **data: Any):
    db.add(ScanEvent(scan_id=scan.id, stage=stage, level=level, message=message, data=data))


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        if path.stat().st_size > _MAX_PACKAGE_JSON_BYTES:
            return None
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _read_toml(path: Path) -> dict[str, Any] | None:
    try:
        if path.stat().st_size > _MAX_PACKAGE_JSON_BYTES:
            return None
        return tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return None


def _read_text(source_root: Path, relative: str) -> str | None:
    """Another file of the snapshot, for requirements files that include one."""
    path = (source_root / relative).resolve()
    try:
        if not path.is_relative_to(source_root.resolve()) or not path.is_file():
            return None
        if path.stat().st_size > _MAX_PACKAGE_JSON_BYTES:
            return None
        return path.read_text(encoding="utf-8-sig")
    except (OSError, ValueError):
        return None


def _below(directory: str, paths: list[str]) -> list[str]:
    return [p for p in paths if not directory or p.startswith(f"{directory}/")]


def _parse_one(project: Project, lockfile: DetectedManifest) -> LockGraph:
    source_root = project.root
    full = source_root / lockfile.path
    if lockfile.size_bytes > get_settings().max_lockfile_bytes:
        raise LockfileError(f"{lockfile.path} is larger than the lockfile size limit")
    try:
        text = full.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        raise LockfileError(f"{lockfile.path} is not UTF-8 text") from exc
    directory = posixpath.dirname(lockfile.path)
    package_json = _read_json(full.parent / "package.json")

    if lockfile.ecosystem == "go":
        return parse_go_mod(text, lockfile.path)
    if lockfile.ecosystem == "cargo":
        prefix = f"{directory}/" if directory else ""
        below = _below(directory, project.paths("cargo"))
        if f"{prefix}Cargo.toml" not in below:
            below.insert(0, f"{prefix}Cargo.toml")
        return parse_cargo_lock(
            text, lockfile.path, [_read_toml(source_root / p) or {} for p in below]
        )
    if lockfile.ecosystem == "pypi":
        if lockfile.tool == "pip":
            return parse_requirements(
                text, lockfile.path, lambda other: _read_text(source_root, other)
            )
        if lockfile.tool == "pipenv":
            return parse_pipfile_lock(text, lockfile.path, _read_toml(full.parent / "Pipfile"))
        parse = {"poetry": parse_poetry_lock, "uv": parse_uv_lock, "pdm": parse_pdm_lock}
        pyproject = _read_toml(full.parent / "pyproject.toml")
        return parse[lockfile.tool](text, lockfile.path, pyproject)
    if lockfile.ecosystem == "maven":
        if lockfile.tool == "maven":
            assert project.maven is not None
            return project.maven.resolve(text, lockfile.path)
        scripts = [posixpath.join(directory, n) for n in ("build.gradle", "build.gradle.kts")]
        catalogs = ["gradle/libs.versions.toml", *(f"{a}/gradle/libs.versions.toml"
                    for a in _ancestors(directory) if a)]  # fmt: skip
        return parse_gradle_lock(text, lockfile.path, project.texts([*scripts, *catalogs]))
    if lockfile.ecosystem == "nuget":
        name = posixpath.basename(lockfile.path)
        if name == "packages.lock.json":
            return parse_packages_lock(text, lockfile.path)
        if name == "packages.config":
            return parse_packages_config(text, lockfile.path)
        return parse_project(text, lockfile.path, project.read)
    if lockfile.ecosystem == "packagist":
        return parse_composer_lock(text, lockfile.path, _read_json(full.parent / "composer.json"))
    if lockfile.ecosystem == "rubygems":
        gemspecs = [p for p in project.paths("rubygems") if p.endswith(".gemspec")]
        beside = [p for p in gemspecs if posixpath.dirname(p) == directory]
        gemfile = project.read(posixpath.join(directory, "Gemfile"))
        return parse_gemfile_lock(text, lockfile.path, gemfile, project.texts(beside))
    if lockfile.ecosystem == "pub":
        return parse_pubspec_lock(text, lockfile.path)
    if lockfile.ecosystem == "hex":
        mix_files = project.texts(_below(directory, project.paths("hex")))
        return parse_mix_lock(text, lockfile.path, mix_files)
    if lockfile.ecosystem == "swift":
        beside_swift = project.read(posixpath.join(directory, "Package.swift"))
        return parse_package_resolved(text, lockfile.path, beside_swift)
    if lockfile.tool == "npm":
        return parse_package_lock(text, lockfile.path, package_json)
    if lockfile.tool == "pnpm":
        return parse_pnpm_lock(text, lockfile.path)
    if lockfile.tool == "bun":
        return parse_bun_lock(text, lockfile.path)
    if lockfile.tool == "yarn":
        prefix = f"{directory}/" if directory else ""
        nested: dict[str, dict[str, Any]] = {}
        for pj in _below(directory, project.paths("npm")):
            if pj != f"{prefix}package.json":
                member_dir = posixpath.dirname(pj[len(prefix) :])
                if (manifest := _read_json(source_root / pj)) is not None:
                    nested[member_dir] = manifest
        if "__metadata:" in text[:4096]:
            return parse_yarn_berry_lock(text, lockfile.path, {".": package_json or {}, **nested})
        return parse_yarn_lock(text, lockfile.path, package_json, nested)
    raise LockfileError(
        f"{lockfile.path}: {lockfile.tool} lockfiles are not supported yet", unsupported=True
    )


def _ancestors(directory: str) -> list[str]:
    """The directory itself, then each one above it; "" is the top."""
    out = [directory]
    while directory:
        directory = posixpath.dirname(directory)
        out.append(directory)
    return out


# What shows that a manifest asks for packages at all. These files are only read as text.
_ASKS = {
    "build.gradle": re.compile(r"""\b(?:api|implementation|compile|\w+(?:Only|Implementation))\b
        \s*[( ]\s*(?:platform\(|libs\.|["'][\w.-]+:|group\s*[:=])""", re.VERBOSE),
    "Gemfile": re.compile(r"^\s*gem\b", re.MULTILINE),
    ".gemspec": re.compile(r"\.add_(?:runtime_)?dependency\b"),
    "mix.exs": re.compile(r"\{\s*:\w+\s*,\s*(?:\"[^\"]*\d|git:|github:)"),
    "Package.swift": re.compile(r"\.package\s*\("),
}  # fmt: skip


def _asks_for_packages(source_root: Path, path: str) -> bool:
    name = posixpath.basename(path)
    if name == "composer.json":
        data = _read_json(source_root / path)
        return data is None or bool(required(data, "require") or required(data, "require-dev"))
    text = _read_text(source_root, path)
    if text is None:
        return True
    if name == "pubspec.yaml":
        block = re.search(
            r"^(?:dev_)?dependencies:[^\S\n]*\n((?:[ #].*\n?|\n)*)", text, re.MULTILINE
        )
        return bool(block and re.search(r"^  \w+:", block.group(1), re.MULTILINE))
    key = "build.gradle" if name == "build.gradle.kts" else name
    pattern = _ASKS.get(key) or _ASKS[".gemspec"]
    return bool(pattern.search(text))


# Package managers where one lockfile covers projects in the directories below it.
_SHARED_LOCKS = ("hex", "pub", "swift", "rubygems")


def _covered_by_lock(graph: LockGraph, graphs: list[LockGraph]) -> str | None:
    """A requirements file exported from a lockfile beside it repeats the same packages as
    a flat list, which would make every one of them look like a direct dependency."""
    if graph.tool != "pip" or graph.unpinned:
        return None
    directory = posixpath.dirname(graph.lockfile)
    packages = {(p.name, p.version) for p in graph.packages.values() if not p.root}
    for other in graphs:
        if other.ecosystem == "pypi" and other.tool != "pip":
            locked = {(p.name, p.version) for p in other.packages.values()}
            if posixpath.dirname(other.lockfile) == directory and packages <= locked:
                return other.lockfile
    return None


def _cargo_covered(manifest: dict[str, Any], path: str, graphs: list[LockGraph]) -> bool:
    """Workspace members share the Cargo.lock of a directory above them."""
    name = crate_name(manifest)
    for graph in graphs:
        directory = posixpath.dirname(graph.lockfile)
        if graph.ecosystem != "cargo" or (directory and not path.startswith(f"{directory}/")):
            continue
        if any(p.first_party and p.name == name for p in graph.packages.values()):
            return True
    return False


def _not_analysed(
    project: Project, paths: list[str], analysed: list[str], graphs: list[LockGraph]
) -> list[str]:
    """Manifests whose dependencies were not checked because no exact versions are known."""
    out = []
    source_root = project.root
    others = {
        m.path: m.ecosystem
        for m in project.manifests
        if m.ecosystem in ("maven", "packagist", "rubygems", "pub", "hex", "swift")
    }
    locked: dict[str, set[str]] = {e: set() for e in _SHARED_LOCKS}
    for graph in graphs:
        if graph.ecosystem in locked:
            locked[graph.ecosystem].add(posixpath.dirname(graph.lockfile))
    pip_dirs = {posixpath.dirname(p) for p in analysed}
    for path in paths:
        name = posixpath.basename(path)
        if path in analysed:
            continue
        if name == "pyproject.toml":
            data = _read_toml(source_root / path)  # often only holds tool settings
            if data is not None and not declared_dependencies(data):
                continue
        if name == "package.json":
            data = _read_json(source_root / path)
            if data is not None and not any(
                data.get(k)
                for k in ("dependencies", "devDependencies", "optionalDependencies", "workspaces")
            ):
                continue
        if name == "Cargo.toml":
            data = _read_toml(source_root / path)
            if data is not None and (
                _cargo_covered(data, path, graphs)
                or not (declared_kinds(data, {}) or "workspace" in data)
            ):
                continue
        if (ecosystem := others.get(path)) is not None:
            above = _ancestors(posixpath.dirname(path))
            if (ecosystem in _SHARED_LOCKS and locked[ecosystem] & set(above)) or not (
                _asks_for_packages(source_root, path)
            ):
                continue
            out.append(path)
            continue
        if name in ("pyproject.toml", "Pipfile", "setup.py", "setup.cfg"):
            if posixpath.dirname(path) in pip_dirs:
                continue
        elif name not in ("package.json", "Cargo.toml") and not name.endswith(".txt"):
            continue
        out.append(path)
    return out


def _jvm_and_dotnet(manifests: list[DetectedManifest]) -> list[DetectedManifest]:
    """Files to analyse where a project file can take the place of a lockfile."""
    maven = [m for m in manifests if m.ecosystem == "maven"]
    nuget = [m for m in manifests if m.ecosystem == "nuget"]
    locked = {posixpath.dirname(m.path) for m in nuget if m.kind == "lockfile"}
    return [
        *(m for m in maven if m.kind == "lockfile" or m.tool == "maven"),
        *(m for m in nuget if m.kind == "lockfile"),
        *(
            m
            for m in nuget
            if m.kind == "manifest"
            and posixpath.basename(m.path) != "Directory.Packages.props"
            and posixpath.dirname(m.path) not in locked
        ),
    ]


# Projects inside a build tool's own test data or templates are not part of the project.
_TEST_DATA = re.compile(r"(?:^|/)(?:src/(?:test|it)/|archetype-resources/)")


def analyse_dependencies(
    db: Session, scan: Scan, source_root: Path, manifests: list[DetectedManifest]
) -> DependencyResult:
    with open_registry() as registry:
        return _analyse_dependencies(db, scan, source_root, manifests, registry)


def _analyse_dependencies(
    db: Session,
    scan: Scan,
    source_root: Path,
    manifests: list[DetectedManifest],
    registry: Registry,
) -> DependencyResult:
    npm_files = [m for m in manifests if m.ecosystem == "npm"]
    lockfiles = [m for m in npm_files if m.kind == "lockfile"]
    python_files = [m for m in manifests if m.ecosystem == "pypi"]
    # Real lockfiles first: a requirements file may only repeat one.
    lockfiles += [m for m in python_files if m.kind == "lockfile"]
    lockfiles += [m for m in python_files if m.tool == "pip"]
    cargo_files = [m for m in manifests if m.ecosystem == "cargo"]
    lockfiles += [m for m in cargo_files if m.kind == "lockfile"]
    # go.mod holds the selected versions; go.sum only holds checksums.
    go_mods = [m for m in manifests if m.ecosystem == "go" and m.kind == "manifest"]
    lockfiles += go_mods
    lockfiles += _jvm_and_dotnet(manifests)
    lockfiles += [
        m
        for m in manifests
        if m.kind == "lockfile" and m.ecosystem in ("packagist", "rubygems", "pub", "hex", "swift")
    ]
    project = Project(source_root, manifests)
    # npm prefers npm-shrinkwrap.json over package-lock.json in the same directory.
    shrinkwrap_dirs = {
        posixpath.dirname(m.path) for m in lockfiles if m.path.endswith("npm-shrinkwrap.json")
    }

    poms = [m.path for m in lockfiles if m.tool == "maven" and not _TEST_DATA.search(m.path)]
    if poms:
        project.maven = MavenResolver(poms, project.read, _pom_fetcher(registry))

    graphs: list[LockGraph] = []
    report: list[dict[str, Any]] = []
    complete = True
    for lockfile in lockfiles:
        directory = posixpath.dirname(lockfile.path)
        if lockfile.path.endswith("package-lock.json") and directory in shrinkwrap_dirs:
            report.append(
                {
                    "path": lockfile.path,
                    "tool": lockfile.tool,
                    "status": "ignored",
                    "message": "npm-shrinkwrap.json in the same directory takes precedence",
                }
            )
            continue
        if lockfile.tool == "maven" and lockfile.path not in poms:
            message = "Test data or a template, not part of the project"
            report.append(
                {
                    "path": lockfile.path,
                    "tool": lockfile.tool,
                    "status": "ignored",
                    "message": message,
                }
            )
            continue
        try:
            graph = _parse_one(project, lockfile)
        except LockfileError as exc:
            status = "unsupported" if exc.unsupported else "error"
            complete = complete and exc.unsupported
            report.append(
                {
                    "path": lockfile.path,
                    "tool": lockfile.tool,
                    "status": status,
                    "message": exc.message,
                }
            )
            _event(db, scan, "dependencies", exc.message, level="warn", lockfile=lockfile.path)
            continue
        except Exception:
            log.exception("lockfile.parse_crashed", lockfile=lockfile.path)
            complete = False
            message = f"{lockfile.path} could not be parsed"
            report.append(
                {
                    "path": lockfile.path,
                    "tool": lockfile.tool,
                    "status": "error",
                    "message": message,
                }
            )
            _event(db, scan, "dependencies", message, level="warn", lockfile=lockfile.path)
            continue
        if (lock := _covered_by_lock(graph, graphs)) is not None:
            report.append(
                {
                    "path": lockfile.path,
                    "tool": lockfile.tool,
                    "status": "ignored",
                    "message": f"Repeats packages already in {posixpath.basename(lock)}",
                }
            )
            continue
        graphs.append(graph)
        packages = sum(1 for p in graph.packages.values() if not p.local)
        report.append(
            {
                "path": lockfile.path,
                "tool": graph.tool,
                "status": "parsed",
                "packages": packages,
                "unresolved": len(graph.unresolved),
                "unpinned": len(graph.unpinned),
            }
        )
        for note in graph.notes[:_MAX_NOTES]:
            _event(db, scan, "dependencies", note, level="warn", lockfile=lockfile.path)
        if graph.incomplete:
            report[-1]["message"] = graph.incomplete
            _event(db, scan, "dependencies", graph.incomplete, level="warn", lockfile=lockfile.path)
        if graph.unpinned:
            _event(
                db,
                scan,
                "dependencies",
                f"{lockfile.path}: {len(graph.unpinned)} entries have no exact version and were "
                "not checked",
                level="warn",
                lockfile=lockfile.path,
                examples=graph.unpinned[:20],
            )
        if graph.unresolved:
            _event(
                db,
                scan,
                "dependencies",
                f"{lockfile.path}: {len(graph.unresolved)} dependencies are declared but not "
                "present in the lockfile (the lockfile may be out of date)",
                level="warn",
                lockfile=lockfile.path,
                examples=graph.unresolved[:20],
            )

    sg = merge(graphs)
    skipped = [
        n for n in sg.nodes.values() if len(n.name) > _NAME_MAX or len(n.version) > _VERSION_MAX
    ]
    for node in skipped:
        del sg.nodes[node.ident]
    if skipped:
        complete = False
        _event(
            db,
            scan,
            "dependencies",
            f"Skipped {len(skipped)} entries with names or versions too long to be valid",
            level="warn",
        )

    ids = {ident: uuid.uuid4() for ident in sg.nodes}
    rows = [
        {
            "id": ids[n.ident],
            "scan_id": scan.id,
            "ecosystem": n.ecosystem,
            "name": n.name,
            "version": n.version,
            "purl": n.purl,
            "is_root": n.is_root,
            "is_local": n.is_local,
            "first_party": n.first_party,
            "is_direct": n.is_direct,
            "dev_only": n.dev_only,
            "optional": n.optional,
            "depth": n.depth,
            "license": n.license,
            "integrity": n.integrity if n.integrity and len(n.integrity) <= 256 else None,
            "sources": sorted(n.sources),
        }
        for n in sg.nodes.values()
    ]
    for start in range(0, len(rows), 2000):
        db.execute(insert(Dependency), rows[start : start + 2000])
    edge_rows = [
        {
            "scan_id": scan.id,
            "parent_id": ids[p],
            "child_id": ids[c],
            "kind": kind,
            "spec": spec[:256] if spec else None,
        }
        for (p, c), (kind, spec) in sg.edges.items()
        if p in ids and c in ids
    ]
    for start in range(0, len(edge_rows), 5000):
        db.execute(insert(DependencyEdge), edge_rows[start : start + 5000])

    registry = [n for n in sg.nodes.values() if not n.is_local]
    analysed = [r["path"] for r in report if r["status"] in ("parsed", "ignored")]
    unlocked = (scan.summary or {}).get("manifests_without_lockfile", [])
    without_lock = _not_analysed(project, unlocked, analysed, graphs)
    rechecked = {m.path for m in manifests if m.ecosystem != "npm"}
    unpinned = sum(len(g.unpinned) for g in graphs)
    scan.summary = {
        **(scan.summary or {}),
        # Pinned requirements files, go.mod, pom.xml and members of a workspace turned out
        # to be analysable without a lockfile beside them.
        "manifests_without_lockfile": [
            m for m in unlocked if m in without_lock or m not in rechecked
        ],
        "dependencies": {
            "total": len(registry),
            "direct": sum(1 for n in registry if n.is_direct),
            "transitive": sum(1 for n in registry if not n.is_direct),
            "dev_only": sum(1 for n in registry if n.dev_only),
            "local": sum(1 for n in sg.nodes.values() if n.is_local and not n.is_root),
            "projects": len(sg.roots),
            "lockfiles": report,
            "manifests_not_analysed": without_lock[:200],
            "unpinned": unpinned,
            "complete": complete,
        },
    }
    _event(
        db,
        scan,
        "dependencies",
        f"Resolved {len(registry)} packages from {len(graphs)} lockfile(s)",
        packages=len(registry),
        lockfiles=len(graphs),
    )
    if without_lock:
        _event(
            db,
            scan,
            "dependencies",
            f"{len(without_lock)} manifest file(s) have no lockfile or exact versions; their "
            "dependencies were not analysed because the installed versions are unknown",
            level="warn",
            paths=without_lock[:20],
        )
    return DependencyResult(
        graph=sg,
        ids=ids,
        tools={g.lockfile: g.tool for g in graphs},
        complete=complete,
        has_unchecked=bool(unpinned or without_lock)
        or any(g.incomplete for g in graphs)
        or any(r["status"] == "unsupported" for r in report),
        lockfiles=report,
    )


def score_scan(db: Session, scan: Scan, deps: DependencyResult) -> None:
    rows = db.execute(
        select(
            Dependency.name,
            Dependency.version,
            Dependency.dev_only,
            Dependency.is_direct,
            Finding.advisory_id,
            Finding.severity,
            Finding.kind,
            Advisory.aliases,
        )
        .join(Dependency, Dependency.id == Finding.dependency_id)
        .join(Advisory, Advisory.id == Finding.advisory_id)
        .where(Finding.scan_id == scan.id)
    ).all()
    facts = [
        risk.FindingFact(
            package=f"{name}@{version}",
            advisory_id=advisory_id,
            severity=severity,
            malicious=kind == "malicious",
            dev_only=dev_only,
            is_direct=is_direct,
            aliases=tuple(aliases or ()),
        )
        for name, version, dev_only, is_direct, advisory_id, severity, kind, aliases in rows
    ]
    summary = scan.summary or {}
    result = risk.compute(
        facts,
        analysed_packages=sum(1 for n in deps.graph.nodes.values() if not n.is_local),
        dependencies_complete=deps.complete and not deps.has_unchecked,
        vulnerabilities_status=(summary.get("vulnerabilities") or {}).get("status"),
    )
    scan.risk_score = result["score"]
    scan.summary = {**summary, "risk": result}
    _event(
        db,
        scan,
        "score",
        f"Risk score {result['score']} ({result['rating']}, {MODEL})"
        if result["score"] is not None
        else f"No risk score: {result['coverage'].replace('_', ' ')}",
        score=result["score"],
        coverage=result["coverage"],
    )


def _parse_ts(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def load_advisories(db: Session, client: OsvClient, wanted: dict[str, str]) -> dict[str, Advisory]:
    """Advisories by id; reuses stored records unless OSV reports a newer revision."""
    stored = {a.id: a for a in db.scalars(select(Advisory).where(Advisory.id.in_(list(wanted))))}
    stale = []
    for vuln_id, modified in wanted.items():
        row = stored.get(vuln_id)
        remote = _parse_ts(modified)
        if row is None or (remote and (row.modified is None or remote > row.modified)):
            stale.append(vuln_id)
    for record in client.vulnerabilities(stale).values():
        fields = advisories.normalise(record)
        values = {
            **fields.__dict__,
            "source": "osv",
            "raw": record,
            "fetched_at": datetime.now(UTC),
        }
        db.execute(
            pg_insert(Advisory)
            .values(**values)
            .on_conflict_do_update(
                index_elements=[Advisory.id], set_={k: v for k, v in values.items() if k != "id"}
            )
        )
    db.flush()
    db.expire_all()
    return {a.id: a for a in db.scalars(select(Advisory).where(Advisory.id.in_(list(wanted))))}


@dataclass
class PackageMatches:
    """Advisories that apply to one package version, duplicates folded together."""

    matches: list[tuple[Advisory, dict[str, str], advisories.PackageMatch, list[str]]]
    notices: list[dict[str, str | None]]  # e.g. "unmaintained"; not vulnerabilities
    missing: set[str]
    withdrawn: int


def match_package(
    key: tuple[str, str, str], vulns: list[dict[str, str]], records: dict[str, Advisory]
) -> PackageMatches:
    ecosystem, name, version = osv_ecosystem(key[0]), key[1], key[2]
    out = PackageMatches([], [], set(), 0)
    current: list[tuple[Advisory, dict[str, str]]] = []
    for vuln in vulns:
        advisory = records.get(vuln["id"])
        if advisory is None:
            out.missing.add(vuln["id"])
        elif advisory.withdrawn is not None:
            out.withdrawn += 1
        elif kind := advisories.notice_kind(advisory.raw, ecosystem, name):
            out.notices.append(
                {
                    "id": advisory.id,
                    "kind": kind,
                    "package": name,
                    "version": version,
                    "summary": advisory.summary,
                }
            )
        else:
            current.append((advisory, vuln))
    merged = advisories.merge_duplicates({a.id: a.aliases for a, _ in current})
    for advisory, vuln in current:
        if advisory.id in merged:
            check = advisories.match(advisory.raw, ecosystem, name, version)
            out.matches.append((advisory, vuln, check, merged[advisory.id]))
    return out


def analyse_vulnerabilities(db: Session, scan: Scan, deps: DependencyResult) -> bool:
    """Returns False if the advisory source could not be fully consulted."""
    sg = deps.graph
    packages = {(n.ecosystem, n.name, n.version): n for n in sg.nodes.values() if not n.is_local}
    started = datetime.now(UTC)
    try:
        with OsvClient(cache=get_redis()) as client:
            hits = client.query(packages)
            wanted = {v["id"]: v.get("modified", "") for vs in hits.values() for v in vs}
            records = load_advisories(db, client, wanted)
    except OsvUnavailable as exc:
        log.warning("osv.unavailable", scan_id=str(scan.id), error=str(exc))
        db.rollback()
        scan.summary = {
            **(scan.summary or {}),
            "vulnerabilities": {
                "status": "unavailable",
                "source": "osv.dev",
                "packages_checked": 0,
            },
        }
        _event(
            db,
            scan,
            "vulnerabilities",
            "The vulnerability database (OSV.dev) could not be reached. No vulnerability "
            "results are available for this scan; this does not mean none exist.",
            level="error",
        )
        return False

    counts = dict.fromkeys(advisories.SEVERITIES, 0)
    findings = 0
    malicious = 0
    vulnerable: set[uuid.UUID] = set()
    missing: set[str] = set()
    withdrawn = 0
    notices: list[dict[str, str | None]] = []  # e.g. "unmaintained"; not vulnerabilities
    for key, vulns in hits.items():
        node = packages[key]
        dep_id = deps.ids.get(node.ident)
        if dep_id is None:
            continue
        paths = None
        result = match_package(key, vulns, records)
        notices += result.notices
        missing |= result.missing
        withdrawn += result.withdrawn
        for advisory, vuln, check, twins in result.matches:
            if paths is None:
                paths = sg.path_info(node.ident)
            tool = deps.tools.get(min(node.sources), "npm") if node.sources else "npm"
            label = {i: sg.nodes[i].label for p in paths.paths for i in p}
            db.add(
                Finding(
                    organization_id=scan.organization_id,
                    scan_id=scan.id,
                    dependency_id=dep_id,
                    advisory_id=advisory.id,
                    kind="malicious" if advisory.is_malicious else "vulnerability",
                    severity=advisory.severity,
                    fixed_versions=check.fixed[:20],
                    affected_ranges=check.ranges[:20],
                    example_path=[sg.nodes[i].label for i in paths.shortest],
                    path_count=paths.count,
                    evidence={
                        "source": "osv.dev",
                        "osv_modified": vuln.get("modified"),
                        "also_reported_as": twins,
                        "range_check": {
                            True: "confirmed",
                            False: "not_confirmed",
                            None: "not_evaluable",
                        }[check.confirmed],
                        "paths": [[label[i] for i in p] for p in paths.paths],
                        "paths_truncated": paths.truncated,
                        "is_direct": node.is_direct,
                        "dev_only": node.dev_only,
                        "depth": node.depth,
                        "lockfiles": sorted(node.sources),
                    },
                    remediation=advisories.remediation(
                        name=node.name,
                        version=node.version,
                        fixed=check.fixed,
                        is_direct=node.is_direct,
                        malicious=advisory.is_malicious,
                        dev_only=node.dev_only,
                        tool=tool,
                    ),
                )
            )
            findings += 1
            counts[advisory.severity] += 1
            malicious += advisory.is_malicious
            vulnerable.add(dep_id)

    complete = not missing
    scan.summary = {
        **(scan.summary or {}),
        "vulnerabilities": {
            "status": "complete" if complete else "incomplete",
            "source": "osv.dev",
            "checked_at": started.isoformat(),
            "packages_checked": len(packages),
            "findings": findings,
            "by_severity": counts,
            "vulnerable_packages": len(vulnerable),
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
        f"Checked {len(packages)} packages against OSV.dev: {findings} findings in "
        f"{len(vulnerable)} packages",
        findings=findings,
        packages=len(packages),
    )
    if missing:
        _event(
            db,
            scan,
            "vulnerabilities",
            f"{len(missing)} advisories matched but could not be retrieved",
            level="warn",
            ids=sorted(missing)[:20],
        )
    return complete
