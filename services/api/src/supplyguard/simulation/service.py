"""Runs a stored simulation: apply the changes to a copy of the graph, look up the
vulnerabilities of packages that are new, and score both sides with the same rules."""

import posixpath
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from supplyguard.config import get_settings
from supplyguard.db import session_scope
from supplyguard.deps.graph import Ident, Node, ScanGraph, contained
from supplyguard.deps.model import LockfileError
from supplyguard.deps.npm import parse_package_lock
from supplyguard.deps.nuget import PROJECT_FILES, SHARED
from supplyguard.ingestion import IngestionError
from supplyguard.ingestion.zip_safety import Limits, read_texts
from supplyguard.intel import advisories
from supplyguard.intel.osv import OSV_ECOSYSTEMS, OsvClient, OsvUnavailable
from supplyguard.licensing import decide
from supplyguard.logging import log
from supplyguard.models import (
    Advisory,
    Dependency,
    DependencyEdge,
    Finding,
    LicensePolicy,
    Scan,
    Simulation,
)
from supplyguard.scanning.analysis import load_advisories, match_package, pom_fetcher
from supplyguard.scoring import risk
from supplyguard.security.ratelimit import get_redis
from supplyguard.simulation import declared, ranges
from supplyguard.simulation.dotnet import LOCKFILE, DotnetProject
from supplyguard.simulation.engine import Engine, InvalidChange
from supplyguard.simulation.gradle import GradleProject
from supplyguard.simulation.gradlefiles import SCRIPTS
from supplyguard.simulation.java import JavaProject, review
from supplyguard.simulation.packages_config import CONFIG, ConfigProjects
from supplyguard.simulation.registry import PackageNotFound, Registry, RegistryUnavailable
from supplyguard.simulation.runtimes import allowed_dart, allowed_runtimes
from supplyguard.storage import get_storage

Key = tuple[str, str, str]  # ecosystem, name, version
MAX_LISTED = 300
MAX_GRAPH_NODES = 200
MAX_LICENSE_LOOKUPS = 40
_SECONDS_FOR_FIXES = 120
_NUGET_REQUESTS = 3000  # long version histories come in several pages
_POM_REQUESTS = 5000  # a Maven tree takes several small files per package


@dataclass(frozen=True)
class Known:
    """A finding, independent of which scan row it came from."""

    advisory_id: str
    summary: str | None
    severity: str
    malicious: bool
    aliases: tuple[str, ...]
    fixed: tuple[str, ...]


def load_graph(db: Session, scan_id: uuid.UUID) -> tuple[ScanGraph, dict[uuid.UUID, Ident]]:
    graph = ScanGraph()
    ids: dict[uuid.UUID, Ident] = {}
    for d in db.scalars(select(Dependency).where(Dependency.scan_id == scan_id)):
        ident: Ident = (d.name, d.version, d.is_root, d.is_local, d.ecosystem)
        ids[d.id] = ident
        graph.nodes[ident] = Node(
            ident=ident,
            name=d.name,
            version=d.version,
            is_root=d.is_root,
            is_local=d.is_local,
            first_party=d.first_party or d.is_root,
            optional=d.optional,
            license=d.license,
            integrity=None,
            sources=set(d.sources),
        )
    for parent, child, kind, spec in db.execute(
        select(
            DependencyEdge.parent_id,
            DependencyEdge.child_id,
            DependencyEdge.kind,
            DependencyEdge.spec,
        ).where(DependencyEdge.scan_id == scan_id)
    ):
        graph.edges[(ids[parent], ids[child])] = (kind, spec)
    graph.recompute()
    return graph, ids


def _copy(graph: ScanGraph) -> ScanGraph:
    out = ScanGraph(
        nodes={i: replace(n, sources=set(n.sources)) for i, n in graph.nodes.items()},
        edges=dict(graph.edges),
    )
    out.recompute()
    return out


def _baseline(db: Session, scan_id: uuid.UUID) -> dict[Key, list[Known]]:
    out: dict[Key, list[Known]] = {}
    rows = db.execute(
        select(Finding, Dependency, Advisory)
        .join(Dependency, Dependency.id == Finding.dependency_id)
        .join(Advisory, Advisory.id == Finding.advisory_id)
        .where(Finding.scan_id == scan_id)
    )
    for finding, dep, advisory in rows:
        out.setdefault((dep.ecosystem, dep.name, dep.version), []).append(
            Known(
                finding.advisory_id,
                advisory.summary,
                finding.severity,
                finding.kind == "malicious",
                tuple(advisory.aliases or ()),
                tuple(finding.fixed_versions),
            )
        )
    return out


def _packages(graph: ScanGraph) -> dict[Key, Node]:
    return {(n.ecosystem, n.name, n.version): n for n in graph.nodes.values() if not n.is_local}


def _look_up(db: Session, keys: list[Key]) -> tuple[dict[Key, list[Known]], bool]:
    """Findings for packages the scan did not have, and whether all details were found."""
    if not keys:
        return {}, True
    with OsvClient(cache=get_redis()) as client:
        hits = client.query(keys)
        wanted = {v["id"]: v.get("modified", "") for vs in hits.values() for v in vs}
        records = load_advisories(db, client, wanted) if wanted else {}
    out: dict[Key, list[Known]] = {}
    complete = True
    for key, vulns in hits.items():
        result = match_package(key, vulns, records)
        complete = complete and not result.missing
        for advisory, _, check, _ in result.matches:
            out.setdefault(key, []).append(
                Known(
                    advisory.id,
                    advisory.summary,
                    advisory.severity,
                    advisory.is_malicious,
                    tuple(advisory.aliases or ()),
                    tuple(check.fixed[:20]),
                )
            )
    return out, complete


def _score(
    graph: ScanGraph, known: dict[Key, list[Known]], dependencies_complete: bool, status: str
) -> dict[str, Any]:
    packages = _packages(graph)
    facts = [
        risk.FindingFact(
            package=node.label,
            advisory_id=k.advisory_id,
            severity=k.severity,
            malicious=k.malicious,
            dev_only=node.dev_only,
            is_direct=node.is_direct,
            aliases=k.aliases,
        )
        for key, node in packages.items()
        for k in known.get(key, ())
    ]
    result = risk.compute(
        facts,
        analysed_packages=len(packages),
        dependencies_complete=dependencies_complete,
        vulnerabilities_status=status,
    )
    counts = dict.fromkeys(advisories.SEVERITIES, 0)
    for f in facts:
        counts[f.severity] += 1
    return {
        "score": result["score"],
        "rating": result["rating"],
        "coverage": result["coverage"],
        "raw_points": result["raw_points"],
        "floors_applied": result["floors_applied"],
        "model": result["model"],
        "packages": len(packages),
        "findings": len(facts),
        "by_severity": counts,
        "malicious": sum(f.malicious for f in facts),
        "vulnerable_packages": len({f.package for f in facts}),
    }


def _by_package(graph: ScanGraph) -> dict[tuple[str, str], set[str]]:
    out: dict[tuple[str, str], set[str]] = {}
    for eco, name, version in _packages(graph):
        out.setdefault((eco, name), set()).add(version)
    return out


def _ordered(eco: str, versions: set[str]) -> list[str]:
    return sorted(versions, key=lambda v: ranges.order_key(eco, v))


def _package_changes(before: ScanGraph, after: ScanGraph) -> dict[str, list[dict[str, Any]]]:
    old, new = _by_package(before), _by_package(after)
    out: dict[str, list[dict[str, Any]]] = {"added": [], "removed": [], "changed": []}
    for eco, name in sorted(old.keys() | new.keys(), key=lambda k: (k[1], k[0])):
        was, now = old.get((eco, name), set()), new.get((eco, name), set())
        if was == now:
            continue
        entry = {
            "ecosystem": eco,
            "name": name,
            "from": _ordered(eco, was - now),
            "to": _ordered(eco, now - was),
            "kept": _ordered(eco, was & now),
        }
        out["added" if not was else "removed" if not now else "changed"].append(entry)
    return out


def _finding_changes(
    before: ScanGraph,
    after: ScanGraph,
    known: dict[Key, list[Known]],
    known_after: dict[Key, list[Known]],
) -> dict[str, Any]:
    """Compared per package name and advisory, whichever version carries it."""

    def collect(graph: ScanGraph, source: dict[Key, list[Known]]) -> dict[tuple, dict[str, Any]]:
        found: dict[tuple, dict[str, Any]] = {}
        for key, node in _packages(graph).items():
            for k in source.get(key, ()):
                entry = found.setdefault(
                    (key[0], key[1], k.advisory_id),
                    {
                        "ecosystem": key[0],
                        "name": key[1],
                        "versions": [],
                        "advisory_id": k.advisory_id,
                        "summary": k.summary,
                        "severity": k.severity,
                        "malicious": k.malicious,
                        "dev_only": True,
                    },
                )
                entry["versions"].append(node.version)
                entry["dev_only"] = entry["dev_only"] and node.dev_only
        return found

    old, new = collect(before, known), collect(after, known_after)

    def pick(source: dict[tuple, dict[str, Any]], keys: set[tuple]) -> dict[str, Any]:
        chosen = sorted(
            (source[k] for k in keys),
            key=lambda e: (
                not e["malicious"],
                advisories.SEVERITY_RANK.get(e["severity"], 9),
                e["name"],
                e["advisory_id"],
            ),
        )
        return {"total": len(chosen), "items": chosen[:MAX_LISTED]}

    return {
        "fixed": pick(old, old.keys() - new.keys()),
        "introduced": pick(new, new.keys() - old.keys()),
        "remaining": pick(new, new.keys() & old.keys()),
    }


def _demanding(runtime: str) -> bool:
    """Whether a runtime requirement rules out an older but still common version. Almost
    every package names some ancient minimum, which is not worth a warning."""
    language, _, spec = runtime.partition(" ")
    if language == "Node.js":
        return ranges.satisfies("npm", "18.20.0", spec) is not True
    if language == "Python":
        return ranges.satisfies("pypi", "3.10.0", spec) is not True
    if language == "PHP":
        return ranges.satisfies("packagist", "8.1.0", spec) is not True
    if language == "Ruby":
        return ranges.satisfies("rubygems", "3.1.0", spec) is not True
    if language == "Dart":
        return ranges.satisfies("pub", "3.0.0", spec) is not True
    if language == "Swift":
        return ranges.satisfies("swift", "5.9.0", spec) is not True
    return True


def _breaking(registry: Registry, changes: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Signs in version numbers and registry metadata that a change may break something."""
    out = []
    for group in ("changed", "added"):
        for entry in changes[group]:
            if not entry["to"]:
                continue
            eco, name, to = entry["ecosystem"], entry["name"], entry["to"][-1]
            origin = entry["from"][-1] if entry["from"] else None
            reasons = []
            if origin and ranges.breaking(eco, origin, to):
                reasons.append(
                    f"The version number announces incompatible changes ({origin} → {to})"
                )
            if origin and ranges.order_key(eco, origin) > ranges.order_key(eco, to):
                reasons.append(f"This is an older version than before ({origin} → {to})")
            try:
                release = registry.release(eco, name, to)
                if release.deprecated:
                    reasons.append(f"Deprecated by its authors: {release.deprecated}")
                if release.install_script:
                    reasons.append("Runs a script when it is installed")
                before = registry.release(eco, name, origin).runtime if origin else None
                if release.runtime and release.runtime != before and _demanding(release.runtime):
                    reasons.append(
                        f"Needs {release.runtime}" + (f" (was: {before})" if before else "")
                    )
            except (PackageNotFound, RegistryUnavailable):
                pass
            if reasons:
                out.append({"package": f"{name}@{to}", "from": origin, "reasons": reasons})
    return out


def _licenses(
    db: Session,
    org_id: uuid.UUID,
    registry: Registry,
    before: ScanGraph,
    changes: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    policy = db.get(LicensePolicy, org_id)
    stored = {(n.ecosystem, n.name, n.version): n.license for n in before.nodes.values()}
    pairs = [
        (e["ecosystem"], e["name"], e["from"][-1] if e["from"] else None, e["to"][-1])
        for group in ("changed", "added")
        for e in changes[group]
        if e["to"]
    ]
    looked_up = pairs[:MAX_LICENSE_LOOKUPS]

    def fetch(pair: tuple[str, str, str | None, str]) -> tuple[str | None, str | None]:
        eco, name, old, new = pair
        was = None
        if old:
            was = stored.get((eco, name, old)) or registry.license(eco, name, old)
        return was, registry.license(eco, name, new)

    items, unknown = [], 0
    with ThreadPoolExecutor(max_workers=8) as pool:
        for (_, name, old, new), (was, now) in zip(
            looked_up, pool.map(fetch, looked_up), strict=True
        ):
            unknown += now is None
            if now is None or (old and was == now):
                continue
            items.append(
                {
                    "package": f"{name}@{new}",
                    "from": was,
                    "to": now,
                    "new_package": old is None,
                    "action": decide([now], policy.rules, policy.exceptions) if policy else None,
                }
            )
    return {
        "items": items,
        "unknown": unknown,
        "not_checked": len(pairs) - len(looked_up),
        "policy": policy is not None,
    }


def _diff_graph(
    before: ScanGraph,
    after: ScanGraph,
    known: dict[Key, list[Known]],
    known_after: dict[Key, list[Known]],
) -> dict[str, Any]:
    """Changed packages, what needs them, and a path to the project, in both states."""
    gone = before.nodes.keys() - after.nodes.keys()
    new = after.nodes.keys() - before.nodes.keys()
    moved = (before.edges.keys() ^ after.edges.keys()) - {
        e for e in before.edges if e[0] in gone and e[1] in gone
    }

    # Changed packages nearest the project matter most when not all fit.
    def depth(ident: Ident) -> int:
        node = after.nodes.get(ident) or before.nodes[ident]
        return node.depth if node.depth is not None else 999

    focus = sorted(gone | new, key=lambda i: (depth(i), i))
    keep: set[Ident] = set()
    truncated = False
    for ident in focus:
        graph = after if ident in new else before
        wanted = {ident, *graph._shortest(ident)}
        wanted |= {p for p in graph.parents.get(ident, ())[:4]}
        if len(keep | wanted) > MAX_GRAPH_NODES:
            truncated = True
            break
        keep |= wanted
    for parent, child in sorted(moved):
        if len(keep) + 2 <= MAX_GRAPH_NODES and not truncated and not focus:
            keep |= {parent, child}

    def number(ident: Ident) -> str:
        return str(uuid.uuid5(uuid.NAMESPACE_URL, repr(ident)))

    nodes = []
    for ident in keep:
        node = after.nodes.get(ident) or before.nodes[ident]
        state = "removed" if ident in gone else "added" if ident in new else "same"
        source = known if ident in gone else known_after
        found = [] if node.is_local else source.get((node.ecosystem, node.name, node.version), [])
        worst = min(
            ("malicious" if k.malicious else k.severity for k in found),
            key=lambda w: -1 if w == "malicious" else advisories.SEVERITY_RANK.get(w, 99),
            default=None,
        )
        nodes.append(
            {
                "id": number(ident),
                "name": node.name,
                "version": node.version,
                "kind": "root" if node.is_root else "package",
                "is_direct": node.is_direct,
                "is_local": node.is_local,
                "dev_only": node.dev_only,
                "layer": node.depth if node.depth is not None else 1,
                "reachable": node.depth is not None,
                "findings": len(found),
                "worst": worst,
                "advisories": [k.advisory_id for k in found[:5]],
                "state": state,
            }
        )
    nodes.sort(key=lambda n: (n["layer"], n["name"], n["version"], n["state"]))
    edges = []
    for pair in sorted(before.edges.keys() | after.edges.keys()):
        if pair[0] in keep and pair[1] in keep:
            was, now = pair in before.edges, pair in after.edges
            edges.append(
                {
                    "source": number(pair[0]),
                    "target": number(pair[1]),
                    "kind": (after.edges.get(pair) or before.edges[pair])[0],
                    "state": "same" if was and now else "added" if now else "removed",
                }
            )
    return {"nodes": nodes, "edges": edges, "truncated": truncated}


def _severe(graph: ScanGraph, known: dict[Key, list[Known]]) -> dict[Ident, list[Known]]:
    out = {}
    for ident, node in graph.nodes.items():
        found = known.get((node.ecosystem, node.name, node.version), [])
        if not node.is_local and any(
            k.malicious or k.severity in ("critical", "high") for k in found
        ):
            out[ident] = found
    return out


def _records(db: Session, known: dict[Key, list[Known]]) -> dict[str, dict[str, Any]]:
    wanted = {k.advisory_id for found in known.values() for k in found}
    rows = db.execute(select(Advisory.id, Advisory.raw).where(Advisory.id.in_(wanted)))
    return {advisory_id: raw for advisory_id, raw in rows}


def _apply(
    db: Session,
    engine: Engine,
    changes: list[dict[str, Any]],
    ids: dict[uuid.UUID, Ident],
    known: dict[Key, list[Known]],
    records: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    outcomes: list[dict[str, Any]] = []
    for change in changes:
        if change["type"] == "fix_severe":
            with OsvClient(cache=get_redis()) as osv:
                outcomes += _fix_severe(db, engine, known, records, osv)
            engine.finish()
            continue
        ident = ids.get(uuid.UUID(change["dependency_id"]))
        if ident is None or ident not in engine.graph.nodes:
            raise InvalidChange(f"{change['label']} is already gone after the earlier changes")
        if change["type"] == "remove":
            engine.remove(ident)
        elif change["type"] == "upgrade":
            engine.upgrade(ident, change["version"], change.get("force", False))
        else:
            engine.replace(ident, change["name"], change.get("version"))
        engine.finish()
    return outcomes


def _fix_severe(
    db: Session,
    engine: Engine,
    known: dict[Key, list[Known]],
    records: dict[str, dict[str, Any]],
    osv: OsvClient,
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + _SECONDS_FOR_FIXES
    outcomes = engine.update_parents(set(_severe(engine.graph, known)))
    if outcomes:
        # The versions that came with a new parent may have advisories of their own.
        engine.finish()
        fresh, _ = _look_up(db, [k for k in _packages(engine.graph) if k not in known])
        known = known | fresh
        records = _records(db, known)
    tried: set[Ident] = set()
    for _ in range(2):  # again for problems that came in with the first fixes
        severe = _severe(engine.graph, known).keys() - tried
        if not severe:
            break
        tried |= severe
        outcomes += _fix_each(engine, severe, known, records, osv, deadline)
        engine.finish()
        fresh, _ = _look_up(db, [k for k in _packages(engine.graph) if k not in known])
        known = known | fresh
        records = _records(db, known)
    return outcomes


def _fix_each(
    engine: Engine,
    severe: set[Ident],
    known: dict[Key, list[Known]],
    records: dict[str, dict[str, Any]],
    osv: OsvClient,
    deadline: float,
) -> list[dict[str, Any]]:
    """Fixes packages one by one, those nearest the project first."""
    outcomes: list[dict[str, Any]] = []
    depth = {i: d if (d := engine.graph.nodes[i].depth) is not None else 999 for i in severe}
    for ident in sorted(severe, key=lambda i: (depth[i], i)):
        engine.finish()
        name, version, ecosystem = ident[0], ident[1], ident[4]
        blank = {"package": f"{name}@{version}", "to": None, "how": None, "reason": None}
        if ident not in engine.graph.nodes:
            outcomes.append(blank | {"how": "gone"})  # an earlier fix made it unnecessary
            continue
        if time.monotonic() > deadline:
            outcomes.append(blank | {"reason": "Not tried: the simulation ran out of time"})
            continue

        # Every advisory of the package counts, so a fix does not settle for a version
        # that still has a lesser one. One we cannot evaluate also rules a version out.
        def affected(
            candidate: str,
            name: str = name,
            version: str = version,
            eco: str = ecosystem,
        ) -> bool:
            return any(
                advisories.match(
                    records[k.advisory_id], OSV_ECOSYSTEMS[eco], name, candidate
                ).confirmed
                is not False
                for k in known.get((eco, name, version), ())
                if k.advisory_id in records
            )

        def others_found(versions: list[str], eco=ecosystem, name=name) -> dict[str, int]:  # noqa: ANN001
            hits = osv.query([(eco, name, v) for v in versions])
            return {key[2]: len(found) for key, found in hits.items()}

        outcomes.append(engine.fix(ident, affected, others_found))
    return outcomes


def _source_files(scan: Scan, *names: str) -> dict[str, str]:
    """Files by name, or by ending where it starts with a star."""
    endings = tuple(n[1:] for n in names if n.startswith("*"))
    storage = get_storage()
    if not scan.archive_key or not storage.exists(scan.archive_key):
        raise InvalidChange("The scanned source, which this change needs, is no longer stored")
    try:
        return read_texts(
            storage.local_path(scan.archive_key),
            Limits.from_settings(get_settings()),
            lambda path: posixpath.basename(path) in names or path.lower().endswith(endings),
        )
    except IngestionError as exc:
        raise InvalidChange("The scanned source could not be read") from exc


def _runtimes(scan: Scan, tools: dict[str, str]) -> dict[str, list[str]]:
    """The PHP, Ruby and Dart versions that projects allow, as far as their files say."""
    beside = {"composer": "composer.json", "bundler": "Gemfile", "pub": "pubspec.yaml"}
    wanted = {
        lockfile: posixpath.join(posixpath.dirname(lockfile), beside[tool])
        for lockfile, tool in tools.items()
        if tool in beside
    }
    if not wanted:
        return {}
    files = _source_files(scan, *beside.values())
    return {
        lockfile: (allowed_dart if path.endswith(".yaml") else allowed_runtimes)(files[path])
        for lockfile, path in wanted.items()
        if path in files
    }


def _add_contained(engine: Engine, scan: Scan, tools: dict[str, str]) -> None:
    """Tells the engine which npm packages come inside others and cannot be changed alone."""
    lockfiles = [path for path, tool in tools.items() if tool == "npm"]
    if not lockfiles:
        return
    try:
        files = _source_files(scan, *{posixpath.basename(path) for path in lockfiles})
        for path in lockfiles:
            if path in files:
                pairs, loose = contained(parse_package_lock(files[path], path, None))
                for pair, owners in pairs.items():
                    engine.contained.setdefault(pair, set()).update(owners)
                engine.loose |= loose
    except (InvalidChange, LockfileError):
        engine.uncertain.append(
            "The lockfile is no longer available, so packages that contain copies of others "
            "were not recognised"
        )


def _declared(scan: Scan, tools: dict[str, str], eco: str) -> dict[str, dict[str, str | None]]:
    """What the projects ask for themselves, by lockfile."""
    manifest = declared.FILES[eco]
    files = _source_files(scan, manifest)
    out = {}
    for lockfile, tool in tools.items():
        if tool == {"pub": "pub", "hex": "mix", "swift": "swiftpm"}[eco]:
            out[lockfile] = declared.read(
                eco, [files[p] for p in declared.beside(eco, lockfile, files)]
            )
    return out


def _open_java(scan: Scan, summary: dict[str, Any], registry: Registry) -> JavaProject:
    """The Maven projects of a scan, from the stored source."""
    files = _source_files(scan, "pom.xml")
    status = {
        f["path"]: f["status"]
        for f in (summary.get("dependencies") or {}).get("lockfiles", [])
        if f.get("tool") == "maven"
    }
    registry.budget += _POM_REQUESTS
    return JavaProject(
        {path: text for path, text in files.items() if status.get(path, "ignored") != "ignored"},
        [path for path, state in status.items() if state == "parsed"],
        pom_fetcher(registry),
    )


def _open_gradle(scan: Scan, summary: dict[str, Any], registry: Registry) -> GradleProject:
    """The Gradle projects of a scan, from the stored source."""
    files = _source_files(
        scan, "gradle.lockfile", "gradle.properties", "*.versions.toml", *(f"*{s}" for s in SCRIPTS)
    )
    registry.budget += _POM_REQUESTS
    return GradleProject(
        files,
        [
            f["path"]
            for f in (summary.get("dependencies") or {}).get("lockfiles", [])
            if f.get("tool") == "gradle" and f["status"] == "parsed"
        ],
        registry,
        pom_fetcher(registry),
        registry.maven_module,
    )


def _open_dotnet(scan: Scan, summary: dict[str, Any], registry: Registry) -> DotnetProject:
    """The .NET projects of a scan, from the stored source."""
    files = _source_files(scan, LOCKFILE, *SHARED, *(f"*{ending}" for ending in PROJECT_FILES))
    registry.budget += _NUGET_REQUESTS
    return DotnetProject(
        files,
        [
            f["path"]
            for f in (summary.get("dependencies") or {}).get("lockfiles", [])
            if f.get("tool") == "nuget"
            and f["status"] == "parsed"
            and not f["path"].endswith("packages.config")
        ],
        registry,
    )


def _open_configs(scan: Scan, summary: dict[str, Any], registry: Registry) -> ConfigProjects:
    files = _source_files(scan, CONFIG)
    registry.budget += _NUGET_REQUESTS
    lockfiles = (summary.get("dependencies") or {}).get("lockfiles", [])
    parsed = {f["path"] for f in lockfiles if f["status"] == "parsed"}
    return ConfigProjects(files, [p for p in files if p in parsed], registry)


def simulate(db: Session, sim: Simulation, registry: Registry) -> dict[str, Any]:
    scan = db.get_one(Scan, sim.scan_id)
    summary = scan.summary or {}
    before, ids = load_graph(db, scan.id)
    known = _baseline(db, scan.id)
    records = _records(db, known)
    tools = {
        f["path"]: f.get("tool", "")
        for f in (summary.get("dependencies") or {}).get("lockfiles", [])
    }
    engine = Engine(
        _copy(before),
        registry,
        tools,
        open_java=lambda: _open_java(scan, summary, registry),
        open_gradle=lambda: _open_gradle(scan, summary, registry),
        open_dotnet=lambda: _open_dotnet(scan, summary, registry),
        open_configs=lambda: _open_configs(scan, summary, registry),
        open_declared=lambda eco: _declared(scan, tools, eco),
        runtimes=_runtimes(scan, tools),
    )
    _add_contained(engine, scan, tools)
    outcomes = _apply(db, engine, sim.changes, ids, known, records)
    engine.finish()
    engine.unfill()
    after = engine.graph
    engine.conflicts += review(before, after)

    had = _packages(before)
    fresh = [key for key in _packages(after) if key not in had]
    looked_up, details_complete = _look_up(db, fresh)
    known_after = known | looked_up

    vulnerabilities = (summary.get("vulnerabilities") or {}).get("status") or "unavailable"
    dependencies_complete = (summary.get("risk") or {}).get("coverage") == "complete"
    after_status = vulnerabilities
    if vulnerabilities == "complete" and not details_complete:
        after_status = "incomplete"
    changes = _package_changes(before, after)
    return {
        "before": _score(before, known, dependencies_complete, vulnerabilities),
        "after": _score(after, known_after, dependencies_complete, after_status),
        "findings": _finding_changes(before, after, known, known_after),
        "packages": {
            group: {"total": len(items), "items": items[:MAX_LISTED]}
            for group, items in changes.items()
        },
        "edges": {
            "added": len(after.edges.keys() - before.edges.keys()),
            "removed": len(before.edges.keys() - after.edges.keys()),
        },
        "fixes": outcomes,
        "conflicts": [c.as_dict() for c in engine.conflicts[:MAX_LISTED]],
        "breaking": _breaking(registry, changes)[:MAX_LISTED],
        "licenses": _licenses(db, sim.organization_id, registry, before, changes),
        "graph": _diff_graph(before, after, known, known_after),
        "edits": [e.as_dict() for e in engine.edits[:MAX_LISTED]],
        "checked_with_osv": len(fresh),
        "incomplete": engine.uncertain[:100],
    }


def run_simulation(simulation_id: uuid.UUID, registry: Registry | None = None) -> None:
    now = datetime.now(UTC)
    with session_scope() as db:
        claimed = db.execute(
            update(Simulation)
            .where(Simulation.id == simulation_id, Simulation.status == "queued")
            .values(status="running", started_at=now)
            .returning(Simulation.id)
        ).scalar()
    if claimed is None:
        return
    result, error = None, None
    try:
        with session_scope() as db, registry or Registry() as reg:
            result = simulate(db, db.get_one(Simulation, simulation_id), reg)
    except InvalidChange as exc:
        error = str(exc)
    except PackageNotFound:
        error = "The package registry does not have that package or version"
    except RegistryUnavailable as exc:
        error = f"The new version could not be looked up: {exc}"
    except OsvUnavailable:
        error = "The vulnerability database (OSV.dev) could not be reached, so there is no result"
    except SoftTimeLimitExceeded:
        error = "The simulation took too long and was stopped"
    except Exception:
        log.exception("simulation.failed", simulation_id=str(simulation_id))
        error = "The simulation failed because of an internal error"
    with session_scope() as db:
        db.execute(
            update(Simulation)
            .where(Simulation.id == simulation_id)
            .values(
                status="failed" if error else "completed",
                error=error,
                result=result,
                finished_at=datetime.now(UTC),
            )
        )
