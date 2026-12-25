"""Package intelligence stage: read registry metadata for the scan's packages and judge it."""

import json
import re
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any

import redis
from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from supplyguard.deps.graph import Node
from supplyguard.intel.packages import (
    LEVELS,
    MODEL,
    PackageFacts,
    assess,
    needs_history,
    odd_version,
)
from supplyguard.intel.similarity import lookalike
from supplyguard.models import Advisory, Finding, PackageAssessment, Scan, ScanEvent
from supplyguard.scanning.analysis import DependencyResult
from supplyguard.security.ratelimit import get_redis
from supplyguard.simulation import ranges
from supplyguard.simulation.registry import PackageNotFound, Registry, RegistryUnavailable

_CHECKED = ("npm", "pypi")  # registries that publish enough metadata per version
_CACHE_SECONDS = 24 * 3600
_TIME_LIMIT = 120
_WORKERS = 12
_HOOKS = ("preinstall", "install", "postinstall")
_DATES = ("created", "published")

NOTES = {
    "not_public": "Not in the public registry; it may come from a private one",
    "unreachable": "The registry did not answer",
    "late": "Not looked up: the time for this stage ran out",
    "ecosystem": "Only malicious-package advisories and similar names are checked here",
}

Result = tuple[PackageFacts | None, str | None]  # facts, or why there are none


def open_registry() -> Registry:
    """Replaced in tests."""
    return Registry(budget=20_000)


def _date(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _string(value: Any, limit: int = 500) -> str | None:
    return value[:limit].replace("\x00", "") if isinstance(value, str) and value.strip() else None


def _is_outside(spec: str) -> bool:
    """A dependency fetched by URL or from Git instead of from the registry."""
    return bool(
        re.match(r"(git|https?|git\+\w+|github|gitlab|bitbucket)[:@]", spec)
        or re.fullmatch(r"[\w.-]+/[\w.-]+(#.*)?", spec)
    )


def _npm(registry: Registry, name: str, version: str) -> PackageFacts:
    doc = registry.npm_manifest(name, version)
    scripts = doc.get("scripts")
    dependencies = doc.get("dependencies")
    repo = doc.get("repository")
    facts = PackageFacts(
        ecosystem="npm",
        name=name,
        version=version,
        source="registry.npmjs.org",
        scripts={
            h: s
            for h in _HOOKS
            if isinstance(scripts, dict) and (s := _string(scripts.get(h), 4000))
        },
        publisher=_string((doc.get("_npmUser") or {}).get("name"), 100),
        description=_string(doc.get("description")),
        repository=_string(repo.get("url") if isinstance(repo, dict) else repo),
        deprecated=_string(doc.get("deprecated")),
        outside_dependencies=[
            f"{n} from {s}"[:300]
            for n, s in (dependencies.items() if isinstance(dependencies, dict) else ())
            if isinstance(s, str) and _is_outside(s)
        ][:10],
        has_description_data=True,
    )
    if needs_history(facts):
        _npm_history(registry, facts)
    return facts


def _npm_history(registry: Registry, facts: PackageFacts) -> None:
    if lookalike("npm", facts.name) or odd_version(facts.version):
        facts.weekly_downloads = registry.npm_downloads(facts.name)  # strictly rate limited
    history = registry.npm_history(facts.name)
    times = history.get("time") or {}
    versions = history.get("versions") or {}
    facts.created = _date(times.get("created"))
    facts.published = _date(times.get(facts.version))
    facts.releases = len(versions)
    if facts.published is None:
        return
    earlier = [
        (when, v)
        for v in versions
        if v != facts.version and (when := _date(times.get(v))) and when < facts.published
    ]
    facts.earlier_publishers = {
        str(user)
        for _, v in earlier
        if (user := ((versions[v] or {}).get("_npmUser") or {}).get("name"))
    }
    stable = [e for e in earlier if not ranges.is_prerelease("npm", e[1])] or earlier
    if stable:
        before = (versions[max(stable)[1]] or {}).get("scripts") or {}
        facts.previous_had_script = any(before.get(h) for h in _HOOKS)


def _pypi(registry: Registry, name: str, version: str) -> PackageFacts:
    doc = registry.pypi_document(name, version)
    info, files = doc.get("info") or {}, doc.get("urls") or []
    urls = info.get("project_urls") or {}
    facts = PackageFacts(
        ecosystem="pypi",
        name=name,
        version=version,
        source="pypi.org",
        description=_string(info.get("summary")),
        repository=_string(next(iter(urls.values()), None) or info.get("home_page")),
        deprecated=f"Withdrawn (yanked): {_string(info.get('yanked_reason')) or 'no reason given'}"
        if info.get("yanked")
        else None,
        source_only=bool(files) and all(f.get("packagetype") == "sdist" for f in files),
        has_description_data=True,
        published=min(
            (d for f in files if (d := _date(f.get("upload_time_iso_8601")))), default=None
        ),
    )
    if needs_history(facts):
        releases = registry.pypi_document(name).get("releases") or {}
        dates = [
            d for fs in releases.values() for f in fs if (d := _date(f.get("upload_time_iso_8601")))
        ]
        facts.created = min(dates, default=None)
        facts.releases = sum(1 for fs in releases.values() if fs)
    return facts


def _exists(registry: Registry, ecosystem: str, name: str) -> bool:
    if ecosystem == "npm":
        return registry.npm_exists(name)
    try:
        registry.pypi_document(name)
    except PackageNotFound:
        return False
    return True


def _look_up(registry: Registry, ecosystem: str, name: str, version: str) -> Result:
    try:
        return (_npm if ecosystem == "npm" else _pypi)(registry, name, version), None
    except PackageNotFound:
        pass
    except RegistryUnavailable:
        return None, "unreachable"
    except (AttributeError, TypeError, ValueError):  # not the format we know
        return None, "unreachable"
    try:
        return None, "version_gone" if _exists(registry, ecosystem, name) else "not_public"
    except (PackageNotFound, RegistryUnavailable):
        return None, "unreachable"


def _dump(result: Result) -> str:
    facts, missing = result
    data = asdict(facts) if facts else None
    if data:
        for key in _DATES:
            data[key] = data[key].isoformat() if data[key] else None
        if data["earlier_publishers"] is not None:
            data["earlier_publishers"] = sorted(data["earlier_publishers"])
    return json.dumps([data, missing])


def _load(text: bytes) -> Result:
    data, missing = json.loads(text)
    if data is None:
        return None, missing
    for key in _DATES:
        data[key] = _date(data[key]) if data[key] else None
    if data["earlier_publishers"] is not None:
        data["earlier_publishers"] = set(data["earlier_publishers"])
    return PackageFacts(**data), missing


def _key(node: Node) -> str:
    return f"pkg:{MODEL}:{node.ecosystem}:{node.name}@{node.version}"


def collect(nodes: list[Node], registry: Registry) -> dict[str, Result]:
    """Facts per cache key. Registry answers are public, so the cache is shared."""
    out: dict[str, Result] = {}
    cache = get_redis()
    wanted = {_key(n): n for n in nodes}
    names = list(wanted)
    try:
        for start in range(0, len(names), 500):
            part = names[start : start + 500]
            for key, hit in zip(part, cache.mget(part), strict=True):
                if hit is not None:
                    out[key] = _load(hit)
    except (redis.RedisError, ValueError, TypeError):
        out = {}
    deadline = time.monotonic() + _TIME_LIMIT

    def fetch(key: str) -> tuple[str, Result]:
        if time.monotonic() > deadline:
            return key, (None, "late")
        node = wanted[key]
        return key, _look_up(registry, node.ecosystem, node.name, node.version)

    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        for key, result in pool.map(fetch, [k for k in names if k not in out]):
            out[key] = result
            if result[1] in ("late", "unreachable"):
                continue
            try:
                cache.set(key, _dump(result), ex=_CACHE_SECONDS)
            except redis.RedisError:
                continue
    return out


def assess_packages(db: Session, scan: Scan, deps: DependencyResult) -> bool:
    """Returns False if a registry could not be fully consulted."""
    nodes = [n for n in deps.graph.nodes.values() if not n.is_local and n.ident in deps.ids]
    malicious: dict[uuid.UUID, list[tuple[str, str | None]]] = {}
    for dep_id, advisory_id, summary in db.execute(
        select(Finding.dependency_id, Finding.advisory_id, Advisory.summary)
        .join(Advisory, Advisory.id == Finding.advisory_id)
        .where(Finding.scan_id == scan.id, Finding.kind == "malicious")
    ):
        malicious.setdefault(dep_id, []).append((advisory_id, summary))

    checked = [n for n in nodes if n.ecosystem in _CHECKED]
    with open_registry() as registry:
        facts = collect(checked, registry) if checked else {}

    now = datetime.now(UTC)
    levels: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    rows: list[dict[str, Any]] = []
    for node in nodes:
        found, missing = facts.get(_key(node), (None, "ecosystem"))
        dep_id = deps.ids[node.ident]
        result = assess(
            found,
            malicious.get(dep_id, ()),
            ecosystem=node.ecosystem,
            name=node.name,
            missing=missing,
            now=now,
        )
        levels[result.level] += 1
        if result.level == "unknown" and missing:
            reasons[missing] += 1
        # Packages of an ecosystem we barely cover are only counted, not listed one by one.
        if not result.signals and (result.level == "none" or missing == "ecosystem"):
            continue
        rows.append(
            {
                "id": uuid.uuid4(),
                "scan_id": scan.id,
                "dependency_id": dep_id,
                "level": result.level,
                "confidence": result.confidence,
                "points": result.points,
                "model": MODEL,
                "signals": [s.as_dict() for s in result.signals],
                "note": NOTES.get(missing or "") if result.level == "unknown" else None,
            }
        )
    for start in range(0, len(rows), 1000):
        db.execute(insert(PackageAssessment), rows[start : start + 1000])

    failed = reasons["unreachable"] + reasons["late"]
    status = "complete" if not failed else "unavailable" if failed == len(checked) else "incomplete"
    scan.summary = {
        **(scan.summary or {}),
        "packages": {
            "status": status,
            "model": MODEL,
            "checked": len(checked) - failed - reasons["not_public"],
            "levels": {level: levels[level] for level in LEVELS},
            "unknown_reasons": [
                {"reason": NOTES[r], "count": c} for r, c in reasons.most_common() if r in NOTES
            ],
            "with_install_script": sum(
                any(s["id"] == "install_script" for s in r["signals"]) for r in rows
            ),
        },
    }
    raised = levels["confirmed"] + levels["strong"] + levels["potential"]
    db.add(
        ScanEvent(
            scan_id=scan.id,
            stage="packages",
            level="warn" if failed else "info",
            message=f"Checked {len(checked) - failed} of {len(nodes)} packages for signs of "
            f"malicious intent: {raised} to look at",
            data={"levels": dict(levels), "failed": failed},
        )
    )
    return not failed
