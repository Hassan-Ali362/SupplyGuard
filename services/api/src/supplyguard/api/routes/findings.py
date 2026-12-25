"""Dependencies and vulnerability findings, per scan and across an organisation.

A finding means an advisory matches a package version present in the dependency tree.
It is not evidence that the vulnerable code is reachable or exploitable; responses
carry the coverage of the scan so an empty list is never read as "no issues".
"""

import uuid
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Query
from sqlalchemy import Select, and_, case, func, or_, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session, contains_eager

from supplyguard.api.deps import DB, Viewer
from supplyguard.api.errors import not_found
from supplyguard.api.schemas import (
    AdvisoryBrief,
    AdvisoryDetail,
    Coverage,
    DependencyOut,
    DependencyPage,
    FindingDetail,
    FindingOut,
    FindingPage,
    PackageRef,
    Reference,
    RepositoryRef,
)
from supplyguard.intel.advisories import SEVERITIES
from supplyguard.models import Advisory, Dependency, Finding, Repository, Scan, ScanStatus

router = APIRouter(tags=["findings"])

Severity = Literal["critical", "high", "medium", "low", "unknown"]
FINISHED = (ScanStatus.COMPLETED, ScanStatus.PARTIAL)

_severity_rank = case({s: i for i, s in enumerate(SEVERITIES)}, value=Finding.severity, else_=9)
_ORDER = (
    case((Finding.kind == "malicious", 0), else_=1),
    _severity_rank,
    Advisory.cvss_score.desc().nulls_last(),
    Dependency.name,
    Finding.advisory_id,
)


def latest_finished_scans(org_id: uuid.UUID) -> Select:
    """Each repository's most recent completed or partial scan."""
    return (
        select(Scan.id)
        .where(Scan.organization_id == org_id, Scan.status.in_(FINISHED))
        .ext(distinct_on(Scan.repository_id))
        .order_by(Scan.repository_id, Scan.created_at.desc())
    )


def _scan_or_404(db: Session, org_id: uuid.UUID, scan_id: uuid.UUID) -> Scan:
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.organization_id == org_id))
    if scan is None:
        raise not_found("Scan")
    return scan


def coverage(scan: Scan) -> Coverage:
    summary = scan.summary or {}
    deps = summary.get("dependencies")
    vulns = summary.get("vulnerabilities") or {}
    return Coverage(
        scan_status=scan.status,
        dependencies="not_run"
        if deps is None
        else ("complete" if deps.get("complete") else "incomplete"),
        vulnerabilities=vulns.get("status", "not_run"),
        source=vulns.get("source"),
        checked_at=vulns.get("checked_at"),
    )


def _references(raw: dict[str, Any]) -> list[Reference]:
    """Only well-formed http(s) links from the advisory; anything else is dropped."""
    refs: list[Reference] = []
    for ref in raw.get("references") or []:
        url = ref.get("url") if isinstance(ref, dict) else None
        if not isinstance(url, str) or len(url) > 2048:
            continue
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        if parts.scheme in ("http", "https") and parts.netloc:
            refs.append(Reference(type=str(ref.get("type") or "WEB")[:32], url=url))
        if len(refs) >= 50:
            break
    return refs


def _finding_out(f: Finding, repository: Repository | None = None) -> dict[str, Any]:
    dep, adv = f.dependency, f.advisory
    return {
        "id": f.id,
        "scan_id": f.scan_id,
        "kind": f.kind,
        "severity": f.severity,
        "advisory": AdvisoryBrief(
            id=adv.id,
            summary=adv.summary,
            aliases=adv.aliases,
            cvss_score=adv.cvss_score,
            severity_source=adv.severity_source,
        ),
        "package": PackageRef(
            name=dep.name,
            version=dep.version,
            ecosystem=dep.ecosystem,
            is_direct=dep.is_direct,
            dev_only=dep.dev_only,
        ),
        "fixed_versions": f.fixed_versions,
        "affected_ranges": f.affected_ranges,
        "example_path": f.example_path,
        "path_count": f.path_count,
        "remediation": f.remediation,
        "repository": RepositoryRef.model_validate(repository) if repository else None,
    }


def _like(q: str) -> str:
    escaped = q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _filtered(
    query: Select,
    severity: list[Severity] | None,
    kind: str | None,
    q: str | None,
    include_dev: bool,
) -> Select:
    if severity:
        query = query.where(Finding.severity.in_(severity))
    if kind:
        query = query.where(Finding.kind == kind)
    if not include_dev:
        query = query.where(Dependency.dev_only.is_(False))
    if q:
        like = _like(q)
        query = query.where(
            or_(
                func.lower(Dependency.name).like(like, escape="\\"),
                func.lower(Advisory.id).like(like, escape="\\"),
                func.lower(Advisory.summary).like(like, escape="\\"),
                func.array_to_string(Advisory.aliases, " ").ilike(like, escape="\\"),
            )
        )
    return query


def _base() -> Select:
    return (
        select(Finding)
        .join(Finding.dependency)
        .join(Finding.advisory)
        .options(contains_eager(Finding.dependency), contains_eager(Finding.advisory))
    )


def _count(db: Session, query: Select) -> int:
    return db.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0


@router.get("/orgs/{org_id}/scans/{scan_id}/findings", response_model=FindingPage)
def scan_findings(
    scan_id: uuid.UUID,
    membership: Viewer,
    db: DB,
    severity: list[Severity] | None = Query(None),
    kind: Literal["vulnerability", "malicious"] | None = None,
    q: str | None = Query(None, max_length=100),
    include_dev: bool = True,
    dependency_id: uuid.UUID | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> FindingPage:
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    query = _filtered(_base().where(Finding.scan_id == scan.id), severity, kind, q, include_dev)
    if dependency_id:
        query = query.where(Finding.dependency_id == dependency_id)
    rows = db.scalars(query.order_by(*_ORDER).limit(limit).offset(offset)).all()
    return FindingPage(
        items=[FindingOut(**_finding_out(f)) for f in rows],
        total=_count(db, query),
        coverage=coverage(scan),
    )


@router.get("/orgs/{org_id}/findings", response_model=FindingPage)
def org_findings(
    membership: Viewer,
    db: DB,
    severity: list[Severity] | None = Query(None),
    kind: Literal["vulnerability", "malicious"] | None = None,
    q: str | None = Query(None, max_length=100),
    include_dev: bool = True,
    repository_id: uuid.UUID | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> FindingPage:
    """Findings from the latest finished scan of each repository."""
    latest = latest_finished_scans(membership.organization_id).subquery()
    query = (
        _base()
        .add_columns(Repository)
        .join(Scan, Scan.id == Finding.scan_id)
        .join(Repository, Repository.id == Scan.repository_id)
        .where(Finding.scan_id.in_(select(latest.c.id)))
    )
    if repository_id:
        query = query.where(Repository.id == repository_id)
    query = _filtered(query, severity, kind, q, include_dev)
    rows = db.execute(query.order_by(*_ORDER).limit(limit).offset(offset)).all()
    return FindingPage(
        items=[FindingOut(**_finding_out(f, repo)) for f, repo in rows],
        total=_count(db, query),
    )


@router.get("/orgs/{org_id}/findings/{finding_id}", response_model=FindingDetail)
def finding_detail(finding_id: uuid.UUID, membership: Viewer, db: DB) -> FindingDetail:
    row = db.execute(
        _base()
        .add_columns(Repository)
        .join(Scan, Scan.id == Finding.scan_id)
        .join(Repository, Repository.id == Scan.repository_id)
        .where(Finding.id == finding_id, Finding.organization_id == membership.organization_id)
    ).first()
    if row is None:
        raise not_found("Finding")
    f, repo = row
    adv: Advisory = f.advisory
    out = _finding_out(f, repo)
    out["advisory"] = AdvisoryDetail(
        id=adv.id,
        summary=adv.summary,
        aliases=adv.aliases,
        cvss_score=adv.cvss_score,
        severity_source=adv.severity_source,
        details=adv.details,
        cvss_vector=adv.cvss_vector,
        cwe_ids=adv.cwe_ids,
        published=adv.published,
        modified=adv.modified,
        references=_references(adv.raw),
        source=adv.source,
    )
    return FindingDetail(
        **out, evidence=f.evidence, dependency_id=f.dependency_id, created_at=f.created_at
    )


@router.get("/orgs/{org_id}/scans/{scan_id}/dependencies", response_model=DependencyPage)
def scan_dependencies(
    scan_id: uuid.UUID,
    membership: Viewer,
    db: DB,
    q: str | None = Query(None, max_length=100),
    direct: bool | None = None,
    dev_only: bool | None = None,
    vulnerable: bool | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> DependencyPage:
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    # Sorted here, not in SQL: right after a scan the database has no statistics for the new
    # rows and picks a plan that takes seconds on a large scan.
    stats = {
        dep_id: (n, rank)
        for dep_id, n, rank in db.execute(
            select(Finding.dependency_id, func.count(), func.min(_severity_rank))
            .where(Finding.scan_id == scan.id)
            .group_by(Finding.dependency_id)
        )
    }
    query = select(Dependency.id, Dependency.is_local, Dependency.name, Dependency.version).where(
        Dependency.scan_id == scan.id, Dependency.is_root.is_(False)
    )
    if q:
        query = query.where(func.lower(Dependency.name).like(_like(q), escape="\\"))
    if direct is not None:
        query = query.where(Dependency.is_direct.is_(direct))
    if dev_only is not None:
        query = query.where(Dependency.dev_only.is_(dev_only))
    found = db.execute(query).all()
    if vulnerable is not None:
        found = [row for row in found if (row.id in stats) is vulnerable]
    found.sort(key=lambda r: (stats.get(r.id, (0, 99))[1], r.is_local, r.name, r.version))
    page = [row.id for row in found[offset : offset + limit]]
    loaded = {d.id: d for d in db.scalars(select(Dependency).where(Dependency.id.in_(page)))}
    rows = [(loaded[i], *stats.get(i, (0, None))) for i in page if i in loaded]
    return DependencyPage(
        items=[
            DependencyOut(
                id=d.id,
                name=d.name,
                version=d.version,
                ecosystem=d.ecosystem,
                purl=d.purl,
                is_direct=d.is_direct,
                is_local=d.is_local,
                dev_only=d.dev_only,
                optional=d.optional,
                depth=d.depth,
                license=d.license,
                sources=d.sources,
                finding_count=n or 0,
                max_severity=SEVERITIES[rank]
                if rank is not None and rank < len(SEVERITIES)
                else None,
            )
            for d, n, rank in rows
        ],
        total=len(found),
    )


def finding_totals(db: Session, org_id: uuid.UUID) -> dict[str, Any]:
    latest = latest_finished_scans(org_id).subquery()
    scans = db.execute(select(Scan.status).where(Scan.id.in_(select(latest.c.id)))).scalars().all()
    in_latest = and_(Finding.organization_id == org_id, Finding.scan_id.in_(select(latest.c.id)))
    by_severity = dict.fromkeys(SEVERITIES, 0)
    by_severity.update(
        db.execute(
            select(Finding.severity, func.count()).where(in_latest).group_by(Finding.severity)
        ).all()
    )
    malicious = db.scalar(
        select(func.count()).select_from(Finding).where(in_latest, Finding.kind == "malicious")
    )
    packages = db.scalar(
        select(func.count(func.distinct(Dependency.name + "@" + Dependency.version)))
        .select_from(Finding)
        .join(Dependency, Dependency.id == Finding.dependency_id)
        .where(in_latest)
    )
    repos = db.scalar(
        select(func.count(func.distinct(Scan.repository_id)))
        .select_from(Finding)
        .join(Scan, Scan.id == Finding.scan_id)
        .where(in_latest)
    )
    return {
        "by_severity": by_severity,
        "malicious": malicious or 0,
        "vulnerable_packages": packages or 0,
        "repositories_affected": repos or 0,
        "scans_considered": len(scans),
        "partial_scans": sum(1 for s in scans if s == ScanStatus.PARTIAL),
    }
