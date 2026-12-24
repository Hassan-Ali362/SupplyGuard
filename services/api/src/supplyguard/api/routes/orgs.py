from fastapi import APIRouter
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import distinct_on

from supplyguard import ecosystems
from supplyguard.api.deps import DB, Viewer
from supplyguard.api.routes.findings import FINISHED, finding_totals, latest_finished_scans
from supplyguard.api.schemas import OverviewOut
from supplyguard.models import Repository, Scan, ScanManifest

router = APIRouter(tags=["organizations"])


@router.get("/meta/ecosystems")
def list_ecosystems() -> list[dict]:
    """Which ecosystems are detected vs. actually analysed. Public: no tenant data."""
    return ecosystems.as_dicts()


@router.get("/orgs/{org_id}/overview", response_model=OverviewOut)
def overview(membership: Viewer, db: DB) -> OverviewOut:
    org_id = membership.organization_id
    repo_count = (
        db.scalar(
            select(func.count()).select_from(Repository).where(Repository.organization_id == org_id)
        )
        or 0
    )
    by_status = dict(
        db.execute(
            select(Scan.status, func.count())
            .where(Scan.organization_id == org_id)
            .group_by(Scan.status)
        ).all()
    )

    # Ecosystems present in each repository's latest finished scan.
    latest_completed = (
        select(Scan.id)
        .where(Scan.organization_id == org_id, Scan.status.in_(FINISHED))
        .ext(distinct_on(Scan.repository_id))
        .order_by(Scan.repository_id, Scan.created_at.desc())
        .subquery()
    )
    eco = db.scalars(
        select(ScanManifest.ecosystem)
        .where(ScanManifest.scan_id.in_(select(latest_completed.c.id)))
        .distinct()
    ).all()

    recent = db.execute(
        select(
            Scan.id, Scan.status, Scan.created_at, Scan.finished_at, Repository.id, Repository.name
        )
        .join(Repository, Repository.id == Scan.repository_id)
        .where(Scan.organization_id == org_id)
        .order_by(Scan.created_at.desc())
        .limit(8)
    ).all()

    latest = latest_finished_scans(org_id).subquery()
    risk_rows = db.execute(
        select(Scan.id, Scan.risk_score, Scan.summary["risk"], Repository.id, Repository.name)
        .join(Repository, Repository.id == Scan.repository_id)
        .where(Scan.id.in_(select(latest.c.id)))
    ).all()
    risk = sorted(
        (
            {
                "scan_id": str(scan_id),
                "repository_id": str(repo_id),
                "repository_name": name,
                "score": score,
                "rating": (detail or {}).get("rating", "unknown"),
                "coverage": (detail or {}).get("coverage", "not_run"),
            }
            for scan_id, score, detail, repo_id, name in risk_rows
        ),
        key=lambda r: (-(r["score"] if r["score"] is not None else -1), r["repository_name"]),
    )

    return OverviewOut(
        risk=risk,
        repositories=repo_count,
        scans_total=sum(by_status.values()),
        scans_by_status={str(k): v for k, v in by_status.items()},
        ecosystems_detected=sorted(eco),
        findings=finding_totals(db, org_id),
        recent_scans=[
            {
                "id": str(r[0]),
                "status": str(r[1]),
                "created_at": r[2],
                "finished_at": r[3],
                "repository_id": str(r[4]),
                "repository_name": r[5],
            }
            for r in recent
        ],
    )
