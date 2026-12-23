import uuid

from fastapi import APIRouter, Query
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from supplyguard.api.deps import DB, Viewer
from supplyguard.api.errors import not_found
from supplyguard.api.schemas import ScanDetail
from supplyguard.models import Scan

router = APIRouter(prefix="/orgs/{org_id}/scans", tags=["scans"])


@router.get("/{scan_id}", response_model=ScanDetail)
def get_scan(
    scan_id: uuid.UUID,
    membership: Viewer,
    db: DB,
    events_after: int = Query(0, ge=0, description="Only return events with a larger id"),
) -> ScanDetail:
    scan = db.scalar(
        select(Scan)
        .where(Scan.id == scan_id, Scan.organization_id == membership.organization_id)
        .options(
            selectinload(Scan.repository), selectinload(Scan.events), selectinload(Scan.manifests)
        )
    )
    if scan is None:
        raise not_found("Scan")
    detail = ScanDetail.model_validate(scan)
    if events_after:
        detail.events = [e for e in detail.events if e.id > events_after]
    return detail
