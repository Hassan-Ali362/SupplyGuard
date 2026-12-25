"""Package intelligence of a scan: which packages show signs of malicious intent, and why.

Anything below "confirmed" is a heuristic for a person to look at, never a verdict."""

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Query
from pydantic import BaseModel
from sqlalchemy import case, func, select
from sqlalchemy.orm import contains_eager

from supplyguard.api.deps import DB, Viewer
from supplyguard.api.routes.findings import _count, _like, _scan_or_404
from supplyguard.api.schemas import PackageRef
from supplyguard.intel.packages import LEVELS
from supplyguard.models import Dependency, PackageAssessment

router = APIRouter(prefix="/orgs/{org_id}", tags=["packages"])

Level = Literal["confirmed", "strong", "potential", "unknown", "none"]


class AssessmentOut(BaseModel):
    dependency_id: uuid.UUID
    package: PackageRef
    level: Level
    confidence: str
    points: int
    model: str
    signals: list[dict[str, Any]]
    note: str | None


class AssessmentPage(BaseModel):
    status: str  # not_run for scans made before this check existed
    summary: dict[str, Any] | None
    items: list[AssessmentOut]
    total: int


@router.get("/scans/{scan_id}/packages", response_model=AssessmentPage)
def scan_packages(
    scan_id: uuid.UUID,
    membership: Viewer,
    db: DB,
    level: list[Level] | None = Query(None),
    q: str | None = Query(None, max_length=100),
    dependency_id: uuid.UUID | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> AssessmentPage:
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    summary = (scan.summary or {}).get("packages")
    query = (
        select(PackageAssessment)
        .join(PackageAssessment.dependency)
        .options(contains_eager(PackageAssessment.dependency))
        .where(PackageAssessment.scan_id == scan.id)
    )
    if level:
        query = query.where(PackageAssessment.level.in_(level))
    if q:
        query = query.where(func.lower(Dependency.name).like(_like(q), escape="\\"))
    if dependency_id:
        query = query.where(PackageAssessment.dependency_id == dependency_id)
    rank = case({name: i for i, name in enumerate(LEVELS)}, value=PackageAssessment.level, else_=9)
    rows = db.scalars(
        query.order_by(rank, PackageAssessment.points.desc(), Dependency.name, Dependency.version)
        .limit(limit)
        .offset(offset)
    )
    return AssessmentPage(
        status=(summary or {}).get("status", "not_run"),
        summary=summary,
        items=[
            AssessmentOut(
                dependency_id=a.dependency_id,
                package=PackageRef(
                    name=a.dependency.name,
                    version=a.dependency.version,
                    ecosystem=a.dependency.ecosystem,
                    is_direct=a.dependency.is_direct,
                    dev_only=a.dependency.dev_only,
                ),
                level=a.level,
                confidence=a.confidence,
                points=a.points,
                model=a.model,
                signals=a.signals,
                note=a.note,
            )
            for a in rows
        ],
        total=_count(db, query),
    )
