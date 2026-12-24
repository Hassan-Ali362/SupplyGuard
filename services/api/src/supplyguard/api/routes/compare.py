"""What changed between the SBOMs of two scans of the same repository."""

import uuid
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from supplyguard.api.deps import DB, Viewer
from supplyguard.api.errors import not_found
from supplyguard.api.routes.findings import _scan_or_404
from supplyguard.api.routes.scanners import _status
from supplyguard.models import SbomComponent, Scan, ScanStatus

router = APIRouter(prefix="/orgs/{org_id}/scans/{scan_id}", tags=["scanners"])

_USABLE = ("complete", "incomplete")
Kind = Literal["added", "removed", "updated"]


class ComparedScan(BaseModel):
    id: uuid.UUID
    created_at: datetime
    commit_sha: str | None
    components: int
    tool_version: str | None


class Change(BaseModel):
    kind: Kind
    package_type: str | None
    name: str
    before: list[str]  # versions only in the older scan
    after: list[str]  # versions only in the newer scan
    licenses_before: list[str]
    licenses_after: list[str]


class Comparison(BaseModel):
    # ok | no_base: nothing to compare with | unavailable: one of the scans has no SBOM
    status: str
    base: ComparedScan | None = None
    target: ComparedScan
    # False when either SBOM was cut short, so a "removed" component may still be there.
    complete: bool = True
    counts: dict[str, int] = {}
    items: list[Change] = []
    total: int = 0


def _describe(scan: Scan) -> ComparedScan:
    sbom: dict[str, Any] = (scan.summary or {}).get("sbom") or {}
    return ComparedScan(
        id=scan.id,
        created_at=scan.created_at,
        commit_sha=scan.commit_sha,
        components=sbom.get("components") or 0,
        tool_version=sbom.get("version"),
    )


Components = dict[tuple[str | None, str], dict[str, set[str]]]


def _components(db: Session, scan_id: uuid.UUID) -> Components:
    """{(type, name): {version: licences}}. The same package can occur in many places."""
    found: Components = defaultdict(lambda: defaultdict(set))
    for kind, name, version, licenses in db.execute(
        select(
            SbomComponent.package_type,
            SbomComponent.name,
            SbomComponent.version,
            SbomComponent.licenses,
        ).where(SbomComponent.scan_id == scan_id)
    ):
        found[(kind, name)][version or ""].update(licenses)
    return found


def diff(old: Components, new: Components) -> list[Change]:
    changes = []
    for key in sorted(old.keys() | new.keys(), key=lambda k: (k[1].lower(), k[1], k[0] or "")):
        before, after = old.get(key, {}), new.get(key, {})
        gone, come = sorted(before.keys() - after.keys()), sorted(after.keys() - before.keys())
        if not gone and not come:
            continue
        changes.append(
            Change(
                kind="updated" if gone and come else "added" if come else "removed",
                package_type=key[0],
                name=key[1],
                before=gone,
                after=come,
                licenses_before=sorted(set().union(*(before[v] for v in gone))),
                licenses_after=sorted(set().union(*(after[v] for v in come))),
            )
        )
    return changes


@router.get("/compare", response_model=Comparison)
def compare_scans(
    scan_id: uuid.UUID,
    membership: Viewer,
    db: DB,
    base: uuid.UUID | None = None,
    kind: Kind | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> Comparison:
    """Compare with `base`, or with the latest earlier scan of the repository that has an
    SBOM."""
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    if base is not None:
        other = _scan_or_404(db, membership.organization_id, base)
        if other.repository_id != scan.repository_id or other.id == scan.id:
            raise not_found("Scan")
    else:
        other = db.scalar(
            select(Scan)
            .where(
                Scan.repository_id == scan.repository_id,
                Scan.created_at < scan.created_at,
                Scan.status.in_((ScanStatus.COMPLETED, ScanStatus.PARTIAL)),
                Scan.summary["sbom"]["status"].astext.in_(_USABLE),
            )
            .order_by(Scan.created_at.desc())
            .limit(1)
        )
    target = _describe(scan)
    if other is None:
        return Comparison(status="no_base", target=target)
    statuses = [_status(s.summary, "sbom") for s in (other, scan)]
    if not all(s in _USABLE for s in statuses):
        return Comparison(status="unavailable", base=_describe(other), target=target)

    changes = diff(_components(db, other.id), _components(db, scan.id))
    counts = Counter(c.kind for c in changes)
    if kind:
        changes = [c for c in changes if c.kind == kind]
    return Comparison(
        status="ok",
        base=_describe(other),
        target=target,
        complete=all(s == "complete" for s in statuses),
        counts={k: counts[k] for k in ("added", "removed", "updated")},
        items=changes[offset : offset + limit],
        total=len(changes),
    )
