"""Licence policy of an organization, and how a scan's components compare with it.

Components are judged when the page is read, so a changed policy applies at once to scans
that already exist. The result is an aid for review, not legal advice."""

import uuid
from collections import Counter
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, Field, StringConstraints, field_validator
from sqlalchemy import select

from supplyguard.api.deps import DB, Admin, Viewer, audit
from supplyguard.api.routes.findings import _scan_or_404
from supplyguard.api.routes.scanners import ComponentOut, LicenseCategory, _status
from supplyguard.licensing import CATEGORIES, decide
from supplyguard.models import LicensePolicy, SbomComponent

router = APIRouter(prefix="/orgs/{org_id}", tags=["licences"])

Action = Literal["allow", "review", "deny"]
LicenseId = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]


class PolicyIn(BaseModel):
    rules: dict[LicenseCategory, Action]
    exceptions: dict[LicenseId, Action] = Field(default_factory=dict, max_length=200)

    @field_validator("rules")
    @classmethod
    def _every_category(cls, value: dict[str, str]) -> dict[str, str]:
        if missing := set(CATEGORIES) - set(value):
            raise ValueError(f"missing: {', '.join(sorted(missing))}")
        return value

    @field_validator("exceptions")
    @classmethod
    def _lower_case(cls, value: dict[str, str]) -> dict[str, str]:
        lowered = {k.lower(): v for k, v in value.items()}
        if len(lowered) != len(value):
            raise ValueError("a licence is listed twice")
        return lowered


class PolicyOut(BaseModel):
    configured: bool
    rules: dict[str, str] | None = None
    exceptions: dict[str, str] = {}
    updated_at: datetime | None = None


class JudgedComponent(ComponentOut):
    action: str


class LicenseCheck(BaseModel):
    configured: bool
    status: str  # of the SBOM the check is based on
    counts: dict[str, int]
    items: list[JudgedComponent]
    total: int


def _out(policy: LicensePolicy | None) -> PolicyOut:
    if policy is None:
        return PolicyOut(configured=False)
    return PolicyOut(
        configured=True,
        rules=policy.rules,
        exceptions=policy.exceptions,
        updated_at=policy.updated_at,
    )


@router.get("/license-policy", response_model=PolicyOut)
def get_policy(membership: Viewer, db: DB) -> PolicyOut:
    return _out(db.get(LicensePolicy, membership.organization_id))


@router.put("/license-policy", response_model=PolicyOut)
def set_policy(body: PolicyIn, membership: Admin, db: DB, request: Request) -> PolicyOut:
    org_id = membership.organization_id
    policy = db.get(LicensePolicy, org_id)
    if policy is None:
        policy = LicensePolicy(organization_id=org_id)
        db.add(policy)
    policy.rules = dict(body.rules)
    policy.exceptions = dict(body.exceptions)
    audit(
        db,
        request,
        "license_policy.updated",
        user=membership.user,
        org_id=org_id,
        target_type="organization",
        target_id=org_id,
        rules=policy.rules,
        exceptions=policy.exceptions,
    )
    db.commit()
    db.refresh(policy)
    return _out(policy)


@router.delete("/license-policy", status_code=204)
def delete_policy(membership: Admin, db: DB, request: Request) -> None:
    org_id = membership.organization_id
    policy = db.get(LicensePolicy, org_id)
    if policy is not None:
        db.delete(policy)
        audit(
            db,
            request,
            "license_policy.deleted",
            user=membership.user,
            org_id=org_id,
            target_type="organization",
            target_id=org_id,
        )
        db.commit()


@router.get("/scans/{scan_id}/licenses", response_model=LicenseCheck)
def check_scan(
    scan_id: uuid.UUID,
    membership: Viewer,
    db: DB,
    action: Action = "deny",
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> LicenseCheck:
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    status = _status(scan.summary, "sbom")
    policy = db.get(LicensePolicy, membership.organization_id)
    if policy is None:
        return LicenseCheck(configured=False, status=status, counts={}, items=[], total=0)

    rows = db.execute(
        select(SbomComponent.id, SbomComponent.licenses)
        .where(SbomComponent.scan_id == scan.id)
        .order_by(SbomComponent.name, SbomComponent.version, SbomComponent.id)
    ).all()
    decided: dict[tuple[str, ...], str] = {}  # components share few distinct licences
    counts: Counter[str] = Counter()
    chosen: list[uuid.UUID] = []
    for component_id, licenses in rows:
        key = tuple(licenses)
        if key not in decided:
            decided[key] = decide(licenses, policy.rules, policy.exceptions)
        counts[decided[key]] += 1
        if decided[key] == action:
            chosen.append(component_id)
    page = chosen[offset : offset + limit]
    found = {c.id: c for c in db.scalars(select(SbomComponent).where(SbomComponent.id.in_(page)))}
    return LicenseCheck(
        configured=True,
        status=status,
        counts={a: counts[a] for a in ("deny", "review", "allow")},
        items=[
            JudgedComponent(**ComponentOut.model_validate(found[i]).model_dump(), action=action)
            for i in page
        ],
        total=len(chosen),
    )
