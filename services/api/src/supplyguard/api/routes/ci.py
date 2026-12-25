"""For CI jobs: upload a ZIP, wait for the scan, read the policy verdict. Authenticated by
a workspace token instead of a session, and limited to these endpoints."""

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, Header, Request, UploadFile
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from supplyguard.api.deps import DB, Admin, audit
from supplyguard.api.errors import AppError, not_found
from supplyguard.api.routes.repositories import _add_repo
from supplyguard.api.schemas import validate_repo_name
from supplyguard.config import get_settings
from supplyguard.ingestion.uploads import store_zip_upload
from supplyguard.models import ApiToken, Membership, Repository, Role, Scan, ScanStatus, SourceType
from supplyguard.monitoring import policies
from supplyguard.monitoring.schedule import new_scan, start
from supplyguard.security import ratelimit

router = APIRouter(tags=["ci"])

_PREFIX = "sgci_"
_MAX_TOKENS = 20


class TokenIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    days: int = Field(90, ge=1, le=365)


class TokenOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    prefix: str
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None


class NewToken(TokenOut):
    token: str  # shown once


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@router.get("/orgs/{org_id}/tokens", response_model=list[TokenOut])
def list_tokens(membership: Admin, db: DB) -> list[ApiToken]:
    return list(
        db.scalars(
            select(ApiToken)
            .where(ApiToken.organization_id == membership.organization_id)
            .order_by(ApiToken.created_at.desc())
        )
    )


@router.post("/orgs/{org_id}/tokens", response_model=NewToken, status_code=201)
def create_token(body: TokenIn, membership: Admin, db: DB, request: Request) -> NewToken:
    if len(list_tokens(membership, db)) >= _MAX_TOKENS:
        raise AppError(409, "too_many", f"A workspace can have {_MAX_TOKENS} tokens")
    raw = _PREFIX + secrets.token_urlsafe(32)
    token = ApiToken(
        organization_id=membership.organization_id,
        created_by_id=membership.user_id,
        name=body.name.strip() or "CI",
        token_hash=_hash(raw),
        prefix=raw[:10],
        expires_at=datetime.now(UTC) + timedelta(days=body.days),
    )
    db.add(token)
    db.flush()
    audit(
        db,
        request,
        "token.created",
        user=membership.user,
        org_id=membership.organization_id,
        target_type="token",
        target_id=token.id,
        name=token.name,
    )
    db.commit()
    db.refresh(token)
    return NewToken(**TokenOut.model_validate(token).model_dump(), token=raw)


@router.delete("/orgs/{org_id}/tokens/{token_id}", status_code=204)
def revoke_token(token_id: uuid.UUID, membership: Admin, db: DB, request: Request) -> None:
    token = db.get(ApiToken, token_id)
    if token is None or token.organization_id != membership.organization_id:
        raise not_found("Token")
    audit(
        db,
        request,
        "token.revoked",
        user=membership.user,
        org_id=membership.organization_id,
        target_type="token",
        target_id=token.id,
        name=token.name,
    )
    db.delete(token)
    db.commit()


def _authenticated(db: DB, authorization: Annotated[str, Header()] = "") -> ApiToken:
    scheme, _, raw = authorization.partition(" ")
    token = None
    if scheme.lower() == "bearer" and raw.startswith(_PREFIX):
        token = db.scalar(select(ApiToken).where(ApiToken.token_hash == _hash(raw.strip())))
    now = datetime.now(UTC)
    if token is None or token.expires_at <= now:
        raise AppError(401, "bad_token", "The CI token is unknown, revoked or expired")
    # It acts for the person who made it and never outlives their access.
    member = db.scalar(
        select(Membership).where(
            Membership.organization_id == token.organization_id,
            Membership.user_id == token.created_by_id,
        )
    )
    if member is None or not member.user.is_active or member.role.rank < Role.ADMIN.rank:
        raise AppError(401, "bad_token", "The CI token is unknown, revoked or expired")
    if token.last_used_at is None or now - token.last_used_at > timedelta(minutes=5):
        token.last_used_at = now
        db.commit()
    return token


CiToken = Annotated[ApiToken, Depends(_authenticated)]


class CiPolicy(BaseModel):
    name: str
    severity: str
    result: str
    message: str
    evidence: list[str]
    remediation: str


class CiScan(BaseModel):
    scan_id: uuid.UUID
    repository: str
    status: str
    finished: bool
    error: str | None
    risk_score: int | None
    findings: dict[str, int] | None
    # pass | review | fail, or null if the workspace has no enabled policy.
    verdict: str | None
    policies: list[CiPolicy]


def _result(db: Session, scan: Scan) -> CiScan:
    return CiScan(
        scan_id=scan.id,
        repository=scan.repository.name,
        status=scan.status,
        finished=scan.status not in (ScanStatus.QUEUED, ScanStatus.RUNNING),
        error=scan.error_message,
        risk_score=scan.risk_score,
        findings=(scan.vulnerability_summary or {}).get("by_severity"),
        verdict=scan.policy_verdict,
        policies=[
            CiPolicy(
                name=r.policy["name"],
                severity=r.policy["severity"],
                result=r.result,
                message=r.message,
                evidence=r.evidence[:20],
                remediation=r.remediation,
            )
            for r in policies.results_of(db, scan.id)
        ],
    )


@router.post("/ci/upload", response_model=CiScan, status_code=201)
def upload(
    request: Request,
    token: CiToken,
    db: DB,
    file: UploadFile = File(...),
    repository: str = Form(...),
) -> CiScan:
    """Scan a ZIP as a new version of the named repository, which is created if needed."""
    ratelimit.hit("scan-create", str(token.id), get_settings().rate_scan_create)
    try:
        name = validate_repo_name(repository)
    except ValueError as exc:
        raise AppError(422, "validation_error", str(exc)) from exc
    org_id, created_by, token_id = token.organization_id, token.created_by_id, token.id
    repo = db.scalar(
        select(Repository).where(Repository.organization_id == org_id, Repository.name == name)
    )
    if repo is not None and repo.source_type != SourceType.ZIP:
        raise AppError(
            409, "wrong_source", "This repository is not made of uploads; choose another name"
        )
    archive = store_zip_upload(file.file, org_id)
    if repo is None:
        repo = Repository(
            organization_id=org_id,
            name=name,
            source_type=SourceType.ZIP,
            created_by_id=created_by,
        )
        _add_repo(db, repo)
    scan = new_scan(db, repo, None, archive, trigger="ci")
    audit(
        db,
        request,
        "scan.created",
        org_id=org_id,
        target_type="scan",
        target_id=scan.id,
        ci_token=str(token_id),
        sha256=archive.sha256,
    )
    db.commit()
    start(db, scan)
    db.refresh(scan)
    return _result(db, scan)


@router.get("/ci/scans/{scan_id}", response_model=CiScan)
def result(scan_id: uuid.UUID, token: CiToken, db: DB) -> CiScan:
    scan = db.get(Scan, scan_id)
    if scan is None or scan.organization_id != token.organization_id:
        raise not_found("Scan")
    return _result(db, scan)
