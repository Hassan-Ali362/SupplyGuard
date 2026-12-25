"""Secret findings, code findings and the SBOM of a scan."""

import re
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import case, func, select

from supplyguard.api.deps import DB, Viewer
from supplyguard.api.errors import not_found
from supplyguard.api.routes.findings import _count, _like, _scan_or_404
from supplyguard.api.schemas import ORM
from supplyguard.models import CodeFinding, ContainerFinding, SbomComponent, SecretFinding
from supplyguard.scanning.scanners import SBOM_FILES
from supplyguard.storage import get_storage, sbom_key

router = APIRouter(prefix="/orgs/{org_id}/scans/{scan_id}", tags=["scanners"])

LicenseCategory = Literal[
    "network_copyleft", "strong_copyleft", "weak_copyleft", "permissive", "unrecognised", "unknown"
]


class SecretOut(ORM):
    id: uuid.UUID
    rule_id: str
    description: str
    path: str
    start_line: int
    end_line: int
    entropy: float | None
    confidence: str


class SecretPage(BaseModel):
    items: list[SecretOut]
    total: int
    status: str  # complete | incomplete | failed | unavailable | not_run


class CodeFindingOut(ORM):
    id: uuid.UUID
    rule_id: str
    title: str
    message: str
    remediation: str
    severity: str
    confidence: str
    cwe: str | None
    path: str
    start_line: int
    end_line: int
    snippet: list[str] | None


class CodeFindingPage(BaseModel):
    items: list[CodeFindingOut]
    total: int
    status: str


class ComponentOut(ORM):
    id: uuid.UUID
    name: str
    version: str | None
    kind: str
    package_type: str | None
    purl: str | None
    licenses: list[str]
    license_category: str
    locations: list[str]


class ComponentPage(BaseModel):
    items: list[ComponentOut]
    total: int
    status: str


def _status(summary: dict[str, Any] | None, stage: str) -> str:
    return ((summary or {}).get(stage) or {}).get("status", "not_run")


@router.get("/secrets", response_model=SecretPage)
def scan_secrets(
    scan_id: uuid.UUID,
    membership: Viewer,
    db: DB,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> SecretPage:
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    query = select(SecretFinding).where(SecretFinding.scan_id == scan.id)
    order = (
        SecretFinding.confidence.desc(),  # specific before heuristic
        SecretFinding.path,
        SecretFinding.start_line,
        SecretFinding.id,
    )
    rows = db.scalars(query.order_by(*order).limit(limit).offset(offset)).all()
    return SecretPage(
        items=[SecretOut.model_validate(r) for r in rows],
        total=_count(db, query),
        status=_status(scan.summary, "secrets"),
    )


_LEVEL_RANK = {"high": 0, "medium": 1, "low": 2}


@router.get("/code", response_model=CodeFindingPage)
def scan_code_findings(
    scan_id: uuid.UUID,
    membership: Viewer,
    db: DB,
    severity: Literal["high", "medium", "low"] | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> CodeFindingPage:
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    query = select(CodeFinding).where(CodeFinding.scan_id == scan.id)
    if severity:
        query = query.where(CodeFinding.severity == severity)
    order = (
        case(_LEVEL_RANK, value=CodeFinding.severity, else_=9),
        case(_LEVEL_RANK, value=CodeFinding.confidence, else_=9),
        CodeFinding.path,
        CodeFinding.start_line,
        CodeFinding.id,
    )
    rows = db.scalars(query.order_by(*order).limit(limit).offset(offset)).all()
    return CodeFindingPage(
        items=[CodeFindingOut.model_validate(r) for r in rows],
        total=_count(db, query),
        status=_status(scan.summary, "code"),
    )


class ContainerFindingOut(ORM):
    id: uuid.UUID
    rule_id: str
    title: str
    message: str
    remediation: str
    severity: str
    path: str
    line: int


class ContainerPage(BaseModel):
    items: list[ContainerFindingOut]
    total: int
    status: str


@router.get("/containers", response_model=ContainerPage)
def scan_container_findings(
    scan_id: uuid.UUID,
    membership: Viewer,
    db: DB,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> ContainerPage:
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    query = select(ContainerFinding).where(ContainerFinding.scan_id == scan.id)
    order = (
        case(_LEVEL_RANK, value=ContainerFinding.severity, else_=9),
        ContainerFinding.path,
        ContainerFinding.line,
        ContainerFinding.id,
    )
    rows = db.scalars(query.order_by(*order).limit(limit).offset(offset)).all()
    return ContainerPage(
        items=[ContainerFindingOut.model_validate(r) for r in rows],
        total=_count(db, query),
        status=_status(scan.summary, "containers"),
    )


@router.get("/sbom", response_model=ComponentPage)
def scan_sbom(
    scan_id: uuid.UUID,
    membership: Viewer,
    db: DB,
    q: str | None = Query(None, max_length=100),
    license_category: LicenseCategory | None = None,
    package_type: str | None = Query(None, max_length=32),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> ComponentPage:
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    query = select(SbomComponent).where(SbomComponent.scan_id == scan.id)
    if q:
        text = func.lower(
            SbomComponent.name + " " + func.array_to_string(SbomComponent.licenses, " ")
        )
        query = query.where(text.like(_like(q), escape="\\"))
    if license_category:
        query = query.where(SbomComponent.license_category == license_category)
    if package_type:
        query = query.where(SbomComponent.package_type == package_type)
    order = (SbomComponent.name, SbomComponent.version, SbomComponent.id)
    rows = db.scalars(query.order_by(*order).limit(limit).offset(offset)).all()
    return ComponentPage(
        items=[ComponentOut.model_validate(r) for r in rows],
        total=_count(db, query),
        status=_status(scan.summary, "sbom"),
    )


@router.get("/sbom/export", response_class=FileResponse)
def export_sbom(
    scan_id: uuid.UUID,
    membership: Viewer,
    db: DB,
    format: Literal["cyclonedx", "spdx"] = "cyclonedx",
) -> FileResponse:
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    storage = get_storage()
    key = sbom_key(str(scan.organization_id), str(scan.id), format)
    if _status(scan.summary, "sbom") not in ("complete", "incomplete") or not storage.exists(key):
        raise not_found("SBOM")
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", scan.repository.name).strip("-.") or "repository"
    return FileResponse(
        storage.local_path(key),
        media_type="application/json",
        filename=f"{name}-{str(scan.id)[:8]}.{SBOM_FILES[format]}",
    )
