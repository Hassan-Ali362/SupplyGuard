"""AI analyst: questions about a scan, answered from its recorded facts.

The model gets no tools and its answer is only ever shown as text. Findings, scores and
policies are never changed by it."""

import uuid
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from supplyguard.analyst import report
from supplyguard.analyst.evidence import collect
from supplyguard.analyst.provider import NotConfigured, Provider, ProviderError, get_provider
from supplyguard.analyst.service import ask
from supplyguard.api.deps import DB, CurrentUser, Member, Viewer, audit
from supplyguard.api.errors import AppError, not_found
from supplyguard.api.routes.findings import FINISHED, _scan_or_404
from supplyguard.config import get_settings
from supplyguard.models import AnalystAnswer, Dependency, Finding, Scan, Simulation
from supplyguard.security import ratelimit

router = APIRouter(tags=["analyst"])

Kind = Literal["question", "summary", "priorities", "score", "finding", "simulation", "report"]
_TITLES = {
    "summary": "Summarise this project's security",
    "priorities": "What should be fixed first?",
    "score": "Explain the risk score",
    "report": "Write a report commentary",
}
_HISTORY = 2


class AnalystStatus(BaseModel):
    configured: bool
    reason: str | None = None
    provider: str | None = None
    host: str | None = None
    model: str | None = None


class AskIn(BaseModel):
    kind: Kind
    question: str = Field("", max_length=1000)
    finding_id: uuid.UUID | None = None
    simulation_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def _complete(self) -> "AskIn":
        if self.kind == "question" and not self.question.strip():
            raise ValueError("a question is needed")
        if self.kind == "finding" and self.finding_id is None:
            raise ValueError("finding_id is needed")
        if self.kind == "simulation" and self.simulation_id is None:
            raise ValueError("simulation_id is needed")
        return self


class AnswerOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    kind: str
    question: str
    answer: str
    evidence: list[dict[str, Any]]
    checks: dict[str, Any]
    provider: str
    model: str
    truncated: bool
    created_at: datetime


def _provider() -> Provider:
    """Replaced in tests."""
    return get_provider()


@router.get("/meta/analyst", response_model=AnalystStatus)
def status(_: CurrentUser) -> AnalystStatus:
    try:
        provider = _provider()
    except NotConfigured as exc:
        return AnalystStatus(configured=False, reason=str(exc))
    return AnalystStatus(
        configured=True, provider=provider.label, host=provider.host, model=provider.model
    )


def _finished(db: Session, org_id: uuid.UUID, scan_id: uuid.UUID) -> Scan:
    scan = _scan_or_404(db, org_id, scan_id)
    if scan.status not in FINISHED:
        raise AppError(409, "not_ready", "This scan has no results yet")
    return scan


@router.post("/orgs/{org_id}/scans/{scan_id}/analyst", response_model=AnswerOut, status_code=201)
def create(
    scan_id: uuid.UUID, body: AskIn, membership: Member, db: DB, request: Request
) -> AnalystAnswer:
    scan = _finished(db, membership.organization_id, scan_id)
    title = _TITLES.get(body.kind) or body.question.strip()
    finding = simulation = None
    if body.kind == "finding":
        finding = db.get(Finding, body.finding_id)
        if finding is None or finding.scan_id != scan.id:
            raise not_found("Finding")
        dep = db.get_one(Dependency, finding.dependency_id)
        title = f"Explain the findings of {dep.name}@{dep.version}"
    if body.kind == "simulation":
        simulation = db.get(Simulation, body.simulation_id)
        if simulation is None or simulation.scan_id != scan.id or not simulation.result:
            raise not_found("Simulation")
        title = "Explain the what-if result"
    try:
        provider = _provider()
    except NotConfigured as exc:
        raise AppError(503, "analyst_off", f"The AI analyst is not set up: {exc}") from exc
    ratelimit.hit("analyst", str(membership.user_id), get_settings().rate_analyst)

    evidence = collect(
        db,
        scan,
        question=body.question,
        finding=finding,
        simulation=simulation,
        limit=get_settings().llm_evidence_chars,
    )
    history: list[tuple[str, str]] = []
    if body.kind == "question":
        earlier = db.scalars(
            select(AnalystAnswer)
            .where(AnalystAnswer.scan_id == scan.id, AnalystAnswer.created_by == membership.user_id)
            .order_by(AnalystAnswer.created_at.desc())
            .limit(_HISTORY)
        ).all()
        history = [(a.question, a.answer) for a in reversed(earlier)]
    org_id, user = membership.organization_id, membership.user
    db.commit()  # do not hold a transaction open while waiting for the provider
    try:
        answer = ask(
            provider,
            evidence,
            kind=body.kind,
            question=body.question.strip(),
            history=history,
        )
    except ProviderError as exc:
        raise AppError(502, "analyst_failed", str(exc)) from exc
    row = AnalystAnswer(
        organization_id=org_id,
        scan_id=scan_id,
        created_by=user.id,
        kind=body.kind,
        question=title,
        answer=answer.text.replace("\x00", ""),
        evidence=[f.as_dict() for f in evidence.facts],
        checks={**answer.check, "left_out": evidence.left_out},
        provider=provider.label,
        model=answer.model,
        truncated=answer.truncated,
    )
    db.add(row)
    db.flush()
    audit(
        db,
        request,
        "analyst.asked",
        user=user,
        org_id=org_id,
        target_type="scan",
        target_id=scan_id,
        kind=body.kind,
        provider=provider.label,
    )
    db.commit()
    db.refresh(row)
    return row


@router.get("/orgs/{org_id}/scans/{scan_id}/analyst", response_model=list[AnswerOut])
def history(scan_id: uuid.UUID, membership: Viewer, db: DB) -> list[AnalystAnswer]:
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    return list(
        db.scalars(
            select(AnalystAnswer)
            .where(AnalystAnswer.scan_id == scan.id)
            .order_by(AnalystAnswer.created_at.desc())
            .limit(30)
        )
    )


@router.get("/orgs/{org_id}/scans/{scan_id}/report.md", response_class=PlainTextResponse)
def download_report(
    scan_id: uuid.UUID, membership: Viewer, db: DB, commentary: uuid.UUID | None = None
) -> PlainTextResponse:
    """Works without a language model: only the optional commentary comes from one."""
    scan = _finished(db, membership.organization_id, scan_id)
    note = None
    if commentary is not None:
        note = db.get(AnalystAnswer, commentary)
        if note is None or note.scan_id != scan.id:
            raise not_found("Commentary")
    return PlainTextResponse(
        report.build(db, scan, note),
        media_type="text/markdown",
        headers={"Content-Disposition": 'attachment; filename="supplyguard-report.md"'},
    )
