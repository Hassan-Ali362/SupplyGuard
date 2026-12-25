"""Policies, scan-to-scan changes, the timeline, automatic scans and notifications."""

import hashlib
import hmac
import json
import re
import secrets
import statistics
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from supplyguard.api.deps import DB, Admin, Member, Viewer, audit
from supplyguard.api.errors import AppError, not_found
from supplyguard.api.routes.findings import FINISHED, _scan_or_404
from supplyguard.api.routes.repositories import _get_repo
from supplyguard.config import get_settings
from supplyguard.logging import log
from supplyguard.models import (
    Dependency,
    Finding,
    Notification,
    Policy,
    PolicyResult,
    Repository,
    Scan,
    SourceType,
)
from supplyguard.monitoring import changes, policies, schedule
from supplyguard.security import ratelimit
from supplyguard.security.ratelimit import get_redis

router = APIRouter(tags=["monitoring"])

_MAX_POLICIES = 50
_TIMELINE = 60


class _ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# -- Policies --------------------------------------------------------------------------


class PolicyIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field("", max_length=500)
    rule: Literal[
        "vulnerabilities",
        "malicious_packages",
        "licenses",
        "packages",
        "pinned_versions",
        "secrets",
        "code",
        "containers",
        "risk_score",
    ]
    config: dict[str, Any] = {}
    outcome: Literal["fail", "review"]
    severity: Literal["critical", "high", "medium", "low"]
    enabled: bool = True

    @model_validator(mode="after")
    def _config_fits_rule(self) -> "PolicyIn":
        self.name = self.name.strip()
        if not self.name:
            raise ValueError("a name is needed")
        try:
            self.config = policies.RULES[self.rule].config.model_validate(self.config).model_dump()
        except ValidationError as exc:
            first = exc.errors()[0]
            where = ".".join(str(p) for p in first["loc"])
            raise ValueError(f"config.{where}: {first['msg']}") from exc
        return self


class PolicyOut(_ORM):
    id: uuid.UUID
    name: str
    description: str
    rule: str
    config: dict[str, Any]
    outcome: str
    severity: str
    enabled: bool
    updated_at: datetime


class PolicyResultOut(_ORM):
    id: uuid.UUID
    policy_id: uuid.UUID | None
    policy: dict[str, Any]
    result: str
    message: str
    remediation: str
    evidence: list[str]
    violations: int
    created_at: datetime


class ScanPolicies(BaseModel):
    verdict: str | None
    results: list[PolicyResultOut]
    # Policies were added, edited, removed or switched since these results were stored.
    outdated: bool


def _policy(db: Session, org_id: uuid.UUID, policy_id: uuid.UUID) -> Policy:
    policy = db.get(Policy, policy_id)
    if policy is None or policy.organization_id != org_id:
        raise not_found("Policy")
    return policy


def _save(db: Session) -> None:
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise AppError(409, "name_taken", "A policy with this name already exists") from exc


def _audit_policy(db: Session, request: Request, action: str, membership: Any, p: Policy) -> None:
    audit(
        db,
        request,
        f"policy.{action}",
        user=membership.user,
        org_id=p.organization_id,
        target_type="policy",
        target_id=p.id,
        **policies.snapshot(p),
        enabled=p.enabled,
    )


@router.get("/orgs/{org_id}/policies", response_model=list[PolicyOut])
def list_policies(membership: Viewer, db: DB) -> list[Policy]:
    return list(
        db.scalars(
            select(Policy)
            .where(Policy.organization_id == membership.organization_id)
            .order_by(Policy.created_at, Policy.name)
        )
    )


def _add_policy(db: Session, request: Request, membership: Any, body: PolicyIn) -> Policy:
    org_id = membership.organization_id
    held = db.scalar(
        select(func.count()).select_from(Policy).where(Policy.organization_id == org_id)
    )
    if held >= _MAX_POLICIES:
        raise AppError(409, "too_many", f"A workspace can have {_MAX_POLICIES} policies")
    policy = Policy(id=uuid.uuid4(), organization_id=org_id, **body.model_dump())
    db.add(policy)
    _audit_policy(db, request, "created", membership, policy)
    return policy


@router.post("/orgs/{org_id}/policies", response_model=PolicyOut, status_code=201)
def create_policy(body: PolicyIn, membership: Admin, db: DB, request: Request) -> Policy:
    policy = _add_policy(db, request, membership, body)
    _save(db)
    db.refresh(policy)
    return policy


@router.post("/orgs/{org_id}/policies/starter", response_model=list[PolicyOut], status_code=201)
def add_starter(membership: Admin, db: DB, request: Request) -> list[Policy]:
    """Add the suggested policies that are not there yet, by name."""
    have = {p.name for p in list_policies(membership, db)}
    for entry in policies.STARTER:
        if entry["name"] not in have:
            _add_policy(db, request, membership, PolicyIn(**entry))
            db.flush()
    _save(db)
    return list_policies(membership, db)


@router.put("/orgs/{org_id}/policies/{policy_id}", response_model=PolicyOut)
def update_policy(
    policy_id: uuid.UUID, body: PolicyIn, membership: Admin, db: DB, request: Request
) -> Policy:
    policy = _policy(db, membership.organization_id, policy_id)
    for key, value in body.model_dump().items():
        setattr(policy, key, value)
    _audit_policy(db, request, "updated", membership, policy)
    _save(db)
    db.refresh(policy)
    return policy


@router.delete("/orgs/{org_id}/policies/{policy_id}", status_code=204)
def delete_policy(policy_id: uuid.UUID, membership: Admin, db: DB, request: Request) -> None:
    """Results already recorded for scans are kept."""
    policy = _policy(db, membership.organization_id, policy_id)
    _audit_policy(db, request, "deleted", membership, policy)
    db.delete(policy)
    db.commit()


def _scan_policies(db: Session, scan: Scan) -> ScanPolicies:
    results = policies.results_of(db, scan.id)
    enabled = {
        str(p.id): policies.snapshot(p)
        for p in db.scalars(
            select(Policy).where(
                Policy.organization_id == scan.organization_id, Policy.enabled.is_(True)
            )
        )
    }
    if scan.repository.source_type == SourceType.IMAGE:
        enabled = {i: p for i, p in enabled.items() if policies.RULES[p["rule"]].images}
    judged = {str(r.policy_id): r.policy for r in results if r.policy_id}
    return ScanPolicies(
        verdict=policies.verdict(results),
        results=[PolicyResultOut.model_validate(r) for r in results],
        outdated=judged != enabled or any(r.policy_id is None for r in results),
    )


@router.get("/orgs/{org_id}/scans/{scan_id}/policies", response_model=ScanPolicies)
def scan_policies(scan_id: uuid.UUID, membership: Viewer, db: DB) -> ScanPolicies:
    return _scan_policies(db, _scan_or_404(db, membership.organization_id, scan_id))


@router.post("/orgs/{org_id}/scans/{scan_id}/policies", response_model=ScanPolicies)
def evaluate_again(
    scan_id: uuid.UUID, membership: Member, db: DB, request: Request
) -> ScanPolicies:
    """Judge a scan by the policies as they are now."""
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    if scan.status not in FINISHED:
        raise AppError(409, "not_ready", "This scan has no results yet")
    for old in db.scalars(
        select(PolicyResult).where(
            PolicyResult.scan_id == scan.id, PolicyResult.policy_id.is_(None)
        )
    ):
        db.delete(old)
    policies.store_verdict(scan, policies.evaluate(db, scan))
    audit(
        db,
        request,
        "policy.evaluated",
        user=membership.user,
        org_id=scan.organization_id,
        target_type="scan",
        target_id=scan.id,
    )
    db.commit()
    return _scan_policies(db, scan)


# -- Changes and timeline ----------------------------------------------------------------


class ChangesOut(BaseModel):
    base_scan_id: uuid.UUID | None  # None: nothing to compare with
    base_created_at: datetime | None = None
    changes: dict[str, Any] | None = None
    truncated: bool = False


_LIST = 200


def _cut(value: Any) -> tuple[Any, bool]:
    """Shorten long lists for the answer; the counts are given separately."""
    if isinstance(value, list):
        return value[:_LIST], len(value) > _LIST
    if isinstance(value, dict):
        parts = {k: _cut(v) for k, v in value.items()}
        return {k: v for k, (v, _) in parts.items()}, any(c for _, c in parts.values())
    return value, False


@router.get("/orgs/{org_id}/scans/{scan_id}/changes", response_model=ChangesOut)
def scan_changes(
    scan_id: uuid.UUID, membership: Viewer, db: DB, base: uuid.UUID | None = None
) -> ChangesOut:
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    if base is None:
        other = changes.previous(db, scan)
        if other is None:
            return ChangesOut(base_scan_id=None)
    else:
        other = _scan_or_404(db, membership.organization_id, base)
        if other.repository_id != scan.repository_id or other.id == scan.id:
            raise not_found("Scan")
    for s in (scan, other):
        if s.status not in FINISHED:
            raise AppError(409, "not_ready", "This scan has no results yet")
    full = changes.compare_scans(db, other, scan)
    shown, cut = _cut(full)
    return ChangesOut(
        base_scan_id=other.id,
        base_created_at=other.created_at,
        changes=shown | {"counts": changes.counts(full)},
        truncated=cut,
    )


class TimelinePoint(BaseModel):
    scan_id: uuid.UUID
    created_at: datetime
    status: str
    trigger: str
    commit_sha: str | None
    risk_score: int | None
    risk_rating: str | None
    score_is_lower_bound: bool
    by_severity: dict[str, int] | None  # None: vulnerabilities were not checked
    packages: int | None
    policies: dict[str, Any] | None
    changes: dict[str, Any] | None


class Remediation(BaseModel):
    seen: int  # distinct findings in the scans looked at
    open: int
    resolved: int
    median_days_to_resolve: float | None
    oldest_open_days: int | None


class Timeline(BaseModel):
    points: list[TimelinePoint]  # oldest first
    truncated: bool
    remediation: Remediation | None


def _remediation(db: Session, scans: list[Scan]) -> Remediation | None:
    """Follows each (package, advisory) through the scans whose check completed."""
    usable = [
        s
        for s in scans
        if ((s.summary or {}).get("vulnerabilities") or {}).get("status") == "complete"
    ]
    if not usable:
        return None
    present: dict[uuid.UUID, set[tuple[str, str, str]]] = {s.id: set() for s in usable}
    for scan_id, ecosystem, name, advisory in db.execute(
        select(Finding.scan_id, Dependency.ecosystem, Dependency.name, Finding.advisory_id)
        .join(Dependency, Dependency.id == Finding.dependency_id)
        .where(Finding.scan_id.in_(present))
        .distinct()
    ):
        present[scan_id].add((ecosystem, name, advisory))
    since: dict[tuple[str, str, str], datetime] = {}
    seen: set[tuple[str, str, str]] = set()
    days: list[float] = []
    for scan in usable:
        now = present[scan.id]
        for key in now - since.keys():
            since[key] = scan.created_at
        for key in since.keys() - now:
            days.append((scan.created_at - since.pop(key)).total_seconds() / 86400)
        seen |= now
    oldest = min(since.values(), default=None)
    return Remediation(
        seen=len(seen),
        open=len(since),
        resolved=len(seen - since.keys()),
        median_days_to_resolve=round(statistics.median(days), 1) if days else None,
        oldest_open_days=(datetime.now(UTC) - oldest).days if oldest else None,
    )


@router.get("/orgs/{org_id}/repositories/{repo_id}/timeline", response_model=Timeline)
def timeline(repo_id: uuid.UUID, membership: Viewer, db: DB) -> Timeline:
    repo = _get_repo(db, membership, repo_id)
    found = db.scalars(
        select(Scan)
        .where(Scan.repository_id == repo.id, Scan.status.in_(FINISHED))
        .order_by(Scan.created_at.desc())
        .limit(_TIMELINE + 1)
    ).all()
    scans = list(reversed(found[:_TIMELINE]))
    points = []
    for s in scans:
        summary = s.summary or {}
        vulns = summary.get("vulnerabilities") or {}
        points.append(
            TimelinePoint(
                scan_id=s.id,
                created_at=s.created_at,
                status=s.status,
                trigger=s.trigger,
                commit_sha=s.commit_sha,
                risk_score=s.risk_score,
                risk_rating=s.risk_rating,
                score_is_lower_bound=(summary.get("risk") or {}).get("coverage") == "lower_bound",
                by_severity=vulns.get("by_severity"),
                packages=(summary.get("dependencies") or {}).get("total"),
                policies=summary.get("policies"),
                changes=summary.get("changes"),
            )
        )
    return Timeline(
        points=points, truncated=len(found) > _TIMELINE, remediation=_remediation(db, scans)
    )


# -- Automatic scans ---------------------------------------------------------------------


class ScheduleIn(BaseModel):
    schedule: Literal["off", "daily", "weekly"]


class ScheduleOut(BaseModel):
    schedule: str
    next_scan_at: datetime | None


@router.put("/orgs/{org_id}/repositories/{repo_id}/schedule", response_model=ScheduleOut)
def set_schedule(
    repo_id: uuid.UUID, body: ScheduleIn, membership: Member, db: DB, request: Request
) -> ScheduleOut:
    repo = _get_repo(db, membership, repo_id)
    if body.schedule != repo.schedule:
        repo.schedule = body.schedule
        interval = schedule.INTERVALS.get(body.schedule)
        repo.next_scan_at = datetime.now(UTC) + interval if interval else None
        audit(
            db,
            request,
            "repository.schedule",
            user=membership.user,
            org_id=repo.organization_id,
            target_type="repository",
            target_id=repo.id,
            schedule=body.schedule,
        )
        db.commit()
    return ScheduleOut(schedule=repo.schedule, next_scan_at=repo.next_scan_at)


class WebhookOut(BaseModel):
    path: str  # below the address the API is reachable at
    secret: str  # shown once


@router.post("/orgs/{org_id}/repositories/{repo_id}/webhook", response_model=WebhookOut)
def enable_webhook(repo_id: uuid.UUID, membership: Admin, db: DB, request: Request) -> WebhookOut:
    """Create a new secret for GitHub's push notices; an earlier one stops working."""
    repo = _get_repo(db, membership, repo_id)
    if repo.source_type != SourceType.GITHUB:
        raise AppError(409, "wrong_source", "Only repositories imported from GitHub send notices")
    repo.webhook_secret = secrets.token_hex(32)
    _audit_webhook(db, request, membership, repo, "enabled")
    db.commit()
    return WebhookOut(path=f"/api/v1/hooks/github/{repo.id}", secret=repo.webhook_secret)


@router.delete("/orgs/{org_id}/repositories/{repo_id}/webhook", status_code=204)
def disable_webhook(repo_id: uuid.UUID, membership: Admin, db: DB, request: Request) -> None:
    repo = _get_repo(db, membership, repo_id)
    if repo.webhook_secret is not None:
        repo.webhook_secret = None
        _audit_webhook(db, request, membership, repo, "disabled")
        db.commit()


def _audit_webhook(
    db: Session, request: Request, membership: Any, repo: Repository, what: str
) -> None:
    audit(
        db,
        request,
        f"webhook.{what}",
        user=membership.user,
        org_id=repo.organization_id,
        target_type="repository",
        target_id=repo.id,
    )


def _signed(repo: Repository | None, body: bytes, signature: str) -> bool:
    # Compute a signature either way, so the time does not tell which ids exist.
    key = (repo.webhook_secret if repo else None) or "0" * 64
    expected = "sha256=" + hmac.new(key.encode(), body, hashlib.sha256).hexdigest()
    same = hmac.compare_digest(expected.encode(), signature.encode("utf-8", "replace"))
    return same and repo is not None and repo.webhook_secret is not None


def _receive(db: Session, repo_id: uuid.UUID, headers: dict[str, str], body: bytes) -> str:
    repo = db.get(Repository, repo_id)
    if not _signed(repo, body, headers["signature"]):
        raise AppError(401, "bad_signature", "Unknown repository or wrong signature")
    if headers["event"] == "ping":
        return "pong"
    if headers["event"] != "push":
        return "ignored: only pushes start a scan"
    try:
        data = json.loads(body)
        ref, commit = str(data["ref"]), str(data["after"])
        full_name = str(data["repository"]["full_name"])
        default = str(data["repository"]["default_branch"])
    except (ValueError, KeyError, TypeError) as exc:
        raise AppError(422, "bad_payload", "Not a GitHub push notice in JSON format") from exc
    if full_name.lower() != f"{repo.github_owner}/{repo.github_repo}".lower():
        raise AppError(422, "wrong_repository", "The notice is about another repository")
    if ref != f"refs/heads/{repo.github_ref or default}":
        return "ignored: another branch or a tag"
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or commit == "0" * 40:
        return "ignored: the branch was deleted"
    ratelimit.hit("webhook", str(repo.id), get_settings().rate_webhook)
    # GitHub can send a notice twice, and people can resend one.
    if not get_redis().set(f"hook:{repo.id}:{commit}", 1, nx=True, ex=600):
        return "ignored: already received"
    waiting = db.scalar(
        select(Scan.id).where(Scan.repository_id == repo.id, Scan.status == "queued").limit(1)
    )
    if waiting:  # it has not fetched the code yet, so it will include this push
        return "ignored: a scan is already waiting"
    scan = schedule.new_scan(db, repo, None, trigger="webhook")
    db.commit()
    schedule.start(db, scan)
    log.info("scan.pushed", scan_id=str(scan.id))
    return "scan started"


@router.post("/hooks/github/{repo_id}", status_code=202)
async def github_webhook(repo_id: uuid.UUID, request: Request, db: DB) -> dict[str, str]:
    """GitHub calls this. The signature is the only credential; the repository's code is
    fetched from GitHub as usual, never taken from the notice."""
    from starlette.concurrency import run_in_threadpool

    body = await request.body()
    headers = {
        "signature": request.headers.get("x-hub-signature-256", ""),
        "event": request.headers.get("x-github-event", ""),
    }
    return {"result": await run_in_threadpool(_receive, db, repo_id, headers, body)}


# -- Notifications -----------------------------------------------------------------------


class NotificationOut(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    repository_id: uuid.UUID
    repository: str
    kind: str
    level: str
    title: str
    details: list[str]
    created_at: datetime
    unread: bool


class NotificationPage(BaseModel):
    items: list[NotificationOut]
    unread: int


@router.get("/orgs/{org_id}/notifications", response_model=NotificationPage)
def notifications(
    membership: Viewer, db: DB, limit: int = Query(50, ge=1, le=200)
) -> NotificationPage:
    seen = membership.notifications_seen_at
    mine = Notification.organization_id == membership.organization_id
    unread = select(func.count()).select_from(Notification).where(mine)
    if seen is not None:
        unread = unread.where(Notification.created_at > seen)
    rows = db.execute(
        select(Notification, Repository.id, Repository.name)
        .join(Scan, Scan.id == Notification.scan_id)
        .join(Repository, Repository.id == Scan.repository_id)
        .where(mine)
        .order_by(Notification.created_at.desc(), Notification.id)
        .limit(limit)
    )
    fields = ("id", "scan_id", "kind", "level", "title", "details", "created_at")
    return NotificationPage(
        items=[
            NotificationOut(
                **{f: getattr(n, f) for f in fields},
                repository_id=repo_id,
                repository=name,
                unread=seen is None or n.created_at > seen,
            )
            for n, repo_id, name in rows
        ],
        unread=db.scalar(unread) or 0,
    )


@router.post("/orgs/{org_id}/notifications/seen", status_code=204)
def mark_seen(membership: Viewer, db: DB) -> None:
    membership.notifications_seen_at = datetime.now(UTC)
    db.commit()
