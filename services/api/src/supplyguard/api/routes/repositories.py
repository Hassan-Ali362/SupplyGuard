import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, File, Form, Request, UploadFile
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from supplyguard.api.deps import DB, Admin, CurrentUser, Member, Viewer, audit
from supplyguard.api.errors import AppError, not_found
from supplyguard.api.schemas import (
    CreatedOut,
    GitHubImportIn,
    RepositoryDetail,
    RepositoryOut,
    ScanBrief,
    validate_repo_name,
)
from supplyguard.config import get_settings
from supplyguard.ingestion.github import parse_github_url
from supplyguard.ingestion.uploads import StoredArchive, store_zip_upload
from supplyguard.logging import log
from supplyguard.models import Membership, Repository, Scan, ScanEvent, ScanStatus, SourceType, User
from supplyguard.scanning import dispatch
from supplyguard.scanning.scanners import SBOM_FILES
from supplyguard.security import ratelimit
from supplyguard.storage import get_storage, sbom_key

router = APIRouter(prefix="/orgs/{org_id}/repositories", tags=["repositories"])


def _get_repo(db: Session, membership: Membership, repo_id: uuid.UUID) -> Repository:
    repo = db.scalar(
        select(Repository).where(
            Repository.id == repo_id, Repository.organization_id == membership.organization_id
        )
    )
    if repo is None:
        raise not_found("Repository")
    return repo


def _new_scan(
    db: Session, repo: Repository, user: User, archive: StoredArchive | None = None
) -> Scan:
    scan = Scan(
        organization_id=repo.organization_id,
        repository_id=repo.id,
        triggered_by_id=user.id,
        status=ScanStatus.QUEUED,
        source_ref=repo.github_ref,
        archive_key=archive.key if archive else None,
        archive_sha256=archive.sha256 if archive else None,
        archive_bytes=archive.size if archive else None,
        summary={},
    )
    db.add(scan)
    db.flush()
    db.add(ScanEvent(scan_id=scan.id, stage="setup", message="Scan queued", data={}))
    return scan


def _dispatch(db: Session, scan: Scan) -> None:
    """Enqueue after commit. If the queue is down, say so on the scan instead of
    leaving it queued forever."""
    try:
        dispatch.enqueue_scan(scan.id)
    except Exception:
        log.exception("scan.enqueue_failed", scan_id=str(scan.id))
        scan.status = ScanStatus.FAILED
        scan.error_code = "queue_unavailable"
        scan.error_message = "The scan could not be queued because the job queue is unavailable"
        scan.finished_at = datetime.now(UTC)
        db.commit()


def _add_repo(db: Session, repo: Repository) -> None:
    db.add(repo)
    try:
        db.flush()  # the unique (organization_id, name) constraint fires here
    except IntegrityError as exc:
        db.rollback()
        raise AppError(409, "name_taken", "A repository with this name already exists") from exc


def _with_latest(db: Session, repos: list[Repository]) -> list[RepositoryOut]:
    if not repos:
        return []
    latest = {
        s.repository_id: s
        for s in db.scalars(
            select(Scan)
            .where(Scan.repository_id.in_([r.id for r in repos]))
            .ext(distinct_on(Scan.repository_id))
            .order_by(Scan.repository_id, Scan.created_at.desc())
        )
    }
    out = []
    for r in repos:
        item = RepositoryOut.model_validate(r)
        if (s := latest.get(r.id)) is not None:
            item.latest_scan = ScanBrief.model_validate(s)
        out.append(item)
    return out


@router.get("", response_model=list[RepositoryOut])
def list_repositories(membership: Viewer, db: DB) -> list[RepositoryOut]:
    repos = db.scalars(
        select(Repository)
        .where(Repository.organization_id == membership.organization_id)
        .order_by(Repository.updated_at.desc())
    ).all()
    return _with_latest(db, list(repos))


@router.post("/github", response_model=CreatedOut, status_code=201)
def import_github(
    body: GitHubImportIn, request: Request, membership: Member, user: CurrentUser, db: DB
) -> CreatedOut:
    ratelimit.hit("scan-create", str(user.id), get_settings().rate_scan_create)
    ref = parse_github_url(body.url)
    repo = Repository(
        organization_id=membership.organization_id,
        name=body.name or ref.full_name,
        source_type=SourceType.GITHUB,
        github_owner=ref.owner,
        github_repo=ref.repo,
        github_ref=ref.ref,
        created_by_id=user.id,
    )
    _add_repo(db, repo)
    scan = _new_scan(db, repo, user)
    audit(
        db,
        request,
        "repository.created",
        user=user,
        org_id=repo.organization_id,
        target_type="repository",
        target_id=repo.id,
        source="github",
        github=ref.full_name,
    )
    db.commit()
    _dispatch(db, scan)
    return CreatedOut(
        repository=RepositoryOut.model_validate(repo), scan=ScanBrief.model_validate(scan)
    )


@router.post("/upload", response_model=CreatedOut, status_code=201)
def upload_zip(
    request: Request,
    membership: Member,
    user: CurrentUser,
    db: DB,
    file: UploadFile = File(...),
    name: str = Form(...),
) -> CreatedOut:
    ratelimit.hit("scan-create", str(user.id), get_settings().rate_scan_create)
    try:
        name = validate_repo_name(name)
    except ValueError as exc:
        raise AppError(422, "validation_error", str(exc)) from exc
    if db.scalar(
        select(func.count())
        .select_from(Repository)
        .where(Repository.organization_id == membership.organization_id, Repository.name == name)
    ):
        raise AppError(409, "name_taken", "A repository with this name already exists")

    archive = store_zip_upload(file.file, membership.organization_id)
    repo = Repository(
        organization_id=membership.organization_id,
        name=name,
        source_type=SourceType.ZIP,
        created_by_id=user.id,
    )
    _add_repo(db, repo)
    scan = _new_scan(db, repo, user, archive)
    audit(
        db,
        request,
        "repository.created",
        user=user,
        org_id=repo.organization_id,
        target_type="repository",
        target_id=repo.id,
        source="zip",
        sha256=archive.sha256,
        bytes=archive.size,
    )
    db.commit()
    _dispatch(db, scan)
    return CreatedOut(
        repository=RepositoryOut.model_validate(repo), scan=ScanBrief.model_validate(scan)
    )


@router.get("/{repo_id}", response_model=RepositoryDetail)
def get_repository(repo_id: uuid.UUID, membership: Viewer, db: DB) -> RepositoryDetail:
    repo = _get_repo(db, membership, repo_id)
    scans = db.scalars(
        select(Scan).where(Scan.repository_id == repo.id).order_by(Scan.created_at.desc()).limit(50)
    ).all()
    briefs = [ScanBrief.model_validate(s) for s in scans]
    base = RepositoryOut.model_validate(repo).model_dump(exclude={"latest_scan"})
    return RepositoryDetail(**base, scans=briefs, latest_scan=briefs[0] if briefs else None)


@router.post("/{repo_id}/scans", response_model=ScanBrief, status_code=201)
def rescan(
    repo_id: uuid.UUID, request: Request, membership: Member, user: CurrentUser, db: DB
) -> ScanBrief:
    """Re-scan. GitHub repositories are fetched fresh; ZIP repositories re-use the most
    recent uploaded archive (upload a new version with /scans/upload)."""
    ratelimit.hit("scan-create", str(user.id), get_settings().rate_scan_create)
    repo = _get_repo(db, membership, repo_id)
    archive = None
    if repo.source_type == SourceType.ZIP:
        last = db.scalar(
            select(Scan)
            .where(Scan.repository_id == repo.id, Scan.archive_key.is_not(None))
            .order_by(Scan.created_at.desc())
            .limit(1)
        )
        if last is None or not get_storage().exists(last.archive_key or ""):
            raise AppError(
                409, "archive_missing", "No stored archive to re-scan; upload a new version"
            )
        archive = StoredArchive(
            key=last.archive_key or "",
            sha256=last.archive_sha256 or "",
            size=last.archive_bytes or 0,
        )
    scan = _new_scan(db, repo, user, archive)
    audit(
        db,
        request,
        "scan.created",
        user=user,
        org_id=repo.organization_id,
        target_type="scan",
        target_id=scan.id,
    )
    db.commit()
    _dispatch(db, scan)
    return ScanBrief.model_validate(scan)


@router.post("/{repo_id}/scans/upload", response_model=ScanBrief, status_code=201)
def upload_new_version(
    repo_id: uuid.UUID,
    request: Request,
    membership: Member,
    user: CurrentUser,
    db: DB,
    file: UploadFile = File(...),
) -> ScanBrief:
    ratelimit.hit("scan-create", str(user.id), get_settings().rate_scan_create)
    repo = _get_repo(db, membership, repo_id)
    if repo.source_type != SourceType.ZIP:
        raise AppError(
            409, "wrong_source", "This repository is imported from GitHub; use re-scan instead"
        )
    archive = store_zip_upload(file.file, membership.organization_id)
    scan = _new_scan(db, repo, user, archive)
    audit(
        db,
        request,
        "scan.created",
        user=user,
        org_id=repo.organization_id,
        target_type="scan",
        target_id=scan.id,
        sha256=archive.sha256,
    )
    db.commit()
    _dispatch(db, scan)
    return ScanBrief.model_validate(scan)


@router.delete("/{repo_id}", status_code=204)
def delete_repository(
    repo_id: uuid.UUID, request: Request, membership: Admin, user: CurrentUser, db: DB
) -> None:
    repo = _get_repo(db, membership, repo_id)
    keys = set(
        db.scalars(
            select(Scan.archive_key).where(
                Scan.repository_id == repo.id, Scan.archive_key.is_not(None)
            )
        )
    )
    scan_ids = db.scalars(select(Scan.id).where(Scan.repository_id == repo.id)).all()
    sbom_keys = [
        sbom_key(str(repo.organization_id), str(scan_id), fmt)
        for scan_id in scan_ids
        for fmt in SBOM_FILES
    ]
    audit(
        db,
        request,
        "repository.deleted",
        user=user,
        org_id=repo.organization_id,
        target_type="repository",
        target_id=repo.id,
        name=repo.name,
    )
    db.delete(repo)
    db.commit()
    # Archives are content-addressed and may be shared by other repositories' scans.
    storage = get_storage()
    for key in sbom_keys:
        storage.delete(key)
    for key in keys:
        if not db.scalar(select(func.count()).select_from(Scan).where(Scan.archive_key == key)):
            storage.delete(key)
