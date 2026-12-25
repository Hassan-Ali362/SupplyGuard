import uuid
from collections.abc import Callable
from typing import BinaryIO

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
from supplyguard.ingestion.uploads import StoredArchive, store_image_upload, store_zip_upload
from supplyguard.models import Membership, Repository, Scan, SourceType, User
from supplyguard.monitoring.schedule import last_archive, new_scan, start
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
    scan = new_scan(db, repo, user)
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
    start(db, scan)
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
    return _create_from_upload(
        request,
        membership,
        user,
        db,
        name,
        SourceType.ZIP,
        lambda org: store_zip_upload(file.file, org),
    )


@router.post("/image/upload", response_model=CreatedOut, status_code=201)
def upload_image(
    request: Request,
    membership: Member,
    user: CurrentUser,
    db: DB,
    file: UploadFile = File(...),
    name: str = Form(...),
) -> CreatedOut:
    """A container image exported with `docker save`."""
    return _create_from_upload(
        request,
        membership,
        user,
        db,
        name,
        SourceType.IMAGE,
        lambda org: store_image_upload(file.file, org),
    )


def _create_from_upload(
    request: Request,
    membership: Membership,
    user: User,
    db: Session,
    name: str,
    source: SourceType,
    store: Callable[[uuid.UUID], StoredArchive],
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

    archive = store(membership.organization_id)
    repo = Repository(
        organization_id=membership.organization_id,
        name=name,
        source_type=source,
        created_by_id=user.id,
    )
    _add_repo(db, repo)
    scan = new_scan(db, repo, user, archive)
    audit(
        db,
        request,
        "repository.created",
        user=user,
        org_id=repo.organization_id,
        target_type="repository",
        target_id=repo.id,
        source=str(source),
        sha256=archive.sha256,
        bytes=archive.size,
    )
    db.commit()
    start(db, scan)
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
    return RepositoryDetail(
        **base,
        scans=briefs,
        latest_scan=briefs[0] if briefs else None,
        schedule=repo.schedule,
        next_scan_at=repo.next_scan_at,
        webhook_enabled=repo.webhook_secret is not None,
    )


@router.post("/{repo_id}/scans", response_model=ScanBrief, status_code=201)
def rescan(
    repo_id: uuid.UUID, request: Request, membership: Member, user: CurrentUser, db: DB
) -> ScanBrief:
    """Re-scan. GitHub repositories are fetched fresh; ZIP repositories re-use the most
    recent uploaded archive (upload a new version with /scans/upload)."""
    ratelimit.hit("scan-create", str(user.id), get_settings().rate_scan_create)
    repo = _get_repo(db, membership, repo_id)
    archive = None
    if repo.source_type != SourceType.GITHUB:
        archive = last_archive(db, repo)
        if archive is None:
            raise AppError(
                409, "archive_missing", "No stored archive to re-scan; upload a new version"
            )
    scan = new_scan(db, repo, user, archive)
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
    start(db, scan)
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
    repo = _get_repo(db, membership, repo_id)
    if repo.source_type != SourceType.ZIP:
        raise AppError(409, "wrong_source", "New versions of this repository are not ZIP uploads")
    return _add_version(request, membership, user, db, repo, store_zip_upload, file)


@router.post("/{repo_id}/image/upload", response_model=ScanBrief, status_code=201)
def upload_new_image(
    repo_id: uuid.UUID,
    request: Request,
    membership: Member,
    user: CurrentUser,
    db: DB,
    file: UploadFile = File(...),
) -> ScanBrief:
    repo = _get_repo(db, membership, repo_id)
    if repo.source_type != SourceType.IMAGE:
        raise AppError(409, "wrong_source", "This is not a container image")
    return _add_version(request, membership, user, db, repo, store_image_upload, file)


def _add_version(
    request: Request,
    membership: Membership,
    user: User,
    db: Session,
    repo: Repository,
    store: Callable[[BinaryIO, uuid.UUID], StoredArchive],
    file: UploadFile,
) -> ScanBrief:
    ratelimit.hit("scan-create", str(user.id), get_settings().rate_scan_create)
    archive = store(file.file, membership.organization_id)
    scan = new_scan(db, repo, user, archive)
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
    start(db, scan)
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
