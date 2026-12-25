"""Creates scans: on request, on a schedule, and when GitHub reports a push."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from supplyguard.db import session_scope
from supplyguard.ingestion.uploads import StoredArchive
from supplyguard.logging import log
from supplyguard.models import Repository, Scan, ScanEvent, ScanStatus, SourceType, User
from supplyguard.scanning import dispatch
from supplyguard.storage import get_storage

INTERVALS = {"daily": timedelta(days=1), "weekly": timedelta(days=7)}
ACTIVE = (ScanStatus.QUEUED, ScanStatus.RUNNING)


def new_scan(
    db: Session,
    repo: Repository,
    user: User | None,
    archive: StoredArchive | None = None,
    trigger: str = "manual",
) -> Scan:
    scan = Scan(
        organization_id=repo.organization_id,
        repository_id=repo.id,
        triggered_by_id=user.id if user else None,
        trigger=trigger,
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


def start(db: Session, scan: Scan) -> None:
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


def last_archive(db: Session, repo: Repository) -> StoredArchive | None:
    last = db.scalar(
        select(Scan)
        .where(Scan.repository_id == repo.id, Scan.archive_key.is_not(None))
        .order_by(Scan.created_at.desc())
        .limit(1)
    )
    if last is None or not get_storage().exists(last.archive_key or ""):
        return None
    return StoredArchive(
        key=last.archive_key or "", sha256=last.archive_sha256 or "", size=last.archive_bytes or 0
    )


def is_busy(db: Session, repo: Repository) -> bool:
    return bool(
        db.scalar(
            select(Scan.id).where(Scan.repository_id == repo.id, Scan.status.in_(ACTIVE)).limit(1)
        )
    )


def start_due_scans() -> int:
    """Called regularly by the worker. A row lock keeps two workers from both starting it."""
    started = 0
    while True:
        with session_scope() as db:
            now = datetime.now(UTC)
            repo = db.scalar(
                select(Repository)
                .where(Repository.schedule.in_(INTERVALS), Repository.next_scan_at <= now)
                .order_by(Repository.next_scan_at)
                .limit(1)
                .with_for_update(skip_locked=True)
            )
            if repo is None:
                return started
            repo.next_scan_at = now + INTERVALS[repo.schedule]
            scan = None
            if not is_busy(db, repo):  # one is on its way already
                archive = None if repo.source_type == SourceType.GITHUB else last_archive(db, repo)
                if repo.source_type == SourceType.GITHUB or archive is not None:
                    scan = new_scan(db, repo, None, archive, trigger="schedule")
            db.commit()
            if scan is not None:
                start(db, scan)
                started += 1
                log.info("scan.scheduled", scan_id=str(scan.id))
