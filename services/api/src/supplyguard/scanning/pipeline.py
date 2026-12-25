"""Scan pipeline. Runs in a worker, never in the API process.

Each stage records real start/finish events; the UI's progress is derived only from
these. The extracted workspace is disposable and always deleted when the scan ends.
Repository code is never executed: every stage only reads files.
"""

import shutil
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from supplyguard.config import get_settings
from supplyguard.db import session_scope
from supplyguard.ingestion import IngestionError
from supplyguard.ingestion.github import GitHubClient, GitHubRepoRef
from supplyguard.ingestion.manifests import DetectedManifest, detect
from supplyguard.ingestion.zip_safety import Limits, extract_zip
from supplyguard.logging import log
from supplyguard.models import Scan, ScanEvent, ScanManifest, ScanStatus, SourceType
from supplyguard.monitoring.finish import finish_scan, notify_failure
from supplyguard.scanning.analysis import (
    analyse_dependencies,
    analyse_vulnerabilities,
    score_scan,
)
from supplyguard.scanning.containers import (
    analyse_image_packages,
    check_image_settings,
    scan_container_files,
)
from supplyguard.scanning.liveness import heartbeat, is_alive
from supplyguard.scanning.packages import assess_packages
from supplyguard.scanning.scanners import build_sbom, scan_code, scan_secrets
from supplyguard.storage import archive_key, get_storage

STAGES = (
    "fetch",
    "extract",
    "detect",
    "secrets",
    "code",
    "containers",
    "sbom",
    "dependencies",
    "vulnerabilities",
    "packages",
    "score",
)

# An exported container image has no source tree and no lockfiles.
IMAGE_STAGES = ("fetch", "sbom", "containers", "vulnerabilities")

INTERRUPTED = "The scan was interrupted because its worker stopped. Start a new scan to retry."


def _event(
    db: Session, scan: Scan, stage: str, message: str, level: str = "info", **data: Any
) -> None:
    db.add(ScanEvent(scan_id=scan.id, stage=stage, level=level, message=message, data=data))


@contextmanager
def _stage(db: Session, scan: Scan, name: str) -> Iterator[None]:
    scan.current_stage = name
    _event(db, scan, name, f"{name.capitalize()} started")
    db.commit()
    started = time.monotonic()
    yield
    scan.stages_done += 1
    _event(
        db,
        scan,
        name,
        f"{name.capitalize()} completed",
        duration_ms=int((time.monotonic() - started) * 1000),
    )
    db.commit()


def _fail(db: Session, scan: Scan, code: str, message: str) -> None:
    db.rollback()
    scan.status = ScanStatus.FAILED
    scan.error_code = code
    scan.error_message = message
    scan.finished_at = datetime.now(UTC)
    _event(db, scan, scan.current_stage or "setup", message, level="error", code=code)
    notify_failure(db, scan)
    db.commit()


def _abandoned(scan: Scan) -> bool:
    """A scan running longer than the hard time limit cannot have a live worker."""
    hard_limit = timedelta(seconds=get_settings().scan_time_limit_seconds + 60)
    return scan.started_at is None or datetime.now(UTC) - scan.started_at > hard_limit


def recover_scans() -> list[uuid.UUID]:
    """Run at worker start-up. Fails scans whose worker died, and returns queued scans
    so they can be re-enqueued: their queue messages may have been lost (e.g. Redis was
    reset). Duplicates are harmless because run_scan claims atomically."""
    requeue: list[uuid.UUID] = []
    with session_scope() as db:
        for scan in db.scalars(
            select(Scan).where(Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]))
        ):
            if scan.status == ScanStatus.QUEUED:
                requeue.append(scan.id)
            elif _abandoned(scan):
                _fail(db, scan, "worker_lost", INTERRUPTED)
    return requeue


def fail_dead_scans(suspects: set[uuid.UUID]) -> set[uuid.UUID]:
    """Fail running scans that nothing is working on any more. Call it repeatedly, passing
    back the returned set: a scan is only failed when its heartbeat is missing on two
    checks in a row, so one that is just resuming (the computer slept) is left alone."""
    missing: set[uuid.UUID] = set()
    with session_scope() as db:
        running = db.scalars(select(Scan.id).where(Scan.status == ScanStatus.RUNNING)).all()
        for scan_id in running:
            if is_alive(scan_id) is not False:
                continue
            if scan_id not in suspects:
                missing.add(scan_id)
                continue
            scan = db.scalar(
                select(Scan)
                .where(Scan.id == scan_id, Scan.status == ScanStatus.RUNNING)
                .with_for_update(skip_locked=True)
            )
            if scan is not None:
                log.warning("scan.worker_lost", scan_id=str(scan_id))
                _fail(db, scan, "worker_lost", INTERRUPTED)
    return missing


def run_scan(scan_id: uuid.UUID) -> None:
    settings = get_settings()
    workspace = settings.workspace_root / str(scan_id)

    with session_scope() as db:
        # Atomic claim: of any duplicate deliveries (redelivery, recovery re-queue),
        # exactly one moves the scan out of QUEUED and runs it.
        claimed = db.execute(
            update(Scan)
            .where(Scan.id == scan_id, Scan.status == ScanStatus.QUEUED)
            .values(status=ScanStatus.RUNNING, started_at=func.now(), stages_total=len(STAGES))
        ).rowcount
        db.commit()
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        if not claimed:
            if scan.status == ScanStatus.RUNNING and _abandoned(scan):
                # Redelivered after the worker running it died. Close it out rather than
                # leaving it "running" forever.
                _fail(db, scan, "worker_lost", INTERRUPTED)
            return
        log.info("scan.started", scan_id=str(scan_id))

        with heartbeat(scan_id):
            _run_stages(db, scan, workspace)


def _run_stages(db: Session, scan: Scan, workspace: Path) -> None:
    try:
        shutil.rmtree(workspace, ignore_errors=True)
        workspace.mkdir(parents=True)
        if scan.repository.source_type == SourceType.IMAGE:
            _run_image_stages(db, scan, workspace)
            return
        with _stage(db, scan, "fetch"):
            _fetch(db, scan, workspace)
        with _stage(db, scan, "extract"):
            source_root = _extract(db, scan, workspace)
        with _stage(db, scan, "detect"):
            manifests = _detect(db, scan, source_root)
        with _stage(db, scan, "secrets"):
            secrets_complete = scan_secrets(db, scan)
        with _stage(db, scan, "code"):
            code_complete = scan_code(db, scan)
        with _stage(db, scan, "containers"):
            containers_complete = scan_container_files(db, scan, source_root, manifests)
        with _stage(db, scan, "sbom"):
            sbom_complete = build_sbom(db, scan)
        with _stage(db, scan, "dependencies"):
            deps = analyse_dependencies(db, scan, source_root, manifests)
        with _stage(db, scan, "vulnerabilities"):
            advisories_complete = analyse_vulnerabilities(db, scan, deps)
        with _stage(db, scan, "packages"):
            packages_complete = assess_packages(db, scan, deps)
        with _stage(db, scan, "score"):
            score_scan(db, scan, deps)

        # PARTIAL: the scan finished, but some analysis could not be done, so missing
        # findings must not be read as "no issues".
        complete = all(
            (
                deps.complete,
                advisories_complete,
                packages_complete,
                secrets_complete,
                code_complete,
                containers_complete,
                sbom_complete,
            )
        )
        _complete(db, scan, complete)
    except IngestionError as exc:
        log.info("scan.rejected", scan_id=str(scan.id), code=exc.code)
        _fail(db, scan, exc.code, exc.message)
    except SoftTimeLimitExceeded:
        _fail(db, scan, "timeout", "The scan exceeded its time limit and was stopped")
    except Exception:
        log.exception("scan.crashed", scan_id=str(scan.id))
        _fail(db, scan, "internal_error", "The scan failed because of an internal error")
    finally:
        shutil.rmtree(workspace, ignore_errors=True)


def _complete(db: Session, scan: Scan, complete: bool) -> None:
    scan.status = ScanStatus.COMPLETED if complete else ScanStatus.PARTIAL
    scan.current_stage = None
    finish_scan(db, scan)
    scan.finished_at = datetime.now(UTC)
    db.commit()
    log.info("scan.completed", scan_id=str(scan.id))


def _run_image_stages(db: Session, scan: Scan, workspace: Path) -> None:
    scan.stages_total = len(IMAGE_STAGES)
    archive = workspace / "image.tar"
    with _stage(db, scan, "fetch"):
        _fetch(db, scan, workspace)
        shutil.copyfile(get_storage().local_path(scan.archive_key or ""), archive)
    with _stage(db, scan, "sbom"):
        sbom_complete = build_sbom(db, scan, "syft-image")
    with _stage(db, scan, "containers"):
        check_image_settings(db, scan, archive)
    if scan.summary["sbom"]["status"] not in ("complete", "incomplete"):
        # Without a package list there is nothing to look up, and no result to show.
        raise IngestionError(
            "image_unreadable", "The image's packages could not be listed, so it was not checked"
        )
    with _stage(db, scan, "vulnerabilities"):
        packages_complete = analyse_image_packages(db, scan)
    _complete(db, scan, sbom_complete and packages_complete)


def _fetch(db: Session, scan: Scan, workspace: Path) -> None:
    storage = get_storage()
    repo = scan.repository
    if repo.source_type != SourceType.GITHUB:
        if not scan.archive_key or not storage.exists(scan.archive_key):
            raise IngestionError("archive_missing", "The uploaded archive is no longer available")
        _event(
            db,
            scan,
            "fetch",
            "Using uploaded archive",
            bytes=scan.archive_bytes,
            sha256=scan.archive_sha256,
        )
        return

    client = GitHubClient(get_settings())
    try:
        ref = GitHubRepoRef(
            owner=repo.github_owner or "", repo=repo.github_repo or "", ref=scan.source_ref
        )
        fetched = client.fetch(ref, workspace / "download")
    finally:
        client.close()
    key = archive_key(str(scan.organization_id), fetched.sha256)
    if storage.exists(key):
        fetched.path.unlink(missing_ok=True)
    else:
        storage.put_file(key, fetched.path)
    scan.archive_key = key
    scan.archive_sha256 = fetched.sha256
    scan.archive_bytes = fetched.size
    scan.commit_sha = fetched.commit_sha
    scan.source_ref = fetched.ref
    _event(
        db,
        scan,
        "fetch",
        f"Downloaded {ref.full_name} at {fetched.commit_sha[:12]}",
        ref=fetched.ref,
        commit=fetched.commit_sha,
        bytes=fetched.size,
    )


def _extract(db: Session, scan: Scan, workspace: Path) -> Path:
    settings = get_settings()
    source_root = workspace / "src"
    archive = get_storage().local_path(scan.archive_key or "")
    result = extract_zip(archive, source_root, Limits.from_settings(settings))
    scan.file_count = result.file_count
    scan.extracted_bytes = result.total_bytes
    _event(
        db,
        scan,
        "extract",
        f"Extracted {result.file_count} files",
        files=result.file_count,
        bytes=result.total_bytes,
    )
    if result.skipped:
        _event(
            db,
            scan,
            "extract",
            f"Skipped {len(result.skipped)} symlinks or special files (never extracted)",
            level="warn",
            entries=[{"path": p, "reason": r} for p, r in result.skipped[:50]],
        )
    return source_root


def _detect(db: Session, scan: Scan, source_root: Path) -> list[DetectedManifest]:
    result = detect(source_root)
    db.add_all(
        ScanManifest(
            scan_id=scan.id,
            path=m.path,
            ecosystem=m.ecosystem,
            kind=m.kind,
            tool=m.tool,
            size_bytes=m.size_bytes,
        )
        for m in result.manifests
    )
    scan.summary = result.summary
    ecosystems = ", ".join(e["ecosystem"] for e in result.summary["ecosystems"]) or "none"
    _event(
        db,
        scan,
        "detect",
        f"Found {len(result.manifests)} manifest files (ecosystems: {ecosystems})",
    )
    if result.truncated:
        _event(db, scan, "detect", "Manifest list truncated at the per-scan limit", level="warn")
    return result.manifests
