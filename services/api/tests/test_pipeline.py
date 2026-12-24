"""Pipeline failure paths: failures are recorded honestly on the scan."""

import uuid
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select

from supplyguard.db import session_scope
from supplyguard.models import Scan, ScanEvent, ScanStatus
from supplyguard.scanning.liveness import heartbeat, is_alive
from supplyguard.scanning.pipeline import fail_dead_scans, recover_scans, run_scan
from supplyguard.storage import get_storage
from tests.conftest import register
from tests.zipfactory import build_zip


def _org(me: dict) -> str:
    return me["memberships"][0]["organization"]["id"]


def test_bomb_passing_upload_check_fails_during_extraction(client: TestClient) -> None:
    """Declared sizes look fine at upload; the ratio cap catches it on real bytes."""
    org = _org(register(client))
    bomb = build_zip({"payload.bin": b"\0" * (50 * 1024 * 1024)})  # ~50 KB compressed
    resp = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("x.zip", bomb, "application/zip")},
        data={"name": "bomb"},
    )
    assert resp.status_code == 201
    scan = client.get(f"/api/v1/orgs/{org}/scans/{resp.json()['scan']['id']}").json()
    assert scan["status"] == "failed"
    assert scan["error_code"] == "archive_rejected"
    assert "compression ratio" in scan["error_message"]
    assert scan["events"][-1]["level"] == "error" and scan["events"][-1]["stage"] == "extract"


def test_missing_archive_fails_cleanly(client: TestClient) -> None:
    org = _org(register(client))
    created = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("x.zip", build_zip({"a/b.txt": "x"}), "application/zip")},
        data={"name": "gone"},
    ).json()
    repo_id = created["repository"]["id"]
    scan = client.get(f"/api/v1/orgs/{org}/scans/{created['scan']['id']}").json()
    get_storage().delete(f"archives/{org}/{scan['archive_sha256']}.zip")
    assert client.post(f"/api/v1/orgs/{org}/repositories/{repo_id}/scans").status_code == 409


def _queued_scan(client: TestClient, monkeypatch, name: str) -> tuple[str, uuid.UUID]:  # noqa: ANN001
    from supplyguard.scanning import dispatch

    monkeypatch.setattr(dispatch, "enqueue_scan", lambda _id: None)  # leave it queued
    org = _org(register(client, f"{name}@example.com", name))
    resp = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("x.zip", build_zip({"a/b.txt": "x"}), "application/zip")},
        data={"name": name},
    )
    return org, uuid.UUID(resp.json()["scan"]["id"])


def _set(scan_id: uuid.UUID, **values) -> None:  # noqa: ANN003
    with session_scope() as db:
        scan = db.get(Scan, scan_id)
        for k, v in values.items():
            setattr(scan, k, v)


def _get(scan_id: uuid.UUID) -> Scan:
    with session_scope() as db:
        scan = db.get(Scan, scan_id)
        db.expunge(scan)
        return scan


def test_duplicate_delivery_runs_scan_once(client: TestClient, monkeypatch) -> None:  # noqa: ANN001
    _, scan_id = _queued_scan(client, monkeypatch, "dup")
    run_scan(scan_id)
    run_scan(scan_id)  # e.g. a recovery re-queue of a message that was not lost
    scan = _get(scan_id)
    assert scan.status == ScanStatus.COMPLETED
    with session_scope() as db:
        starts = db.scalars(
            select(ScanEvent).where(
                ScanEvent.scan_id == scan_id, ScanEvent.message == "Fetch started"
            )
        ).all()
    assert len(starts) == 1


def test_duplicate_delivery_leaves_live_run_alone(client: TestClient, monkeypatch) -> None:  # noqa: ANN001
    _, scan_id = _queued_scan(client, monkeypatch, "live")
    _set(scan_id, status=ScanStatus.RUNNING, started_at=datetime.now(UTC))  # another worker
    run_scan(scan_id)
    assert _get(scan_id).status == ScanStatus.RUNNING


def test_abandoned_running_scan_marked_worker_lost(client: TestClient, monkeypatch) -> None:  # noqa: ANN001
    _, scan_id = _queued_scan(client, monkeypatch, "lost")
    _set(scan_id, status=ScanStatus.RUNNING, started_at=datetime.now(UTC) - timedelta(hours=2))
    run_scan(scan_id)
    scan = _get(scan_id)
    assert scan.status == ScanStatus.FAILED and scan.error_code == "worker_lost"


def test_recover_scans(client: TestClient, monkeypatch) -> None:  # noqa: ANN001
    _, queued = _queued_scan(client, monkeypatch, "q")
    _, dead = _queued_scan(client, monkeypatch, "d")
    _, live = _queued_scan(client, monkeypatch, "l")
    _set(dead, status=ScanStatus.RUNNING, started_at=datetime.now(UTC) - timedelta(hours=2))
    _set(live, status=ScanStatus.RUNNING, started_at=datetime.now(UTC))

    assert recover_scans() == [queued]
    assert _get(dead).error_code == "worker_lost"
    assert _get(live).status == ScanStatus.RUNNING


def test_interrupted_scan_is_failed_after_two_missed_checks(
    client: TestClient, monkeypatch
) -> None:  # noqa: ANN001
    _, dead = _queued_scan(client, monkeypatch, "d")
    _, live = _queued_scan(client, monkeypatch, "l")
    for scan_id in (dead, live):
        _set(scan_id, status=ScanStatus.RUNNING, started_at=datetime.now(UTC))

    with heartbeat(live):
        suspects = fail_dead_scans(set())
        assert suspects == {dead} and _get(dead).status == ScanStatus.RUNNING
        assert fail_dead_scans(suspects) == set()
        assert _get(live).status == ScanStatus.RUNNING
    assert _get(dead).error_code == "worker_lost"
    assert "Start a new scan" in (_get(dead).error_message or "")
    assert is_alive(live) is False


def test_scans_are_not_failed_when_redis_cannot_answer(client: TestClient, monkeypatch) -> None:  # noqa: ANN001
    from supplyguard.scanning import pipeline

    _, scan_id = _queued_scan(client, monkeypatch, "r")
    _set(scan_id, status=ScanStatus.RUNNING, started_at=datetime.now(UTC))
    monkeypatch.setattr(pipeline, "is_alive", lambda _id: None)
    assert fail_dead_scans({scan_id}) == set()
    assert _get(scan_id).status == ScanStatus.RUNNING
