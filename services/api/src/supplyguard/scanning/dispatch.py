import uuid


def enqueue_scan(scan_id: uuid.UUID) -> None:
    """Hand a committed scan to the worker queue. Replaced in tests."""
    from supplyguard.worker import run_scan_task

    run_scan_task.delay(str(scan_id))
