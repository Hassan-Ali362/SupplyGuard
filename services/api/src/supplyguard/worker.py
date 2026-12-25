"""Celery application. Start with: celery -A supplyguard.worker worker"""

import threading
import time
import uuid

from celery import Celery
from celery.signals import worker_process_init, worker_ready

from supplyguard.config import get_settings
from supplyguard.logging import configure_logging

settings = get_settings()

celery_app = Celery("supplyguard", broker=settings.redis_url)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    task_ignore_result=True,
    task_acks_late=True,  # a crashed worker's scan is redelivered...
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,  # ...and one worker never hoards queued scans
    task_soft_time_limit=settings.scan_time_limit_seconds,
    task_time_limit=settings.scan_time_limit_seconds + 60,
    # Must exceed task_time_limit, or a still-running scan could be delivered twice.
    broker_transport_options={"visibility_timeout": (settings.scan_time_limit_seconds + 60) * 2},
    broker_connection_retry_on_startup=True,
    worker_hijack_root_logger=False,
)


@worker_process_init.connect
def _init_worker(**_: object) -> None:
    configure_logging(settings.log_level)


@celery_app.task(name="scans.run")
def run_scan_task(scan_id: str) -> None:
    from supplyguard.scanning.pipeline import run_scan

    run_scan(uuid.UUID(scan_id))


@celery_app.task(name="simulations.run", soft_time_limit=240, time_limit=270)
def run_simulation_task(simulation_id: str) -> None:
    from supplyguard.simulation.service import run_simulation

    run_simulation(uuid.UUID(simulation_id))


def _watch_scans() -> None:
    from supplyguard.logging import log
    from supplyguard.monitoring.schedule import start_due_scans
    from supplyguard.scanning.liveness import BEAT_SECONDS
    from supplyguard.scanning.pipeline import fail_dead_scans

    suspects: set[uuid.UUID] = set()
    while True:
        try:
            suspects = fail_dead_scans(suspects)
        except Exception:
            log.exception("scan.watch_failed")
            suspects = set()
        try:
            start_due_scans()
        except Exception:
            log.exception("scan.schedule_failed")
        time.sleep(BEAT_SECONDS * 2)


@worker_ready.connect
def _recover(**_: object) -> None:
    """Close out scans orphaned by a dead worker and re-enqueue queued scans whose
    messages may have been lost. Safe to run on every start: run_scan claims atomically."""
    from supplyguard.logging import log
    from supplyguard.scanning.pipeline import recover_scans

    configure_logging(settings.log_level)
    # A scan cut off by a crash still looks alive for up to a minute, so keep checking.
    threading.Thread(target=_watch_scans, name="scan-watch", daemon=True).start()
    try:
        requeue = recover_scans()
    except Exception:
        log.exception("scan.recovery_failed")
        return
    for scan_id in requeue:
        run_scan_task.delay(str(scan_id))
    if requeue:
        log.info("scan.recovery_requeued", count=len(requeue))
