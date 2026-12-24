"""Tells a scan that is still being worked on from one whose worker died.

A running scan refreshes a key in Redis that expires soon after the refreshes stop, for
example because the worker crashed or the machine restarted.
"""

import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager, suppress

import redis

from supplyguard.logging import log
from supplyguard.security.ratelimit import get_redis

BEAT_SECONDS = 15
EXPIRE_SECONDS = 60


def _key(scan_id: uuid.UUID) -> str:
    return f"scan:alive:{scan_id}"


def _beat(scan_id: uuid.UUID) -> None:
    try:
        get_redis().set(_key(scan_id), "1", ex=EXPIRE_SECONDS)
    except redis.RedisError:
        log.warning("scan.heartbeat_failed", scan_id=str(scan_id))


@contextmanager
def heartbeat(scan_id: uuid.UUID) -> Iterator[None]:
    stop = threading.Event()

    def run() -> None:
        while not stop.wait(BEAT_SECONDS):
            _beat(scan_id)

    _beat(scan_id)
    thread = threading.Thread(target=run, name="scan-heartbeat", daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(timeout=5)
        with suppress(redis.RedisError):  # the key also expires by itself
            get_redis().delete(_key(scan_id))


def is_alive(scan_id: uuid.UUID) -> bool | None:
    """None when Redis cannot say; callers must not treat that as dead."""
    try:
        return bool(get_redis().exists(_key(scan_id)))
    except redis.RedisError:
        return None
