"""Client for the isolated scanner container (services/scanner/runner.py).

Jobs are exchanged as files on a small shared volume, so the scanner needs no network,
no queue credentials and no Docker socket. Its output is treated as untrusted.
"""

import json
import shutil
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from supplyguard.config import get_settings

_HEARTBEAT_MAX_AGE = 20.0
_POLL_SECONDS = 0.25
_MAX_RESULT_BYTES = 20 * 1024 * 1024


@dataclass
class ToolResult:
    status: str  # ok | failed | unavailable
    reason: str | None = None
    version: str | None = None
    data: dict[str, Any] = field(default_factory=dict)
    directory: Path | None = None  # tool output files, valid inside the context only


def _alive(root: Path) -> bool:
    try:
        return time.time() - (root / "heartbeat").stat().st_mtime < _HEARTBEAT_MAX_AGE
    except OSError:
        return False


def _read(out: Path) -> ToolResult:
    path = out / "result.json"
    try:
        if path.stat().st_size > _MAX_RESULT_BYTES:
            return ToolResult("failed", "output_too_large")
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return ToolResult("failed", "unreadable_result")
    if not isinstance(data, dict) or data.get("status") != "ok":
        reason = data.get("reason") if isinstance(data, dict) else None
        return ToolResult("failed", str(reason or "unknown")[:64])
    return ToolResult("ok", None, str(data.get("version") or "")[:64] or None, data, out)


@contextmanager
def run_tool(tool: str, scan_id: uuid.UUID, name: str) -> Iterator[ToolResult]:
    """Run one tool over a scan's extracted source. Output is deleted on exit."""
    settings = get_settings()
    root = settings.scanjobs_root
    if not _alive(root):
        yield ToolResult("unavailable", "scanner_not_running")
        return
    job = uuid.uuid4().hex
    request, out = root / "queue" / f"{job}.json", root / "out" / job
    partial = request.with_suffix(".partial")
    partial.write_text(json.dumps({"tool": tool, "scan_id": str(scan_id), "name": name}), "utf-8")
    partial.rename(request)
    deadline = time.monotonic() + settings.scanner_wait_seconds
    try:
        while not (out / "result.json").exists():
            if not _alive(root):
                yield ToolResult("unavailable", "scanner_stopped")
                return
            if time.monotonic() > deadline:
                yield ToolResult("failed", "timeout")
                return
            time.sleep(_POLL_SECONDS)
        yield _read(out)
    finally:
        request.unlink(missing_ok=True)
        shutil.rmtree(out, ignore_errors=True)
