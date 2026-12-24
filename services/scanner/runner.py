"""Scanner job runner. Standard library only.

The worker and this container share one small volume and nothing else:

    queue/<job>.json     request, renamed into place by the worker
    out/<job>/           tool output, then result.json, renamed into place last
    heartbeat            touched while the runner is alive

Requests name a tool from a fixed list and a scan id; they never carry a path or a
command line. Repository files are only read by the tools, never executed.
"""

import json
import os
import re
import resource
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path

JOBS = Path(os.environ.get("SCANNER_JOBS_ROOT", "/data/scanjobs"))
WORKSPACES = Path(os.environ.get("SCANNER_WORKSPACE_ROOT", "/data/workspaces"))
HOME = Path("/opt/scanner")
TIMEOUT = int(os.environ.get("SCANNER_TOOL_TIMEOUT_SECONDS", "240"))
MAX_OUTPUT_BYTES = 200 * 1024 * 1024
MAX_SECRETS = 5000
STALE_SECONDS = 24 * 3600

_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_JOB = re.compile(r"[0-9a-f]{32}")
_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "HOME": "/tmp",
    "SYFT_CHECK_FOR_APP_UPDATE": "false",
    # The lockfile analysis includes development packages; the SBOM must match it.
    "SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES": "true",
}


class ToolFailed(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _limits() -> None:
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT_BYTES, MAX_OUTPUT_BYTES))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def execute(args: list[str]) -> None:
    # Tool output is discarded: it can quote repository content.
    proc = subprocess.Popen(
        args,
        cwd="/tmp",
        env=_ENV,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        preexec_fn=_limits,
    )
    try:
        code = proc.wait(timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        raise ToolFailed("timeout") from None
    if code != 0:
        raise ToolFailed("out_of_memory" if code == -signal.SIGKILL else f"exit_{code}")


def run_gitleaks(source: Path, out: Path, _name: str) -> dict:
    report = out / "gitleaks.json"
    # The target is the parent directory, so a .gitleaksignore at the root of the
    # repository is not picked up; inline "gitleaks:allow" comments are ignored too.
    # --redact removes secret values from the report before it is written.
    execute(
        [
            "gitleaks",
            "dir",
            str(source.parent),
            f"--config={HOME / 'gitleaks.toml'}",
            f"--gitleaks-ignore-path={HOME / 'empty'}",
            "--ignore-gitleaks-allow",
            "--redact=100",
            "--exit-code=0",
            "--no-banner",
            "--report-format=json",
            f"--report-path={report}",
        ]
    )
    raw = json.loads(report.read_text("utf-8") or "[]") or []
    report.unlink()
    findings = []
    for item in raw:
        try:
            path = Path(item["File"]).relative_to(source).as_posix()
        except ValueError:
            continue  # outside the source tree
        # Only these fields leave the container: not the matched line, even redacted.
        findings.append(
            {
                "rule_id": item["RuleID"],
                "description": item.get("Description") or "",
                "path": path,
                "start_line": item.get("StartLine") or 0,
                "end_line": item.get("EndLine") or 0,
                "entropy": item.get("Entropy"),
            }
        )
    return {"findings": findings[:MAX_SECRETS], "total": len(findings)}


def run_syft(source: Path, out: Path, name: str) -> dict:
    execute(
        [
            "syft",
            "scan",
            f"dir:{source}",
            f"--source-name={name}",
            "--quiet",
            f"--output=cyclonedx-json={out / 'cyclonedx.json'}",
            f"--output=spdx-json={out / 'spdx.json'}",
        ]
    )
    return {"files": ["cyclonedx.json", "spdx.json"]}


TOOLS = {"gitleaks": run_gitleaks, "syft": run_syft}
VERSION_ARGS = {"gitleaks": ["gitleaks", "version"], "syft": ["syft", "version", "-o", "json"]}


def tool_versions() -> dict[str, str]:
    versions = {}
    for tool, args in VERSION_ARGS.items():
        text = subprocess.run(args, env=_ENV, capture_output=True, text=True, check=True).stdout
        versions[tool] = json.loads(text)["version"] if tool == "syft" else text.strip()
    return versions


def handle(job: str, request: dict, versions: dict[str, str]) -> None:
    out = JOBS / "out" / job
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    started = time.monotonic()
    tool = request.get("tool")
    result: dict = {"tool": tool, "status": "failed"}
    try:
        scan_id, name = request.get("scan_id"), request.get("name")
        if tool not in TOOLS or not isinstance(name, str) or len(name) > 200:
            raise ToolFailed("invalid_request")
        if not isinstance(scan_id, str) or not _UUID.fullmatch(scan_id):
            raise ToolFailed("invalid_request")
        source = WORKSPACES / scan_id / "src"
        if source.is_symlink() or not source.is_dir():
            raise ToolFailed("source_missing")
        result |= {"version": versions[tool], **TOOLS[tool](source, out, name)}
        result["status"] = "ok"
    except ToolFailed as exc:
        result["reason"] = exc.reason
    except Exception as exc:  # a broken report must not stop the runner
        result["reason"] = f"error_{type(exc).__name__}"
    result["duration_ms"] = int((time.monotonic() - started) * 1000)
    partial = out / "result.partial"
    partial.write_text(json.dumps(result), "utf-8")
    partial.rename(out / "result.json")
    print(json.dumps({k: result.get(k) for k in ("tool", "status", "reason", "duration_ms")}))


def _beat() -> None:
    while True:
        (JOBS / "heartbeat").touch()
        time.sleep(3)


def _remove_stale() -> None:
    cutoff = time.time() - STALE_SECONDS
    for folder in ("queue", "out"):
        for path in (JOBS / folder).iterdir():
            if path.stat().st_mtime < cutoff:
                shutil.rmtree(path) if path.is_dir() else path.unlink(missing_ok=True)


def main() -> None:
    queue = JOBS / "queue"
    queue.mkdir(parents=True, exist_ok=True)
    (JOBS / "out").mkdir(exist_ok=True)
    versions = tool_versions()
    _remove_stale()
    threading.Thread(target=_beat, daemon=True).start()
    print(json.dumps({"event": "scanner.ready", "versions": versions}))
    while True:
        jobs = [p for p in queue.glob("*.json") if _JOB.fullmatch(p.stem)]
        try:
            path = min(jobs, key=lambda p: p.stat().st_mtime, default=None)
            if path is None:
                time.sleep(0.5)
                continue
            request = json.loads(path.read_text("utf-8"))
            path.unlink()  # claimed; the worker times out if this container dies now
        except FileNotFoundError:
            continue  # withdrawn by the worker
        except ValueError:
            path.unlink(missing_ok=True)
            continue
        handle(path.stem, request if isinstance(request, dict) else {}, versions)


if __name__ == "__main__":
    main()
