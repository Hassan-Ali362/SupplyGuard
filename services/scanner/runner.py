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
# Unpacking a container image takes temporary space: per file, and in all.
MAX_LAYER_BYTES = 2 * 1024 * 1024 * 1024
MAX_UNPACKED_BYTES = 3 * 1024 * 1024 * 1024
MAX_FINDINGS = 5000
MAX_SNIPPET_LINES = 6
MAX_SNIPPET_LINE = 200
STALE_SECONDS = 24 * 3600

_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_JOB = re.compile(r"[0-9a-f]{32}")
_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "HOME": "/tmp",
    "SYFT_CHECK_FOR_APP_UPDATE": "false",
    # The lockfile analysis includes development packages; the SBOM must match it.
    "SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES": "true",
    "SEMGREP_SEND_METRICS": "off",
    "SEMGREP_ENABLE_VERSION_CHECK": "0",
}


class ToolFailed(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _folder_bytes(folder: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(folder):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_blocks * 512
            except FileNotFoundError:
                continue
    return total


def execute(args: list[str], scratch: Path | None = None) -> None:
    """`scratch` is a folder on disk for a tool that unpacks more than fits in memory."""
    max_file = MAX_LAYER_BYTES if scratch else MAX_OUTPUT_BYTES

    def limits() -> None:
        resource.setrlimit(resource.RLIMIT_FSIZE, (max_file, max_file))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    # Tool output is discarded: it can quote repository content.
    proc = subprocess.Popen(
        args,
        cwd="/tmp",
        env=_ENV | ({"TMPDIR": str(scratch)} if scratch else {}),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        preexec_fn=limits,
    )
    deadline = time.monotonic() + TIMEOUT
    while True:
        try:
            code = proc.wait(timeout=1 if scratch else TIMEOUT)
            break
        except subprocess.TimeoutExpired:
            too_large = scratch is not None and _folder_bytes(scratch) > MAX_UNPACKED_BYTES
            if not too_large and time.monotonic() < deadline:
                continue
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            raise ToolFailed("image_too_large" if too_large else "timeout") from None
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
    return {"findings": findings[:MAX_FINDINGS], "total": len(findings)}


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


def run_syft_image(archive: Path, out: Path, name: str) -> dict:
    """An image exported with `docker save`. It is unpacked and read, never started."""
    scratch = JOBS / "tmp"
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir()
    try:
        execute(
            [
                "syft",
                "scan",
                f"docker-archive:{archive}",
                f"--source-name={name}",
                "--quiet",
                f"--output=cyclonedx-json={out / 'cyclonedx.json'}",
                f"--output=spdx-json={out / 'spdx.json'}",
            ],
            scratch,
        )
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return {"files": ["cyclonedx.json", "spdx.json"]}


def _snippet(source: Path, path: str, start: int, end: int) -> list[str]:
    """The matched lines, bounded. The worker hides any that hold a possible secret."""
    file = source / path
    if file.is_symlink() or not file.resolve().is_relative_to(source.resolve()):
        return []
    last = min(end, start + MAX_SNIPPET_LINES - 1)
    lines = []
    with file.open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, 1):
            if number > last:
                break
            if number >= start:
                lines.append(line.rstrip("\r\n")[:MAX_SNIPPET_LINE])
    return lines


def run_semgrep(source: Path, out: Path, _name: str) -> dict:
    report = out / "semgrep.json"
    # Only the bundled rules are used. The repository's .semgrepignore, .gitignore and
    # "nosemgrep" comments must not hide anything.
    execute(
        [
            "semgrep",
            "scan",
            f"--config={HOME / 'rules'}",
            "--metrics=off",
            "--disable-version-check",
            "--disable-nosem",
            "--no-git-ignore",
            "--x-ignore-semgrepignore-files",
            "--no-rewrite-rule-ids",
            *(f"--exclude={p}" for p in ("node_modules", "vendor", "site-packages", "*.min.js")),
            "--jobs=2",
            "--timeout=10",
            "--max-memory=1000",
            "--quiet",
            "--json",
            f"--output={report}",
            str(source),
        ]
    )
    raw = json.loads(report.read_text("utf-8"))
    report.unlink()

    def relative(path: str) -> str | None:
        try:
            return Path(path).relative_to(source).as_posix()
        except ValueError:
            return None

    findings = []
    for item in raw["results"]:
        path = relative(item["path"])
        if path is None:
            continue
        start, end = item["start"]["line"], item["end"]["line"]
        extra = item["extra"]
        findings.append(
            {
                "rule_id": item["check_id"],
                "message": extra["message"],
                **{
                    k: extra["metadata"][k]
                    for k in ("title", "severity", "confidence", "cwe", "remediation")
                },
                "path": path,
                "start_line": start,
                "end_line": end,
                "snippet": _snippet(source, path, start, end)
                if len(findings) < MAX_FINDINGS
                else [],
            }
        )
    not_analysed, partly = set(), set()
    for error in raw.get("errors") or []:
        path = relative(error.get("path") or "")
        if path is None:
            if error.get("level") == "error":
                raise ToolFailed("tool_error")
            continue
        # A "warn" is a file whose unparsable parts were skipped.
        (partly if error.get("level") == "warn" else not_analysed).add(path)
    return {
        "findings": findings[:MAX_FINDINGS],
        "total": len(findings),
        "files_scanned": len(raw["paths"]["scanned"]),
        "files_not_analysed": sorted(not_analysed)[:50],
        "files_not_analysed_count": len(not_analysed),
        "files_partly_analysed_count": len(partly - not_analysed),
    }


TOOLS = {"gitleaks": run_gitleaks, "syft": run_syft, "syft-image": run_syft_image, "semgrep": run_semgrep}
VERSION_ARGS = {
    "gitleaks": ["gitleaks", "version"],
    "syft": ["syft", "version", "-o", "json"],
    "semgrep": ["semgrep", "--version"],
}


def tool_versions() -> dict[str, str]:
    versions = {}
    for tool, args in VERSION_ARGS.items():
        text = subprocess.run(args, env=_ENV, capture_output=True, text=True, check=True).stdout
        versions[tool] = json.loads(text)["version"] if tool == "syft" else text.strip()
    return versions | {"syft-image": versions["syft"]}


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
        image = tool == "syft-image"
        source = WORKSPACES / scan_id / ("image.tar" if image else "src")
        if source.is_symlink() or not (source.is_file() if image else source.is_dir()):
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
