#!/usr/bin/env python3
"""Scan the current project with SupplyGuard and fail the build if a policy fails.

    export SUPPLYGUARD_TOKEN=...        # from SupplyGuard > Policies > CI tokens
    python supplyguard_ci.py --url http://localhost:3000 --repository my-app

Python 3.10+, no packages to install. In a Git checkout only tracked files are uploaded;
elsewhere everything except common dependency and build folders.

Exit codes: 0 passed (or needs review), 1 a policy failed (with --strict also: needs review,
or no policy exists), 2 the scan did not finish or the server could not be used."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

SKIPPED = {
    ".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", "target",
    ".next", ".tox",
}  # fmt: skip


class Failure(Exception):
    pass


def files(root: Path) -> list[Path]:
    try:
        listed = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True
        ).stdout
        found = [root / os.fsdecode(name) for name in listed.split(b"\0") if name]
    except (OSError, subprocess.CalledProcessError):
        found = []
        for folder, folders, names in os.walk(root):
            folders[:] = [f for f in folders if f not in SKIPPED]
            found += [Path(folder) / name for name in names]
    return [f for f in found if f.is_file() and not f.is_symlink()]


def pack(root: Path, target: Path) -> int:
    chosen = files(root)
    if not chosen:
        raise Failure(f"no files found in {root}")
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, strict_timestamps=False) as archive:
        for file in chosen:
            archive.write(file, file.relative_to(root).as_posix())
    return len(chosen)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could carry the token to another server."""

    def redirect_request(self, *_args, **_kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def call(url: str, token: str, body: bytes | None = None, kind: str = "") -> dict:
    request = urllib.request.Request(url, data=body, headers={"Authorization": f"Bearer {token}"})
    if kind:
        request.add_header("Content-Type", kind)
    try:
        with OPENER.open(request, timeout=300) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        try:
            message = json.load(error)["error"]["message"]
        except (ValueError, KeyError, TypeError):
            message = error.reason
        raise Failure(f"the server answered {error.code}: {message}") from error
    except (OSError, ValueError) as error:
        raise Failure(f"could not reach the server: {error}") from error


def upload(url: str, token: str, repository: str, archive: Path) -> dict:
    mark = uuid.uuid4().hex
    head = (
        f'--{mark}\r\nContent-Disposition: form-data; name="repository"\r\n\r\n{repository}\r\n'
        f'--{mark}\r\nContent-Disposition: form-data; name="file"; filename="source.zip"\r\n'
        "Content-Type: application/zip\r\n\r\n"
    )
    body = head.encode() + archive.read_bytes() + f"\r\n--{mark}--\r\n".encode()
    return call(f"{url}/api/v1/ci/upload", token, body, f"multipart/form-data; boundary={mark}")


def clean(text: object) -> str:
    """Names come from the scanned project: keep them from controlling the terminal or CI."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def show(scan: dict, url: str) -> None:
    findings = scan["findings"]
    counts = ", ".join(f"{n} {s}" for s, n in findings.items() if n) if findings else None
    print(f"Scan {scan['scan_id']}: {scan['status']}")
    print(f"Risk score: {scan['risk_score'] if scan['risk_score'] is not None else 'unknown'}")
    print(f"Findings: {'not checked' if findings is None else counts or 'none'}")
    for p in scan["policies"]:
        print(f"[{p['result'].upper():6}] {clean(p['name'])}: {clean(p['message'])}")
        for line in p["evidence"][:10] if p["result"] != "pass" else []:
            print(f"         - {clean(line)}")
    print(f"Details: {url}/scans/{scan['scan_id']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan a project with SupplyGuard.")
    parser.add_argument("path", nargs="?", default=".", help="project folder")
    parser.add_argument("--url", default=os.environ.get("SUPPLYGUARD_URL", "http://localhost:3000"))
    parser.add_argument("--repository", help="name in SupplyGuard; default: the folder's name")
    parser.add_argument("--timeout", type=int, default=1200, help="seconds to wait for the scan")
    parser.add_argument("--strict", action="store_true", help="also fail on 'needs review'")
    args = parser.parse_args()
    token, url = os.environ.get("SUPPLYGUARD_TOKEN", ""), args.url.rstrip("/")
    root = Path(args.path).resolve()
    try:
        if not token:
            raise Failure("set SUPPLYGUARD_TOKEN to a CI token")
        if not url.startswith(("http://", "https://")):
            raise Failure("--url must start with http:// or https://")
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / "source.zip"
            count = pack(root, archive)
            print(f"Uploading {count} files to {url}")
            scan = upload(url, token, args.repository or root.name, archive)
        end = time.monotonic() + args.timeout
        while not scan["finished"]:
            if time.monotonic() > end:
                raise Failure("the scan did not finish in time")
            time.sleep(3)
            scan = call(f"{url}/api/v1/ci/scans/{scan['scan_id']}", token)
        if scan["status"] == "failed":
            raise Failure(f"the scan failed: {scan['error']}")
    except Failure as error:
        print(f"SupplyGuard: {clean(error)}", file=sys.stderr)
        return 2
    show(scan, url)
    if scan["verdict"] is None:
        print("No policy is enabled in this workspace, so nothing was enforced.")
        return 1 if args.strict else 0
    return 1 if scan["verdict"] == "fail" or (args.strict and scan["verdict"] == "review") else 0


if __name__ == "__main__":
    sys.exit(main())
