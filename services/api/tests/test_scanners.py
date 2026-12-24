import json
import os
import threading
import time
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from supplyguard.config import get_settings
from supplyguard.licensing import categorise
from supplyguard.scanning import toolrunner
from supplyguard.scanning.toolrunner import ToolResult
from supplyguard.storage import get_storage, sbom_key
from tests.conftest import FakeScanner, register
from tests.zipfactory import build_zip

SECRETS = [
    {"rule_id": "generic-api-key", "description": "Generic", "path": "a.js", "start_line": 9,
     "end_line": 9, "entropy": 4.1},
    {"rule_id": "github-pat", "description": "GitHub token", "path": "b.js", "start_line": 2,
     "end_line": 2, "entropy": 4.5, "Secret": "must-not-be-stored"},
]  # fmt: skip
COMPONENTS = [
    {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20",
     "licenses": [{"license": {"id": "MIT"}}],
     "properties": [{"name": "syft:location:0:path", "value": "/package-lock.json"}]},
    {"type": "library", "group": "@scope", "name": "gpl", "version": "1.0.0",
     "purl": "pkg:npm/%40scope/gpl@1.0.0", "licenses": [{"expression": "GPL-3.0-only"}]},
    {"type": "library", "name": "requests", "version": "2.0", "purl": "pkg:pypi/requests@2.0"},
    {"type": "file", "name": "/package-lock.json"},
]  # fmt: skip


def _code(path: str, start: int, end: int, snippet: list[str], severity: str = "high") -> dict:
    return {"rule_id": "js-x", "title": "T", "message": "M", "remediation": "R", "cwe": "CWE-1",
            "severity": severity, "confidence": "high", "path": path, "start_line": start,
            "end_line": end, "snippet": snippet}  # fmt: skip


def _scan(client: TestClient) -> tuple[str, dict]:
    org = register(client)["memberships"][0]["organization"]["id"]
    resp = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("p.zip", build_zip({"p/a.js": "x"}), "application/zip")},
        data={"name": "my shop"},
    )
    assert resp.status_code == 201, resp.text
    return org, client.get(f"/api/v1/orgs/{org}/scans/{resp.json()['scan']['id']}").json()


def test_secrets_and_sbom_end_to_end(client: TestClient, fake_scanner: FakeScanner) -> None:
    fake_scanner.secrets = SECRETS
    fake_scanner.components = COMPONENTS
    org, scan = _scan(client)
    base = f"/api/v1/orgs/{org}/scans/{scan['id']}"
    assert scan["status"] == "completed"
    assert scan["summary"]["secrets"]["by_confidence"] == {"heuristic": 1, "specific": 1}
    assert scan["summary"]["secrets"]["history_scanned"] is False
    assert scan["summary"]["sbom"]["by_type"] == {"npm": 2, "pypi": 1}
    assert scan["summary"]["sbom"]["by_license_category"] == {
        "strong_copyleft": 1, "permissive": 1, "unknown": 1
    }  # fmt: skip

    secrets = client.get(f"{base}/secrets")
    assert [s["rule_id"] for s in secrets.json()["items"]] == ["github-pat", "generic-api-key"]
    assert "must-not-be-stored" not in secrets.text + json.dumps(scan)

    sbom = client.get(f"{base}/sbom").json()
    assert {c["name"] for c in sbom["items"]} == {"lodash", "@scope/gpl", "requests"}
    lodash = client.get(f"{base}/sbom", params={"q": "lod"}).json()["items"]
    assert [c["locations"] for c in lodash] == [["package-lock.json"]]
    copyleft = client.get(f"{base}/sbom", params={"license_category": "strong_copyleft"}).json()
    assert [c["name"] for c in copyleft["items"]] == ["@scope/gpl"]
    assert client.get(f"{base}/sbom", params={"package_type": "pypi"}).json()["total"] == 1

    export = client.get(f"{base}/sbom/export")
    assert export.json()["bomFormat"] == "CycloneDX"
    assert "attachment" in export.headers["content-disposition"]
    assert "my-shop-" in export.headers["content-disposition"]
    spdx = client.get(f"{base}/sbom/export", params={"format": "spdx"})
    assert spdx.json()["spdxVersion"] == "SPDX-2.3"

    # Another organisation sees none of it.
    other = TestClient(client.app, headers={"Origin": "http://localhost:3000"})
    register(other, "other@example.com", "Other")
    for path in ("secrets", "sbom", "sbom/export"):
        assert other.get(f"{base}/{path}").status_code == 404

    # Deleting the repository deletes the stored documents.
    key = sbom_key(org, scan["id"], "spdx")
    assert get_storage().exists(key)
    url = f"/api/v1/orgs/{org}/repositories/{scan['repository']['id']}"
    assert client.delete(url).status_code == 204
    assert not get_storage().exists(key)


def test_code_findings_hide_secret_lines(client: TestClient, fake_scanner: FakeScanner) -> None:
    fake_scanner.secrets = SECRETS  # a.js:9 and b.js:2
    fake_scanner.code = [
        _code("z.js", 2, 2, ["const n = 1"], "low"),
        _code("b.js", 1, 3, ["one", "token = 'raw-secret-value'", "three"]),
    ]
    org, scan = _scan(client)
    base = f"/api/v1/orgs/{org}/scans/{scan['id']}"
    assert scan["status"] == "completed"
    assert scan["summary"]["code"]["by_severity"] == {"high": 1, "medium": 0, "low": 1}
    page = client.get(f"{base}/code")
    first, second = page.json()["items"]
    assert first["snippet"] == ["one", "[hidden: possible secret]", "three"]
    assert second["snippet"] == ["const n = 1"]  # same line number, different file
    assert "raw-secret-value" not in page.text
    low = client.get(f"{base}/code", params={"severity": "low"}).json()
    assert (low["total"], low["items"][0]["path"]) == (1, "z.js")
    other = TestClient(client.app, headers={"Origin": "http://localhost:3000"})
    register(other, "other@example.com", "Other")
    assert other.get(f"{base}/code").status_code == 404


def test_no_code_excerpts_when_secrets_were_not_checked(
    client: TestClient, fake_scanner: FakeScanner
) -> None:
    fake_scanner.fail["gitleaks"] = ToolResult("failed", "timeout")
    fake_scanner.code = [_code("b.js", 1, 1, ["token = 'raw-secret-value'"])]
    org, scan = _scan(client)
    page = client.get(f"/api/v1/orgs/{org}/scans/{scan['id']}/code")
    assert page.json()["items"][0]["snippet"] is None
    assert "raw-secret-value" not in page.text


def test_unanalysed_code_file_makes_scan_partial(
    client: TestClient, fake_scanner: FakeScanner
) -> None:
    fake_scanner.code_extra = {"files_not_analysed": ["a.js"], "files_not_analysed_count": 1}
    _, scan = _scan(client)
    assert scan["status"] == "partial"
    assert scan["summary"]["code"]["status"] == "incomplete"


@pytest.mark.parametrize(
    "tool,stage", [("gitleaks", "secrets"), ("semgrep", "code"), ("syft", "sbom")]
)
def test_missing_scanner_is_partial_not_clean(
    client: TestClient, fake_scanner: FakeScanner, tool: str, stage: str
) -> None:
    fake_scanner.fail[tool] = ToolResult("unavailable", "scanner_not_running")
    org, scan = _scan(client)
    assert scan["status"] == "partial"
    page = client.get(f"/api/v1/orgs/{org}/scans/{scan['id']}/{stage}").json()
    assert page == {"items": [], "total": 0, "status": "unavailable"}
    assert any(e["stage"] == stage and e["level"] == "error" for e in scan["events"])
    if stage == "sbom":
        export = client.get(f"/api/v1/orgs/{org}/scans/{scan['id']}/sbom/export")
        assert export.status_code == 404


@pytest.mark.parametrize(
    "licenses,expected",
    [
        ([], "unknown"),
        (["MIT"], "permissive"),
        (["(MIT OR GPL-3.0-only)"], "permissive"),
        (["MIT AND GPL-2.0-or-later"], "strong_copyleft"),
        (["MIT OR Apache-2.0 AND GPL-2.0-only"], "permissive"),
        (["(MIT OR Apache-2.0) AND GPL-2.0-only"], "strong_copyleft"),
        (["GPL-2.0-only WITH Classpath-exception-2.0"], "strong_copyleft"),
        (["LGPL-3.0-only"], "weak_copyleft"),
        (["MIT", "AGPL-3.0-only"], "network_copyleft"),
        (["Custom-1.0"], "unrecognised"),
        (["MIT AND Custom-1.0"], "unrecognised"),
        (["MIT OR Custom-1.0"], "permissive"),
        (["SEE LICENSE IN LICENSE.md"], "unrecognised"),
        (["(MIT"], "unrecognised"),
        (["(" * 5000], "unrecognised"),
    ],
)
def test_license_categories(licenses: list[str], expected: str) -> None:
    assert categorise(licenses) == expected


@pytest.fixture
def jobs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "jobs"
    (root / "queue").mkdir(parents=True)
    (root / "out").mkdir()
    monkeypatch.setattr(get_settings(), "scanjobs_root", root)
    return root


def test_run_tool_exchanges_files_and_cleans_up(jobs: Path) -> None:
    (jobs / "heartbeat").touch()
    seen: list[dict] = []

    def scanner() -> None:
        while not (requests := list((jobs / "queue").glob("*.json"))):
            time.sleep(0.01)
        seen.append(json.loads(requests[0].read_text()))
        out = jobs / "out" / requests[0].stem
        out.mkdir()
        partial = out / "result.partial"
        partial.write_text('{"status": "ok", "version": "1", "findings": []}')
        partial.rename(out / "result.json")

    thread = threading.Thread(target=scanner, daemon=True)
    thread.start()
    scan_id = uuid.uuid4()
    with toolrunner.run_tool("gitleaks", scan_id, "repo") as result:
        assert (result.status, result.version, result.data["findings"]) == ("ok", "1", [])
    thread.join(5)
    assert seen == [{"tool": "gitleaks", "scan_id": str(scan_id), "name": "repo"}]
    assert not list((jobs / "queue").iterdir()) and not list((jobs / "out").iterdir())


def test_run_tool_without_scanner_or_on_timeout(
    jobs: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with toolrunner.run_tool("syft", uuid.uuid4(), "repo") as result:
        assert (result.status, result.reason) == ("unavailable", "scanner_not_running")
    heartbeat = jobs / "heartbeat"
    heartbeat.touch()
    os.utime(heartbeat, (time.time() - 60,) * 2)
    with toolrunner.run_tool("syft", uuid.uuid4(), "repo") as result:
        assert result.status == "unavailable"  # a stale heartbeat is not a live scanner
    heartbeat.touch()
    monkeypatch.setattr(get_settings(), "scanner_wait_seconds", 0)
    with toolrunner.run_tool("syft", uuid.uuid4(), "repo") as result:
        assert (result.status, result.reason) == ("failed", "timeout")
    assert not list((jobs / "queue").iterdir())
