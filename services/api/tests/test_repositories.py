from fastapi.testclient import TestClient

from supplyguard.config import get_settings
from tests.conftest import ORIGIN, register
from tests.zipfactory import build_zip, sample_project


def _org(me: dict) -> str:
    return me["memberships"][0]["organization"]["id"]


def _upload(client: TestClient, org: str, data: bytes, name: str = "myapp"):
    return client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("project.zip", data, "application/zip")},
        data={"name": name},
    )


def test_zip_upload_runs_full_pipeline(client: TestClient, inline_scans: list) -> None:
    org = _org(register(client))
    resp = _upload(client, org, sample_project())
    assert resp.status_code == 201, resp.text
    scan_id = resp.json()["scan"]["id"]
    assert len(inline_scans) == 1

    scan = client.get(f"/api/v1/orgs/{org}/scans/{scan_id}").json()
    assert scan["status"] == "completed", scan
    assert scan["stages_done"] == scan["stages_total"] == 11
    assert [e["stage"] for e in scan["events"]][:1] == ["setup"]
    assert {m["path"] for m in scan["manifests"]} == {
        "package.json",
        "package-lock.json",
        "api/requirements.txt",
        "Dockerfile",
    }  # root folder stripped; node_modules skipped
    assert scan["summary"]["manifests_without_lockfile"] == []  # pinned, so analysed
    assert scan["file_count"] == 7

    overview = client.get(f"/api/v1/orgs/{org}/overview").json()
    assert overview["repositories"] == 1
    assert overview["scans_by_status"] == {"completed": 1}
    assert overview["ecosystems_detected"] == ["container", "npm", "pypi"]


def test_malicious_zip_rejected_at_upload(client: TestClient, inline_scans: list) -> None:
    org = _org(register(client))
    resp = _upload(client, org, build_zip({"../../etc/cron.d/x": "pwn"}))
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "archive_rejected"
    assert inline_scans == []
    assert client.get(f"/api/v1/orgs/{org}/repositories").json() == []


def test_non_zip_rejected(client: TestClient) -> None:
    org = _org(register(client))
    resp = _upload(client, org, b"#!/bin/sh\necho hi\n")
    assert resp.status_code == 422 and resp.json()["error"]["code"] == "not_a_zip"


def test_oversized_upload_rejected(client: TestClient, monkeypatch) -> None:  # noqa: ANN001
    from supplyguard.api.main import create_app

    monkeypatch.setattr(get_settings(), "max_upload_bytes", 1024 * 1024)
    small = TestClient(create_app(), headers={"Origin": ORIGIN})
    org = _org(register(small))
    # Over the request cap (limit + 1 MB multipart allowance): rejected by the middleware.
    resp = _upload(small, org, b"PK\x03\x04" + b"\0" * (3 * 1024 * 1024))
    assert resp.status_code == 413
    # Within the request cap but over the archive limit: rejected while streaming.
    resp = _upload(small, org, b"PK\x03\x04" + b"\0" * (1024 * 1024 + 10))
    assert resp.status_code == 422 and resp.json()["error"]["code"] == "upload_too_large"


def test_duplicate_name_conflict(client: TestClient) -> None:
    org = _org(register(client))
    assert _upload(client, org, sample_project()).status_code == 201
    assert _upload(client, org, sample_project()).status_code == 409


def test_rescan_reuses_archive(client: TestClient, inline_scans: list) -> None:
    org = _org(register(client))
    repo_id = _upload(client, org, sample_project()).json()["repository"]["id"]
    resp = client.post(f"/api/v1/orgs/{org}/repositories/{repo_id}/scans")
    assert resp.status_code == 201
    detail = client.get(f"/api/v1/orgs/{org}/repositories/{repo_id}").json()
    assert [s["status"] for s in detail["scans"]] == ["completed", "completed"]
    assert len(inline_scans) == 2


def test_organizations_are_isolated(client: TestClient) -> None:
    org_a = _org(register(client, "alice@example.com", "Alice"))
    created = _upload(client, org_a, sample_project()).json()
    repo_id, scan_id = created["repository"]["id"], created["scan"]["id"]

    from supplyguard.api.main import create_app

    bob = TestClient(create_app(), headers={"Origin": ORIGIN})
    org_b = _org(register(bob, "bob@example.com", "Bob"))

    # Bob cannot reach Alice's org, repository or scan, by any route. All 404, never 403.
    assert bob.get(f"/api/v1/orgs/{org_a}/repositories").status_code == 404
    assert bob.get(f"/api/v1/orgs/{org_a}/overview").status_code == 404
    assert bob.get(f"/api/v1/orgs/{org_a}/scans/{scan_id}").status_code == 404
    assert bob.delete(f"/api/v1/orgs/{org_a}/repositories/{repo_id}").status_code == 404
    # ...nor by addressing Alice's objects through his own org.
    assert bob.get(f"/api/v1/orgs/{org_b}/repositories/{repo_id}").status_code == 404
    assert bob.get(f"/api/v1/orgs/{org_b}/scans/{scan_id}").status_code == 404
    assert bob.post(f"/api/v1/orgs/{org_b}/repositories/{repo_id}/scans").status_code == 404


def test_unauthenticated_access_denied(client: TestClient) -> None:
    org = _org(register(client))
    client.cookies.clear()
    assert client.get(f"/api/v1/orgs/{org}/repositories").status_code == 401


def test_delete_repository_removes_archive(client: TestClient) -> None:
    from supplyguard.storage import get_storage

    org = _org(register(client))
    created = _upload(client, org, sample_project()).json()
    repo_id = created["repository"]["id"]
    scan = client.get(f"/api/v1/orgs/{org}/scans/{created['scan']['id']}").json()
    key = f"archives/{org}/{scan['archive_sha256']}.zip"
    assert get_storage().exists(key)

    assert client.delete(f"/api/v1/orgs/{org}/repositories/{repo_id}").status_code == 204
    assert not get_storage().exists(key)
    assert client.get(f"/api/v1/orgs/{org}/repositories/{repo_id}").status_code == 404


def test_github_import_invalid_url(client: TestClient, inline_scans: list) -> None:
    org = _org(register(client))
    resp = client.post(
        f"/api/v1/orgs/{org}/repositories/github", json={"url": "http://169.254.169.254/"}
    )
    assert resp.status_code == 422 and resp.json()["error"]["code"] == "invalid_url"
    assert inline_scans == []
