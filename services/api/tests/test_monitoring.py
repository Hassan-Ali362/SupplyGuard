"""Policies, changes between scans, timeline, schedules, webhooks, notifications, CI tokens."""

import copy
import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from supplyguard.db import session_scope
from supplyguard.models import Membership, Repository, Role, Scan, SourceType
from supplyguard.monitoring import schedule
from supplyguard.scanning.toolrunner import ToolResult
from tests.conftest import FakeOsv, FakeScanner, register
from tests.test_vulnerability_scan import ADVISORY, LOCK, MALICIOUS, TRANSITIVE
from tests.zipfactory import build_zip

SECRET = {
    "rule_id": "github-pat",
    "description": "d",
    "path": ".env",
    "start_line": 3,
    "end_line": 3,
    "entropy": 4.0,
}


def _org(client: TestClient, **kw) -> str:  # noqa: ANN003
    return register(client, **kw)["memberships"][0]["organization"]["id"]


def _zip(lock: dict = LOCK) -> bytes:
    return build_zip({"p/package-lock.json": json.dumps(lock), "p/package.json": "{}"})


def _files(data: bytes) -> dict:
    return {"file": ("p.zip", data, "application/zip")}


def _create(client: TestClient, org: str, data: bytes) -> tuple[str, str]:
    body = client.post(
        f"/api/v1/orgs/{org}/repositories/upload", files=_files(data), data={"name": "shop"}
    ).json()
    return body["repository"]["id"], body["scan"]["id"]


def _next(client: TestClient, org: str, repo: str, data: bytes) -> str:
    url = f"/api/v1/orgs/{org}/repositories/{repo}/scans/upload"
    return client.post(url, files=_files(data)).json()["id"]


def _policy(client: TestClient, org: str, rule: str, config: dict, **extra) -> dict:  # noqa: ANN003
    body = {"name": rule, "rule": rule, "config": config, "outcome": "fail", "severity": "high"}
    resp = client.post(f"/api/v1/orgs/{org}/policies", json=body | extra)
    assert resp.status_code == 201, resp.text
    return resp.json()


@pytest.fixture
def advisories(fake_osv: FakeOsv) -> FakeOsv:
    fake_osv.add(ADVISORY, ("lodash", "4.17.20"))
    fake_osv.add(TRANSITIVE, ("minimist", "1.2.5"))
    fake_osv.add(MALICIOUS, ("evil-helper", "1.0.1"))
    return fake_osv


def test_policies_judge_a_scan(
    client: TestClient, advisories: FakeOsv, fake_scanner: FakeScanner
) -> None:
    org = _org(client)
    fake_scanner.secrets = [SECRET, SECRET | {"rule_id": "generic-api-key", "start_line": 9}]
    _policy(client, org, "vulnerabilities", {"severities": ["high"], "include_dev": False})
    _policy(client, org, "malicious_packages", {"levels": ["confirmed"]}, severity="critical")
    _policy(client, org, "secrets", {"include_generic": False})
    _policy(client, org, "risk_score", {"max_score": 99}, name="score ok")
    _policy(client, org, "risk_score", {"max_score": 5}, name="score low", outcome="review")
    _policy(client, org, "packages", {"mode": "never", "packages": ["npm:LODASH"]})
    only = {"mode": "only", "packages": ["lodash", "web", "evil-*"], "direct_only": True}
    _policy(client, org, "packages", only, name="approved")
    _policy(client, org, "licenses", {})
    _policy(client, org, "pinned_versions", {})
    _policy(client, org, "code", {"severities": ["high"]}, enabled=False)
    _, scan = _create(client, org, _zip())

    url = f"/api/v1/orgs/{org}/scans/{scan}/policies"
    body = client.get(url).json()
    got = {r["policy"]["name"]: r for r in body["results"]}
    assert body["verdict"] == "fail" and not body["outdated"]
    assert {n: r["result"] for n, r in got.items()} == {
        "vulnerabilities": "fail",
        "malicious_packages": "fail",
        "secrets": "fail",
        "score ok": "pass",
        "score low": "review",
        "packages": "fail",
        "approved": "pass",
        "licenses": "review",  # no licence policy is set
        "pinned_versions": "pass",
    }
    assert got["vulnerabilities"]["evidence"] == [
        "lodash@4.17.20: GHSA-test-lodash-0001 (high), fixed in 4.17.21"
    ]
    assert got["secrets"]["violations"] == 1
    assert "no licence policy" in got["licenses"]["message"]

    # Editing a policy leaves the stored result alone until someone asks again.
    first = client.get(f"/api/v1/orgs/{org}/policies").json()[0]
    off = {k: first[k] for k in ("name", "rule", "config", "severity")}
    off |= {"outcome": "review", "enabled": True}
    client.put(f"/api/v1/orgs/{org}/policies/{first['id']}", json=off)
    assert client.get(url).json()["outdated"]
    again = client.post(url).json()
    assert not again["outdated"]
    assert {r["policy"]["name"]: r["result"] for r in again["results"]}[
        "vulnerabilities"
    ] == "review"
    # Deleting one keeps what it said.
    client.delete(f"/api/v1/orgs/{org}/policies/{first['id']}")
    kept = client.get(url).json()
    assert kept["outdated"] and len(kept["results"]) == 9


def test_missing_checks_never_pass(
    client: TestClient, fake_osv: FakeOsv, fake_scanner: FakeScanner
) -> None:
    org = _org(client)
    fake_osv.fail = True
    fake_scanner.fail["gitleaks"] = ToolResult("unavailable", "scanner_not_running")
    client.post(f"/api/v1/orgs/{org}/policies/starter")
    assert len(client.post(f"/api/v1/orgs/{org}/policies/starter").json()) == 5  # no copies
    _, scan = _create(client, org, _zip())
    body = client.get(f"/api/v1/orgs/{org}/scans/{scan}/policies").json()
    result = {r["policy"]["name"]: r for r in body["results"]}
    assert body["verdict"] == "review"
    assert result["No critical vulnerabilities"]["result"] == "review"
    assert "did not run" in result["No critical vulnerabilities"]["message"]
    assert result["No exposed secrets"]["result"] == "review"
    assert result["Versions are pinned"]["result"] == "pass"


def test_policy_validation_and_access(client: TestClient) -> None:
    org = _org(client)
    url = f"/api/v1/orgs/{org}/policies"
    base = {"name": "x", "rule": "risk_score", "outcome": "fail", "severity": "low"}
    for config in ({}, {"max_score": 200}, {"max_score": 5, "extra": 1}):
        assert client.post(url, json=base | {"config": config}).status_code == 422
    good = base | {"config": {"max_score": 5}}
    policy = client.post(url, json=good).json()
    assert client.post(url, json=good).status_code == 409

    with session_scope() as db:
        db.scalar(select(Membership)).role = Role.MEMBER
    assert client.post(url, json=good | {"name": "y"}).status_code == 403
    client.cookies.clear()
    other = _org(client, email="b@example.com", name="B")
    assert client.get(url).status_code == 404
    assert client.delete(f"/api/v1/orgs/{other}/policies/{policy['id']}").status_code == 404


def test_changes_timeline_and_notifications(
    client: TestClient, fake_osv: FakeOsv, fake_scanner: FakeScanner
) -> None:
    org = _org(client)
    fake_osv.add(ADVISORY, ("lodash", "4.17.20"))
    repo, first = _create(client, org, _zip())
    assert client.get(f"/api/v1/orgs/{org}/scans/{first}/changes").json()["base_scan_id"] is None
    assert client.get(f"/api/v1/orgs/{org}/notifications").json() == {"items": [], "unread": 0}

    # lodash is fixed, a malicious package arrives, a secret appears, minimist gets an advisory.
    _policy(client, org, "secrets", {})
    changed = copy.deepcopy(LOCK)
    changed["packages"]["node_modules/lodash"]["version"] = "4.17.21"
    changed["packages"]["node_modules/new-one"] = {"version": "1.0.0"}
    changed["packages"][""]["dependencies"]["new-one"] = "1.0.0"
    fake_osv.add(TRANSITIVE, ("minimist", "1.2.5"))
    fake_osv.add(
        MALICIOUS
        | {
            "affected": [
                {"package": {"ecosystem": "npm", "name": "new-one"}, "versions": ["1.0.0"]}
            ]
        },
        ("new-one", "1.0.0"),
    )
    from supplyguard.security.ratelimit import get_redis

    get_redis().flushdb()  # OSV answers are cached for some hours
    fake_scanner.secrets = [SECRET]
    second = _next(client, org, repo, _zip(changed))

    body = client.get(f"/api/v1/orgs/{org}/scans/{second}/changes").json()
    change = body["changes"]
    assert body["base_scan_id"] == first and change["not_comparable"] == []
    new = {f["package"]: f for f in change["findings"]["new"]}
    assert set(new) == {"new-one", "minimist"}
    assert new["minimist"]["package_was_present"] and not new["new-one"]["package_was_present"]
    assert [f["package"] for f in change["findings"]["resolved"]] == ["lodash"]
    assert {(p["name"], p["kind"]) for p in change["packages"]} == {
        ("lodash", "updated"),
        ("new-one", "added"),
    }
    assert change["secrets"]["new"] == [{"path": ".env", "rule_id": "github-pat", "count": 1}]
    assert change["policies"] == [{"name": "secrets", "before": None, "after": "fail"}]
    assert change["counts"]["findings_new"] == 2

    page = client.get(f"/api/v1/orgs/{org}/notifications").json()
    kinds = {n["kind"] for n in page["items"]}
    assert kinds >= {"malicious_package", "new_vulnerabilities", "new_secrets", "policy_failed"}
    assert page["unread"] == len(page["items"])
    client.post(f"/api/v1/orgs/{org}/notifications/seen")
    assert client.get(f"/api/v1/orgs/{org}/notifications").json()["unread"] == 0

    line = client.get(f"/api/v1/orgs/{org}/repositories/{repo}/timeline").json()
    assert [p["scan_id"] for p in line["points"]] == [first, second]
    assert line["points"][1]["changes"]["findings_resolved"] == 1
    assert line["points"][1]["policies"]["verdict"] == "fail"
    assert {k: line["remediation"][k] for k in ("seen", "open", "resolved")} == {
        "seen": 3,
        "open": 2,
        "resolved": 1,
    }

    # Without a vulnerability check nothing may look resolved.
    fake_osv.fail = True
    get_redis().flushdb()
    third = _next(client, org, repo, _zip(changed))
    change = client.get(f"/api/v1/orgs/{org}/scans/{third}/changes").json()["changes"]
    assert change["findings"] is None and "vulnerabilities" in change["not_comparable"]
    assert change["counts"]["findings_resolved"] is None
    line = client.get(f"/api/v1/orgs/{org}/repositories/{repo}/timeline").json()
    assert line["remediation"]["open"] == 2


def test_scheduled_scans(client: TestClient, inline_scans: list) -> None:
    org = _org(client)
    repo, _ = _create(client, org, _zip())
    url = f"/api/v1/orgs/{org}/repositories/{repo}/schedule"
    assert client.put(url, json={"schedule": "hourly"}).status_code == 422
    assert client.put(url, json={"schedule": "daily"}).json()["next_scan_at"]
    assert schedule.start_due_scans() == 0
    with session_scope() as db:
        db.scalar(select(Repository)).next_scan_at = datetime.now(UTC) - timedelta(hours=3)
    assert schedule.start_due_scans() == 1
    assert schedule.start_due_scans() == 0
    detail = client.get(f"/api/v1/orgs/{org}/repositories/{repo}").json()
    assert detail["latest_scan"]["trigger"] == "schedule"
    assert detail["latest_scan"]["status"] in ("completed", "partial")
    assert client.put(url, json={"schedule": "off"}).json()["next_scan_at"] is None


def test_github_webhook(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from supplyguard.scanning import dispatch

    queued: list = []
    monkeypatch.setattr(dispatch, "enqueue_scan", queued.append)
    org = _org(client)
    with session_scope() as db:
        repo = Repository(
            organization_id=org,
            name="r",
            source_type=SourceType.GITHUB,
            github_owner="Acme",
            github_repo="shop",
        )
        db.add(repo)
        db.flush()
        repo_id = str(repo.id)
    push = {
        "ref": "refs/heads/main",
        "after": "a" * 40,
        "repository": {"full_name": "acme/shop", "default_branch": "main"},
    }

    def send(secret: str, body: dict, event: str = "push", target: str = repo_id):  # noqa: ANN202
        raw = json.dumps(body).encode()
        sign = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
        return client.post(
            f"/api/v1/hooks/github/{target}",
            content=raw,
            headers={"X-Hub-Signature-256": f"sha256={sign}", "X-GitHub-Event": event},
        )

    # Without a secret nothing is accepted, not even a signature made with the filler key.
    assert send("0" * 64, push).status_code == 401
    made = client.post(f"/api/v1/orgs/{org}/repositories/{repo_id}/webhook").json()
    secret = made["secret"]
    assert made["path"].endswith(repo_id) and len(secret) == 64
    detail = client.get(f"/api/v1/orgs/{org}/repositories/{repo_id}")
    assert detail.json()["webhook_enabled"] and secret not in detail.text

    assert send("wrong", push).status_code == 401
    assert send(secret, push, target="00000000-0000-0000-0000-000000000000").status_code == 401
    assert send(secret, {}, event="ping").json() == {"result": "pong"}
    assert "ignored" in send(secret, push, event="issues").json()["result"]
    assert "ignored" in send(secret, push | {"ref": "refs/heads/dev"}).json()["result"]
    assert "deleted" in send(secret, push | {"after": "0" * 40}).json()["result"]
    assert send(secret, {"ref": 1}).status_code == 422
    foreign = {"full_name": "acme/other", "default_branch": "main"}
    assert send(secret, push | {"repository": foreign}).status_code == 422
    assert queued == []
    assert send(secret, push).json() == {"result": "scan started"}
    assert "already received" in send(secret, push).json()["result"]
    assert "waiting" in send(secret, push | {"after": "b" * 40}).json()["result"]
    assert len(queued) == 1
    with session_scope() as db:
        assert db.scalar(select(Scan)).trigger == "webhook"
    client.delete(f"/api/v1/orgs/{org}/repositories/{repo_id}/webhook")
    assert send(secret, push | {"after": "c" * 40}).status_code == 401


def test_ci_token_and_upload(client: TestClient, advisories: FakeOsv) -> None:
    org = _org(client)
    _policy(client, org, "vulnerabilities", {"severities": ["high"]})
    made = client.post(f"/api/v1/orgs/{org}/tokens", json={"name": "build"}).json()
    token = made["token"]
    listed = client.get(f"/api/v1/orgs/{org}/tokens")
    assert token not in listed.text and listed.json()[0]["prefix"] == token[:10]

    client.cookies.clear()
    auth = {"Authorization": f"Bearer {token}"}
    data = {"repository": "shop"}
    up = client.post("/api/v1/ci/upload", files=_files(_zip()), data=data, headers=auth)
    assert up.status_code == 201, up.text
    body = up.json()
    assert body["finished"] and body["verdict"] == "fail"
    assert body["policies"][0]["evidence"][0].startswith("lodash@4.17.20")
    # The same name adds a version instead of a second repository.
    again = client.post("/api/v1/ci/upload", files=_files(_zip()), data=data, headers=auth)
    assert again.status_code == 201
    got = client.get(f"/api/v1/ci/scans/{body['scan_id']}", headers=auth).json()
    assert got["verdict"] == "fail"

    # The token opens nothing else, and another workspace's token sees nothing.
    assert client.get(f"/api/v1/orgs/{org}/repositories", headers=auth).status_code == 401
    assert client.get(f"/api/v1/ci/scans/{body['scan_id']}").status_code == 401
    other = _org(client, email="b@example.com", name="B")
    theirs = client.post(f"/api/v1/orgs/{other}/tokens", json={"name": "x"}).json()["token"]
    client.cookies.clear()
    foreign = {"Authorization": f"Bearer {theirs}"}
    assert client.get(f"/api/v1/ci/scans/{body['scan_id']}", headers=foreign).status_code == 404

    # It stops working when the person who made it loses the role.
    with session_scope() as db:
        member = db.scalar(select(Membership).where(Membership.organization_id == org))
        member.role = Role.MEMBER
    assert client.get(f"/api/v1/ci/scans/{body['scan_id']}", headers=auth).status_code == 401
