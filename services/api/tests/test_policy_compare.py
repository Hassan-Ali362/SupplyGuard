"""Licence policies and SBOM comparison."""

import pytest
from fastapi.testclient import TestClient

from supplyguard.licensing import CATEGORIES, decide
from tests.conftest import FakeScanner, register
from tests.zipfactory import build_zip

RULES = {
    "network_copyleft": "deny",
    "strong_copyleft": "deny",
    "weak_copyleft": "review",
    "permissive": "allow",
    "unrecognised": "review",
    "unknown": "review",
}


@pytest.mark.parametrize(
    ("licenses", "action"),
    [
        (["MIT"], "allow"),
        (["GPL-3.0-only"], "deny"),
        (["MIT OR GPL-3.0-only"], "allow"),  # the user may choose
        (["MIT AND GPL-3.0-only"], "deny"),
        (["MIT", "LGPL-2.1-only"], "review"),  # separate licences all apply
        (["(MIT OR GPL-2.0-only) AND MPL-2.0"], "review"),
        ([], "review"),
        (["Custom terms, see file"], "review"),
        (["AGPL-3.0-only"], "allow"),  # by exception
        (["MIT AND BSD-3-Clause"], "deny"),  # by exception
        (["Our Company Licence"], "allow"),  # an exception for a name, not an SPDX id
    ],
)
def test_decide(licenses: list[str], action: str) -> None:
    exceptions = {
        "agpl-3.0-only": "allow",
        "bsd-3-clause": "deny",
        "our company licence": "allow",
    }
    assert set(RULES) == set(CATEGORIES)
    assert decide(licenses, RULES, exceptions) == action


def _component(name: str, version: str, *licenses: str) -> dict:
    return {
        "type": "library",
        "name": name,
        "version": version,
        "purl": f"pkg:npm/{name}@{version}",
        "licenses": [{"license": {"id": i}} for i in licenses],
    }


def _upload(client: TestClient, org: str, name: str = "app") -> tuple[str, str]:
    body = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("x.zip", build_zip({"a/b.txt": name}), "application/zip")},
        data={"name": name},
    ).json()
    return body["repository"]["id"], body["scan"]["id"]


def _org(me: dict) -> str:
    return me["memberships"][0]["organization"]["id"]


def test_policy_judges_existing_scans(client: TestClient, fake_scanner: FakeScanner) -> None:
    fake_scanner.components = [
        _component("a", "1.0.0", "MIT"),
        _component("b", "1.0.0", "GPL-3.0-only"),
        _component("c", "1.0.0"),
    ]
    org = _org(register(client))
    _, scan = _upload(client, org)
    policy, check = (
        f"/api/v1/orgs/{org}/license-policy",
        f"/api/v1/orgs/{org}/scans/{scan}/licenses",
    )

    assert client.get(policy).json()["configured"] is False
    assert client.get(check).json() == {
        "configured": False,
        "status": "complete",
        "counts": {},
        "items": [],
        "total": 0,
    }

    saved = client.put(policy, json={"rules": RULES, "exceptions": {" ISC ": "deny"}})
    assert saved.status_code == 200, saved.text
    assert saved.json()["exceptions"] == {"isc": "deny"}
    result = client.get(check).json()
    assert result["counts"] == {"deny": 1, "review": 1, "allow": 1}
    assert [(c["name"], c["action"]) for c in result["items"]] == [("b", "deny")]
    assert [c["name"] for c in client.get(check, params={"action": "review"}).json()["items"]] == [
        "c"
    ]

    client.put(policy, json={"rules": RULES | {"strong_copyleft": "allow"}})
    assert client.get(check).json()["counts"]["deny"] == 0
    assert client.delete(policy).status_code == 204
    assert client.get(policy).json()["configured"] is False


def test_policy_is_validated_and_private_to_the_organization(client: TestClient) -> None:
    org = _org(register(client))
    policy = f"/api/v1/orgs/{org}/license-policy"
    assert client.put(policy, json={"rules": {"permissive": "allow"}}).status_code == 422
    assert client.put(policy, json={"rules": RULES | {"unknown": "maybe"}}).status_code == 422
    twice = {"rules": RULES, "exceptions": {"MIT": "deny", "mit": "allow"}}
    assert client.put(policy, json=twice).status_code == 422
    register(client, "other@example.com", "Other")
    for response in (
        client.get(policy),
        client.put(policy, json={"rules": RULES}),
        client.delete(policy),
    ):
        assert response.status_code == 404


def test_only_admins_change_the_policy(client: TestClient) -> None:
    import uuid

    from sqlalchemy import update

    from supplyguard.db import session_scope
    from supplyguard.models import Membership, Role

    org = _org(register(client))
    with session_scope() as db:
        db.execute(
            update(Membership)
            .where(Membership.organization_id == uuid.UUID(org))
            .values(role=Role.MEMBER)
        )
    policy = f"/api/v1/orgs/{org}/license-policy"
    assert client.put(policy, json={"rules": RULES}).status_code == 403
    assert client.delete(policy).status_code == 403
    assert client.get(policy).status_code == 200


def test_compare_scans(client: TestClient, fake_scanner: FakeScanner) -> None:
    org = _org(register(client))
    fake_scanner.components = [
        _component("same", "1.0.0", "MIT"),
        _component("bumped", "1.0.0", "MIT"),
        _component("gone", "1.0.0", "MIT"),
        _component("two", "1.0.0"),
    ]
    repo, first = _upload(client, org)
    url = f"/api/v1/orgs/{org}/scans"
    assert client.get(f"{url}/{first}/compare").json()["status"] == "no_base"

    fake_scanner.components = [
        _component("same", "1.0.0", "MIT"),
        _component("bumped", "2.0.0", "GPL-3.0-only"),
        _component("new", "1.0.0", "ISC"),
        _component("two", "1.0.0"),
        _component("two", "2.0.0"),
    ]
    second = client.post(f"/api/v1/orgs/{org}/repositories/{repo}/scans").json()["id"]
    result = client.get(f"{url}/{second}/compare").json()
    assert result["status"] == "ok" and result["complete"] is True
    assert result["base"]["id"] == first
    assert result["counts"] == {"added": 2, "removed": 1, "updated": 1}
    changes = {c["name"]: c for c in result["items"]}
    assert set(changes) == {"bumped", "gone", "new", "two"}
    assert (changes["bumped"]["before"], changes["bumped"]["after"]) == (["1.0.0"], ["2.0.0"])
    assert changes["bumped"]["licenses_before"] == ["MIT"]
    assert changes["bumped"]["licenses_after"] == ["GPL-3.0-only"]
    assert (changes["two"]["kind"], changes["two"]["after"]) == ("added", ["2.0.0"])
    only = client.get(f"{url}/{second}/compare", params={"kind": "removed"}).json()
    assert [c["name"] for c in only["items"]] == ["gone"] and only["total"] == 1

    # The other way round, by naming the base.
    back = client.get(f"{url}/{first}/compare", params={"base": second}).json()
    assert back["counts"] == {"added": 1, "removed": 2, "updated": 1}

    _, unrelated = _upload(client, org, "other")
    for base in (unrelated, second):
        assert client.get(f"{url}/{second}/compare", params={"base": base}).status_code == 404


def test_compare_needs_both_sboms(client: TestClient, fake_scanner: FakeScanner) -> None:
    from supplyguard.scanning.toolrunner import ToolResult

    org = _org(register(client))
    repo, first = _upload(client, org)
    fake_scanner.fail["syft"] = ToolResult("failed", "timeout")
    second = client.post(f"/api/v1/orgs/{org}/repositories/{repo}/scans").json()["id"]
    result = client.get(f"/api/v1/orgs/{org}/scans/{second}/compare").json()
    assert result["status"] == "unavailable" and result["counts"] == {}
