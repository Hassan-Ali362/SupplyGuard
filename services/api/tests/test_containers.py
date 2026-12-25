"""Dockerfile and Compose checks, exported images, distribution version order."""

import io
import json
import tarfile
from datetime import date
from itertools import pairwise
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from supplyguard.ingestion import IngestionError
from supplyguard.intel import advisories
from supplyguard.intel.distro import end_of_life, parse_apk, parse_deb
from supplyguard.intel.osv import osv_ecosystem
from supplyguard.models import SbomComponent
from supplyguard.scanning.containers import (
    check_compose,
    check_dockerfile,
    image_packages,
    read_image_config,
)
from supplyguard.scanning.toolrunner import ToolResult
from tests.conftest import FakeOsv, FakeScanner, register
from tests.zipfactory import build_zip

DOCKERFILE = r"""# comment
ARG BASE=python:3.8-slim
ARG UNKNOWN
FROM node:22.11.0 AS build
RUN curl -fsSL https://example.test/install.sh \
    | bash
ENV API_TOKEN=supersecretvalue DEBUG=1
FROM ${BASE}
COPY --from=build /app /app
FROM ${UNKNOWN}
ENV DB_PASSWORD_FILE=/run/secrets/db
ENV DB_PASSWORD=$PASSED
ADD https://example.test/x.tgz /x
RUN wget --no-check-certificate https://example.test/y && chmod -R 777 /srv
RUN <<EOF
USER nobody
EOF
"""


def _rules(hits: list) -> set[tuple[str, int]]:
    return {(h.rule_id, h.line) for h in hits}


def test_dockerfile_rules() -> None:
    images, hits = check_dockerfile(DOCKERFILE, "Dockerfile")
    assert [i["image"] for i in images] == ["node:22.11.0", "python:3.8-slim"]
    assert _rules(hits) == {
        ("download-to-shell", 5),
        ("secret-in-image", 7),
        ("base-image-eol", 8),
        ("remote-add", 13),
        ("tls-check-off", 14),
        ("world-writable", 14),
        ("runs-as-root", 10),  # "USER nobody" is text inside a here-document
    }
    assert "supersecretvalue" not in repr(hits)


@pytest.mark.parametrize(
    "text,expected",
    [
        ("FROM alpine\nUSER app\n", {("base-image-floating", 1)}),
        ("FROM alpine:latest\nUSER 1000:0\n", {("base-image-floating", 1)}),
        (f"FROM alpine@sha256:{'a' * 64}\nUSER app\n", set()),
        ("FROM scratch\nUSER app\n", set()),
        ("FROM acme/x:1 AS base\nUSER app\nFROM base\n", set()),
        ("FROM acme/x:1 AS base\nUSER app\nFROM base\nUSER 0\n", {("runs-as-root", 3)}),
        ("FROM python:3.13-buster\nUSER app\n", {("base-image-eol", 1)}),
        ("FROM acme/x:1\nRUN curl -sk https://a.test -o x\nUSER a\n", {("tls-check-off", 2)}),
        ("FROM acme/x:1\nRUN curl -sSL https://a.test -o mask\nUSER a\n", set()),
        ("", set()),
    ],
)
def test_dockerfile_cases(text: str, expected: set) -> None:
    assert _rules(check_dockerfile(text, "Dockerfile")[1]) == expected


def test_compose_rules() -> None:
    text = """
x-base: &base
  privileged: true
services:
  web:
    <<: *base
    image: redis:latest
    network_mode: host
    cap_add: [SYS_ADMIN, NET_BIND_SERVICE]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      - DB_PASSWORD=hunter22
      - OTHER_PASSWORD=${FROM_ENV}
  own:
    build: .
    image: acme/app
    environment: {API_KEY: abc123, MODE: prod}
"""
    images, hits = check_compose(text, "compose.yml")
    assert [i["image"] for i in images] == ["redis:latest"]
    assert _rules(hits) == {
        ("privileged", 3),
        ("base-image-floating", 7),
        ("host-namespace", 8),
        ("strong-capability", 9),
        ("docker-socket", 11),
        ("secret-in-compose", 13),
        ("secret-in-compose", 18),
    }
    assert "hunter22" not in repr(hits) and "abc123" not in repr(hits)


def test_debian_order() -> None:
    ordered = ["1.0~rc1", "1.0", "1.0-1~deb12u1", "1.0-1", "1.0-1+b1", "1.0-1.1", "1.0-2", "1.0a-1",
               "1.0+x-1", "1.2", "1.10", "1:0.1"]  # fmt: skip
    keys = [parse_deb(v) for v in ordered]
    assert None not in keys
    assert all(a < b for a, b in pairwise(keys))
    assert parse_deb("1.0") == parse_deb("1.0-0") or parse_deb("1.0") < parse_deb("1.0-1")
    assert parse_deb("not a version") is None


def test_alpine_order() -> None:
    ordered = ["1.2_alpha1", "1.2_rc2", "1.2", "1.2-r1", "1.2-r10", "1.2_p1", "1.2a", "1.2.1",
               "1.10"]  # fmt: skip
    keys = [parse_apk(v) for v in ordered]
    assert None not in keys
    assert all(a < b for a, b in pairwise(keys))
    assert parse_apk("one") is None


def test_ecosystem_names_and_end_of_life() -> None:
    assert osv_ecosystem("debian:12") == "Debian:12"
    assert osv_ecosystem("alpine:3.22") == "Alpine:v3.22"
    assert osv_ecosystem("ubuntu:22.04") == "Ubuntu:22.04:LTS"
    assert osv_ecosystem("ubuntu:25.10") == "Ubuntu:25.10"
    day = date(2026, 12, 25)
    assert end_of_life("python", "3.8-slim", day) == ("3.8", date(2024, 10, 7))
    assert end_of_life("debian", "buster-slim", day)[0] == "10"
    assert end_of_life("python", "3.13", day) is None
    assert end_of_life("acme/app", "1", day) is None


def _record(id_: str, eco: str, name: str, fixed: str | None, **affected) -> dict:  # noqa: ANN003
    events = [{"introduced": "0"}, *([{"fixed": fixed}] if fixed else [])]
    return {
        "id": id_,
        "modified": "2026-01-01T00:00:00Z",
        "summary": id_,
        "affected": [
            {
                "package": {"ecosystem": eco, "name": name},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
                **affected,
            }
        ],
    }


def test_distribution_range_check() -> None:
    record = _record("DEBIAN-CVE-1", "Debian:12", "openssl", "3.0.17-1~deb12u2")
    assert advisories.match(record, "Debian:12", "openssl", "3.0.16-1~deb12u1").confirmed is True
    assert advisories.match(record, "Debian:12", "openssl", "3.0.17-1~deb12u2").confirmed is False


def _image(user: str = "", tags: int = 1, extra: dict | None = None) -> bytes:
    config = {
        "os": "linux",
        "architecture": "amd64",
        "created": "2024-01-01T00:00:00Z",
        "config": {"User": user, "Env": ["PATH=/bin", "API_TOKEN=supersecretvalue"]},
    }
    files = {
        "manifest.json": [{"Config": "c.json", "RepoTags": ["acme/app:1"], "Layers": []}] * tags,
        "c.json": config,
    } | (extra or {})
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, value in files.items():
            data = json.dumps(value).encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def test_image_config_rejects_other_files(tmp_path: Path) -> None:
    file = tmp_path / "x.tar"
    for data in (_image(tags=2), _image(extra={"manifest.json": {}}), b"ustar" * 200):
        file.write_bytes(data)
        with pytest.raises(IngestionError):
            read_image_config(file)


def test_image_package_versions() -> None:
    def component(name: str, version: str) -> SbomComponent:
        purl = f"pkg:golang/{name}@{version}"
        return SbomComponent(
            name=name, version=version, kind="library", package_type="golang", purl=purl,
            locations=[],
        )  # fmt: skip

    found, skipped = image_packages(
        [
            component("stdlib", "go1.27.5"),
            component("stdlib", "go1.26rc1"),
            component("example.test/x", "v1.2.0"),
            component("example.test/main", "(devel)"),
        ]
    )
    assert set(found) == {
        ("go", "stdlib", "1.27.5"),
        ("go", "stdlib", "1.26.0-rc.1"),
        ("go", "example.test/x", "v1.2.0"),
    }
    assert skipped == {"golang": 1}


def test_image_packages_of_other_languages() -> None:
    def component(kind: str, name: str, version: str) -> SbomComponent:
        purl = f"pkg:{kind}/{name}@{version}"
        return SbomComponent(
            name=name, version=version, kind="library", package_type=kind, purl=purl, locations=[]
        )

    found, skipped = image_packages(
        [
            component("gem", "rack", "2.2.3"),
            component("composer", "symfony/http-kernel", "v5.4.0"),
            component("nuget", "Newtonsoft.Json", "12.0.3"),
            component("maven", "log4j-core", "2.14.1"),  # Syft only guesses the group
        ]
    )
    assert set(found) == {
        ("rubygems", "rack", "2.2.3"),
        ("packagist", "symfony/http-kernel", "v5.4.0"),
        ("nuget", "Newtonsoft.Json", "12.0.3"),
    }
    assert skipped == {"maven": 1}


DISTRO = "arch=amd64&distro=debian-12"
IMAGE_COMPONENTS = [
    {"type": "operating-system", "name": "debian", "version": "12"},
    *(
        {"type": "library", "name": name, "version": "3.0.16-1~deb12u1",
         "purl": f"pkg:deb/debian/{name}@3.0.16-1~deb12u1?{DISTRO}&upstream=openssl"}
        for name in ("libssl3", "openssl-tools")
    ),
    {"type": "library", "name": "zlib1g", "version": "1:1.2.13+b1",
     "purl": f"pkg:deb/debian/zlib1g@1%3A1.2.13%2Bb1?{DISTRO}&upstream=zlib%401%3A1.2.13"},
    {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
    {"type": "application", "name": "redis", "version": "7.2", "purl": "pkg:generic/redis@7.2"},
]  # fmt: skip


def _upload(client: TestClient, org: str, data: bytes):  # noqa: ANN202
    return client.post(
        f"/api/v1/orgs/{org}/repositories/image/upload",
        files={"file": ("i.tar", data, "application/x-tar")},
        data={"name": "app image"},
    )


def test_image_scan_end_to_end(
    client: TestClient, fake_osv: FakeOsv, fake_scanner: FakeScanner
) -> None:
    fake_osv.add(
        _record("DEBIAN-CVE-1", "Debian:12", "openssl", "3.0.17-1~deb12u2"),
        ("openssl", "3.0.16-1~deb12u1"),
    )
    fake_osv.add(
        _record(
            "DEBIAN-CVE-2", "Debian:12", "zlib", None, ecosystem_specific={"urgency": "unimportant"}
        ),
        ("zlib", "1:1.2.13"),
    )
    fake_scanner.components = IMAGE_COMPONENTS
    org = register(client)["memberships"][0]["organization"]["id"]
    for rule, config in (
        ("containers", {"severities": ["high"]}),
        ("secrets", {"include_generic": False}),
    ):
        body = {"name": rule, "rule": rule, "config": config, "outcome": "fail", "severity": "high"}
        assert client.post(f"/api/v1/orgs/{org}/policies", json=body).status_code == 201
    created = _upload(client, org, _image())
    assert created.status_code == 201, created.text
    repo, scan_id = created.json()["repository"]["id"], created.json()["scan"]["id"]
    base = f"/api/v1/orgs/{org}/scans/{scan_id}"
    scan = client.get(base).json()
    # One package is of a type that no advisory source covers, so the result is partial.
    assert scan["status"] == "partial"
    assert scan["stages_done"] == scan["stages_total"] == 4
    assert scan["risk_score"] is None
    summary = scan["summary"]
    assert summary["dependencies"]["not_checked"] == {"generic": 1}
    assert summary["dependencies"]["total"] == 3
    assert summary["vulnerabilities"]["findings"] == 1
    assert [n["id"] for n in summary["vulnerabilities"]["notices"]] == ["DEBIAN-CVE-2"]
    assert summary["containers"]["image"]["system"] == "debian 12"
    assert "supersecretvalue" not in json.dumps(scan)

    finding = client.get(f"{base}/findings").json()["items"][0]
    assert finding["package"]["name"] == "openssl"
    detail = client.get(f"/api/v1/orgs/{org}/findings/{finding['id']}").json()
    assert detail["evidence"]["installed"] == ["libssl3", "openssl-tools"]
    assert "3.0.17-1~deb12u2" in detail["remediation"]["summary"]

    page = client.get(f"{base}/containers").json()
    assert {i["rule_id"] for i in page["items"]} == {"runs-as-root", "secret-in-image"}
    assert "supersecretvalue" not in json.dumps(page)

    # A rule about secrets in source code says nothing about an image.
    judged = client.get(f"{base}/policies").json()
    assert [(r["policy"]["rule"], r["result"]) for r in judged["results"]] == [
        ("containers", "fail")
    ]
    assert judged["outdated"] is False
    dep = client.get(f"{base}/dependencies").json()["items"][0]
    options = client.get(f"{base}/dependencies/{dep['id']}/options")
    assert options.status_code == 409
    report = client.get(f"{base}/report.md")
    assert report.status_code == 200 and "Container runs as root" in report.text

    second = client.post(
        f"/api/v1/orgs/{org}/repositories/{repo}/image/upload",
        files={"file": ("i.tar", _image("app"), "application/x-tar")},
    )
    assert second.status_code == 201, second.text
    changes = client.get(f"/api/v1/orgs/{org}/scans/{second.json()['id']}/changes").json()
    assert changes["changes"]["counts"]["containers_resolved"] == 1
    assert changes["changes"]["not_comparable"] == []


def test_image_upload_is_checked(client: TestClient, fake_scanner: FakeScanner) -> None:
    org = register(client)["memberships"][0]["organization"]["id"]
    resp = _upload(client, org, build_zip({"a": "b"}))
    assert (resp.status_code, resp.json()["error"]["code"]) == (422, "not_an_image")
    # Without a package list nothing is known, so the scan must not look finished.
    fake_scanner.fail = {"syft-image": ToolResult("unavailable", "not_running")}
    scan_id = _upload(client, org, _image()).json()["scan"]["id"]
    scan = client.get(f"/api/v1/orgs/{org}/scans/{scan_id}").json()
    assert (scan["status"], scan["error_code"]) == ("failed", "image_unreadable")


def test_repository_container_files(client: TestClient) -> None:
    org = register(client)["memberships"][0]["organization"]["id"]
    data = build_zip({"p/Dockerfile": DOCKERFILE, "p/compose.yml": "services: [unclosed"})
    created = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("p.zip", data, "application/zip")},
        data={"name": "p"},
    ).json()
    base = f"/api/v1/orgs/{org}/scans/{created['scan']['id']}"
    scan = client.get(base).json()
    assert scan["status"] == "partial"
    assert scan["summary"]["containers"]["unreadable"] == ["compose.yml"]
    page = client.get(f"{base}/containers").json()
    assert page["status"] == "incomplete" and page["total"] == 7
    assert page["items"][0]["severity"] == "high"
    assert "supersecretvalue" not in json.dumps(page)
