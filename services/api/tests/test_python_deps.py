import json

import pytest
from fastapi.testclient import TestClient

from supplyguard.deps.graph import Node, ScanGraph, merge
from supplyguard.deps.model import LockfileError
from supplyguard.deps.npm import parse_package_lock
from supplyguard.deps.python import (
    is_dev_file,
    parse_pdm_lock,
    parse_pipfile_lock,
    parse_poetry_lock,
    parse_requirements,
    parse_uv_lock,
)
from supplyguard.intel import advisories, pep440, semver
from tests.conftest import FakeOsv, register
from tests.zipfactory import build_zip


def _nodes(sg: ScanGraph) -> dict[str, Node]:
    return {n.label: n for n in sg.nodes.values()}


def _flags(sg: ScanGraph) -> dict[str, tuple[bool, bool]]:
    """{label: (direct, dev only)} for registry packages."""
    return {n.label: (n.is_direct, n.dev_only) for n in sg.nodes.values() if not n.is_local}


POETRY = """
[[package]]
name = "Flask"
version = "2.0.0"
optional = false
groups = ["main"]
[package.dependencies]
Jinja2 = ">=3.0"
colorama = {version = "*", markers = "sys_platform == 'win32'"}
importlib-metadata = {version = ">=3.6", markers = "python_version < '3.10'"}

[[package]]
name = "jinja2"
version = "3.0.0"
optional = false
groups = ["main"]

[[package]]
name = "colorama"
version = "0.4.6"
optional = false
groups = ["main", "dev"]

[[package]]
name = "pytest"
version = "7.0.0"
optional = false
groups = ["dev"]
[package.dependencies]
colorama = "*"
iniconfig = "*"

[[package]]
name = "iniconfig"
version = "2.0.0"
optional = false
groups = ["dev"]

[[package]]
name = "numpy"
version = "1.21.0"
optional = false
groups = ["main"]

[[package]]
name = "numpy"
version = "2.0.0"
optional = false
groups = ["main"]

[[package]]
name = "internal"
version = "1.0.0"
optional = false
groups = ["main"]
[package.source]
type = "git"
url = "https://example.test/internal.git"

[metadata]
lock-version = "2.1"
"""
POETRY_PROJECT = {
    "tool": {
        "poetry": {
            "name": "shop",
            "dependencies": {"python": "^3.9", "flask": "^2.0", "numpy": "^1.21", "gone": "*"},
            "group": {"dev": {"dependencies": {"pytest": "^7"}}},
        }
    }
}


def test_poetry_lock_builds_a_full_graph() -> None:
    lock = parse_poetry_lock(POETRY, "poetry.lock", POETRY_PROJECT)
    assert lock.unresolved == ["(root) -> gone*"]
    sg = merge([lock])
    flags = _flags(sg)
    assert flags["flask@2.0.0"] == (True, False)
    assert flags["jinja2@3.0.0"] == (False, False)
    assert flags["colorama@0.4.6"] == (False, False)  # production wins over dev
    assert flags["pytest@7.0.0"] == (True, True)
    assert flags["iniconfig@2.0.0"] == (False, True)
    nodes = _nodes(sg)
    assert nodes["internal@1.0.0"].is_local and nodes["internal@1.0.0"].purl is None
    assert nodes["flask@2.0.0"].purl == "pkg:pypi/flask@2.0.0"
    path = [sg.nodes[i].label for i in sg.path_info(nodes["jinja2@3.0.0"].ident).shortest]
    assert path == ["shop", "flask@2.0.0", "jinja2@3.0.0"]


def test_poetry_lock_without_pyproject_does_not_claim_direct_dependencies() -> None:
    flags = _flags(merge([parse_poetry_lock(POETRY, "poetry.lock", None)]))
    assert not any(direct for direct, _ in flags.values())
    assert flags["pytest@7.0.0"] == (False, True) and flags["flask@2.0.0"] == (False, False)


@pytest.mark.parametrize("text", ["nonsense [", "x = 1", '[[package]]\nname = "a"\n'])
def test_broken_poetry_lock_is_an_error(text: str) -> None:
    with pytest.raises(LockfileError):
        parse_poetry_lock(text, "poetry.lock", {})


UV = """
version = 1
requires-python = ">=3.12"
[manifest]
members = ["shop", "lib"]

[[package]]
name = "shop"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "lib" }, { name = "httpx", extra = ["http2"] }]
[package.optional-dependencies]
db = [{ name = "psycopg" }]
[package.dev-dependencies]
dev = [{ name = "ruff" }]

[[package]]
name = "lib"
source = { editable = "packages/lib" }
dependencies = [{ name = "idna", version = "3.7", marker = "python_version < '4'" }]

[[package]]
name = "httpx"
version = "0.27.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "idna", version = "3.6" }]
[package.optional-dependencies]
http2 = [{ name = "h2" }]

[[package]]
name = "h2"
version = "4.1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "idna"
version = "3.6"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "idna"
version = "3.7"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "psycopg"
version = "3.1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "ruff"
version = "0.5.0"
source = { registry = "https://pypi.org/simple" }
"""


def test_uv_lock_with_workspace_members_and_groups() -> None:
    lock = parse_uv_lock(UV, "uv.lock", {"project": {"name": "shop"}})
    assert lock.unresolved == []
    sg = merge([lock])
    assert _flags(sg) == {
        "httpx@0.27.0": (True, False),
        "h2@4.1.0": (False, False),
        "idna@3.6": (False, False),
        "idna@3.7": (True, False),  # a workspace member depends on it
        "psycopg@3.1.0": (True, False),
        "ruff@0.5.0": (True, True),
    }
    assert _nodes(sg)["lib@0.0.0"].is_local


def test_newer_uv_lock_version_is_unsupported() -> None:
    with pytest.raises(LockfileError) as exc:
        parse_uv_lock("version = 2\n", "uv.lock", None)
    assert exc.value.unsupported


def test_pdm_lock() -> None:
    text = """
[[package]]
name = "requests"
version = "2.31.0"
groups = ["default"]
dependencies = ["urllib3<3,>=1.21.1", "certifi>=2017.4.17; python_version > '3'"]
[[package]]
name = "requests"
version = "2.31.0"
extras = ["socks"]
groups = ["default"]
dependencies = ["PySocks!=1.5.7", "requests==2.31.0"]
[[package]]
name = "urllib3"
version = "2.0.0"
groups = ["default"]
[[package]]
name = "certifi"
version = "2023.7.22"
groups = ["default"]
[[package]]
name = "pysocks"
version = "1.7.1"
groups = ["default"]
[[package]]
name = "black"
version = "23.0"
groups = ["lint"]
"""
    project = {
        "project": {"name": "x", "dependencies": ["requests[socks]>=2"]},
        "dependency-groups": {"lint": ["black"]},
    }
    assert _flags(merge([parse_pdm_lock(text, "pdm.lock", project)])) == {
        "requests@2.31.0": (True, False),
        "urllib3@2.0.0": (False, False),
        "certifi@2023.7.22": (False, False),
        "pysocks@1.7.1": (False, False),
        "black@23.0": (True, True),
    }


def test_pipfile_lock_marks_unlisted_packages_as_not_direct() -> None:
    lock = {
        "_meta": {},
        "default": {
            "flask": {"version": "==2.0.0"},
            "jinja2": {"version": "==3.0.0"},
            "ours": {"git": "https://example.test/x.git", "ref": "abc"},
        },
        "develop": {"pytest": {"version": "==7.0.0"}, "iniconfig": {"version": "==2.0.0"}},
    }
    pipfile = {"packages": {"Flask": "*", "ours": {}}, "dev-packages": {"pytest": "*"}}
    sg = merge([parse_pipfile_lock(json.dumps(lock), "Pipfile.lock", pipfile)])
    assert _flags(sg) == {
        "flask@2.0.0": (True, False),
        "jinja2@3.0.0": (False, False),
        "pytest@7.0.0": (True, True),
        "iniconfig@2.0.0": (False, True),
    }
    with pytest.raises(LockfileError):
        parse_pipfile_lock("[]", "Pipfile.lock", None)


def test_requirements_pins_includes_constraints_and_unpinned() -> None:
    files = {
        "app/base.txt": "Jinja2==3.0.0\n-r requirements.txt\n",  # a cycle
        "app/constraints.txt": "urllib3==1.26.0\nunused==1.0\n",
    }
    text = """
--index-url https://user:hunter2@pypi.example.test/simple
-r base.txt
-c constraints.txt
-r ../../outside.txt
-e .
Flask[async]==2.0.0 \\
    --hash=sha256:aaaa \\
    --hash=sha256:bbbb
urllib3
pywin32==300 ; sys_platform == "win32"
django>=3,<4        # not exact
six==1.*
git+https://user:hunter2@github.com/o/tool.git@v1
other @ https://user:hunter2@example.test/other-1.0.tar.gz
"""
    graph = parse_requirements(text, "app/requirements.txt", files.get)
    sg = merge([graph])
    assert _flags(sg) == {
        "flask@2.0.0": (True, False),
        "jinja2@3.0.0": (True, False),
        "urllib3@1.26.0": (True, False),
        "pywin32@300": (True, False),
    }
    assert {n.name for n in sg.nodes.values() if n.is_local and not n.is_root} == {"tool", "other"}
    assert sorted(graph.unpinned) == [
        "app/requirements.txt: ../../outside.txt could not be read",
        "django<4,>=3",
        "six==1.*",
    ]
    assert "hunter2" not in repr(graph)


def test_requirements_via_comments_give_the_graph() -> None:
    text = """# This file is autogenerated by pip-compile
flask==2.0.0
    # via -r requirements.in
click==8.0.0
    # via
    #   -c constraints.txt
    #   flask
itsdangerous==2.0.0  # via flask
werkzeug==2.0.0
    # via
    #   -r requirements.in
    #   flask

# The following packages are considered to be unsafe:
"""
    sg = merge([parse_requirements(text, "requirements.txt", lambda _: None)])
    assert _flags(sg) == {
        "flask@2.0.0": (True, False),
        "click@8.0.0": (False, False),
        "itsdangerous@2.0.0": (False, False),
        "werkzeug@2.0.0": (True, False),
    }


def test_requirements_without_any_exact_version_are_not_guessed() -> None:
    with pytest.raises(LockfileError) as exc:
        parse_requirements("flask\ndjango>=3\n", "requirements.txt", lambda _: None)
    assert exc.value.unsupported


def test_dev_requirement_files() -> None:
    assert is_dev_file("requirements-dev.txt") and is_dev_file("requirements/test.txt")
    assert not is_dev_file("requirements.txt") and not is_dev_file("dev/requirements.txt")
    assert not is_dev_file("requirements-devices.txt")


def test_same_name_and_version_in_two_ecosystems_stay_separate() -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "a", "dependencies": {"six": "1.0.0"}},
            "node_modules/six": {"version": "1.0.0"},
        },
    }
    sg = merge(
        [
            parse_package_lock(json.dumps(lock), "package-lock.json", None),
            parse_requirements("six==1.0.0", "requirements.txt", lambda _: None),
        ]
    )
    assert {n.purl for n in sg.nodes.values() if not n.is_local} == {
        "pkg:npm/six@1.0.0",
        "pkg:pypi/six@1.0.0",
    }


def test_pep440_ranges() -> None:
    scheme = semver.SCHEMES["PyPI"]
    order = ["0.dev0", "0a1", "1.0.dev1", "1.0a1", "1.0rc1", "1.0", "1.0.post1", "1.10", "1!0.1"]
    parsed = [pep440.parse(v) for v in order]
    assert parsed == sorted(parsed) and pep440.parse("not a version") is None
    entry = {
        "ranges": [
            {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc"}]},
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.2.28"}]},
            {"type": "ECOSYSTEM", "events": [{"introduced": "3.0"}, {"fixed": "3.2.13"}]},
        ],
        "versions": ["9.0"],
    }
    assert semver.evaluate(entry, "3.2rc1", scheme).fixed == ["3.2.13"]
    assert semver.evaluate(entry, "2.2.3", scheme).fixed == ["2.2.28"]
    assert semver.evaluate(entry, "2.2.28", scheme).affected is False
    assert semver.evaluate(entry, "9.0.0", scheme).affected is True  # equal to 9.0


def test_pysec_copies_are_merged_only_when_they_are_aliases() -> None:
    assert advisories.merge_duplicates(
        {
            "GHSA-1": ["CVE-1"],
            "PYSEC-1": ["CVE-1"],
            "PYSEC-2": ["GHSA-1"],
            "PYSEC-3": ["CVE-3"],
            "GHSA-4": ["CVE-4"],
            "GHSA-5": ["CVE-4"],  # two GHSA records are both kept
        }
    ) == {"GHSA-1": ["PYSEC-1", "PYSEC-2"], "PYSEC-3": [], "GHSA-4": [], "GHSA-5": []}


def _advisory(vuln_id: str, alias: str, severity: str | None) -> dict:
    return {
        "id": vuln_id,
        "aliases": [alias, "CVE-2099-1"],
        "modified": "2025-01-01T00:00:00Z",
        "summary": "Test advisory",
        "database_specific": {"severity": severity} if severity else {},
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "Jinja2"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.1.0"}]}
                ],
            }
        ],
    }


def _scan(client: TestClient, files: dict[str, str]) -> tuple[str, dict]:
    org = register(client)["memberships"][0]["organization"]["id"]
    resp = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("p.zip", build_zip(files), "application/zip")},
        data={"name": "py"},
    )
    assert resp.status_code == 201, resp.text
    return org, client.get(f"/api/v1/orgs/{org}/scans/{resp.json()['scan']['id']}").json()


PYPROJECT = """
[tool.poetry]
name = "shop"
[tool.poetry.dependencies]
flask = "^2.0"
numpy = "^1.21"
[tool.poetry.group.dev.dependencies]
pytest = "^7"
"""


def test_python_findings_end_to_end(client: TestClient, fake_osv: FakeOsv) -> None:
    fake_osv.add(_advisory("GHSA-test-jinja", "PYSEC-2099-1", "HIGH"), ("jinja2", "3.0.0"))
    fake_osv.add(_advisory("PYSEC-2099-1", "GHSA-test-jinja", None), ("jinja2", "3.0.0"))
    org, scan = _scan(
        client,
        {
            "p/poetry.lock": POETRY,
            "p/pyproject.toml": PYPROJECT,
            "p/requirements.txt": "flask==2.0.0\njinja2==3.0.0\n",  # exported from the lock
        },
    )
    assert scan["status"] == "completed", scan["events"]
    deps = scan["summary"]["dependencies"]
    assert [(lf["path"], lf["status"]) for lf in deps["lockfiles"]] == [
        ("poetry.lock", "parsed"),
        ("requirements.txt", "ignored"),
    ]
    assert deps["manifests_not_analysed"] == []
    vulns = scan["summary"]["vulnerabilities"]
    assert vulns["findings"] == 1 and vulns["by_severity"]["high"] == 1
    assert scan["summary"]["risk"]["coverage"] == "complete"
    (finding,) = client.get(f"/api/v1/orgs/{org}/scans/{scan['id']}/findings").json()["items"]
    assert finding["advisory"]["id"] == "GHSA-test-jinja"
    assert finding["package"]["ecosystem"] == "pypi" and not finding["package"]["is_direct"]
    assert finding["fixed_versions"] == ["3.1.0"]
    assert "[tool.poetry.dependencies]" in finding["remediation"]["steps"][1]
    detail = client.get(f"/api/v1/orgs/{org}/findings/{finding['id']}").json()
    assert detail["evidence"]["also_reported_as"] == ["PYSEC-2099-1"]
    assert detail["evidence"]["range_check"] == "confirmed"


def test_partly_pinned_requirements_make_the_score_a_minimum(
    client: TestClient, fake_osv: FakeOsv
) -> None:
    fake_osv.add(_advisory("GHSA-test-jinja", "X-1", "HIGH"), ("jinja2", "3.0.0"))
    _, scan = _scan(
        client,
        {
            "p/requirements/base.txt": "jinja2==3.0.0\nflask>=2\n",
            "p/svc/requirements.txt": "flask\n",
            "p/tool/pyproject.toml": "[tool.black]\nline-length = 100\n",
        },
    )
    deps = scan["summary"]["dependencies"]
    assert deps["total"] == 1 and deps["unpinned"] == 1
    assert deps["manifests_not_analysed"] == ["svc/requirements.txt"]
    assert "requirements/base.txt" not in scan["summary"]["manifests_without_lockfile"]
    assert scan["status"] == "completed"
    assert scan["summary"]["risk"]["coverage"] == "lower_bound"


def test_a_requirements_file_without_any_pins_also_makes_the_score_a_minimum(
    client: TestClient, fake_osv: FakeOsv
) -> None:
    fake_osv.add(_advisory("GHSA-test-jinja", "X-1", "HIGH"), ("jinja2", "3.0.0"))
    _, scan = _scan(
        client,
        {"p/requirements.txt": "jinja2==3.0.0\n", "p/docs/requirements.txt": "sphinx>=8\n"},
    )
    deps = scan["summary"]["dependencies"]
    assert [(lf["path"], lf["status"]) for lf in deps["lockfiles"]] == [
        ("requirements.txt", "parsed"),
        ("docs/requirements.txt", "unsupported"),
    ]
    assert deps["unpinned"] == 0
    assert scan["summary"]["risk"]["coverage"] == "lower_bound"
