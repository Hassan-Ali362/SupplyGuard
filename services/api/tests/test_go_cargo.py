"""go.mod and Cargo.lock: parsing, relations and the path to findings."""

import pytest
from fastapi.testclient import TestClient

from supplyguard.deps.cargo import parse_cargo_lock
from supplyguard.deps.golang import parse_go_mod
from supplyguard.deps.graph import merge
from supplyguard.deps.model import LockfileError
from supplyguard.intel import advisories
from tests.conftest import FakeOsv
from tests.test_python_deps import _scan

GO_MOD = """
module example.com/shop // the shop

go 1.21

toolchain go1.22.0

require github.com/gin-gonic/gin v1.9.0
require (
	golang.org/x/crypto v0.14.0 // indirect
	github.com/docker/docker v20.10.7+incompatible // indirect; pinned for CI
	"example.com/quoted" v0.0.0-20231218163308-9d2ee975ef9f
	example.com/old v1.0.0
	example.com/mine v1.0.0
)

replace (
	example.com/old => example.com/fork v1.2.0
	example.com/mine => ./mine
)
exclude golang.org/x/crypto v0.13.0
"""


def _nodes(graph):  # noqa: ANN001, ANN202
    return {n.name: n for n in merge([graph]).nodes.values()}


def test_go_mod() -> None:
    graph = parse_go_mod(GO_MOD, "svc/go.mod")
    assert graph.incomplete is None
    nodes = _nodes(graph)
    assert nodes["example.com/shop"].is_root
    assert nodes["github.com/gin-gonic/gin"].is_direct
    crypto = nodes["golang.org/x/crypto"]
    assert crypto.version == "v0.14.0" and not crypto.is_direct and not crypto.dev_only
    assert crypto.purl == "pkg:golang/golang.org/x/crypto@v0.14.0"
    docker = nodes["github.com/docker/docker"]
    assert docker.version == "v20.10.7+incompatible" and not docker.is_direct
    assert not nodes["example.com/quoted"].is_local
    # A fork is checked under its own name; a local directory is the project's own code.
    assert "example.com/old" not in nodes and nodes["example.com/fork"].version == "v1.2.0"
    assert nodes["example.com/mine"].is_local and nodes["example.com/mine"].purl is None


def test_go_mod_before_1_17_is_incomplete() -> None:
    old = "module m\n\ngo 1.16\n\nrequire example.com/a v1.0.0\n"
    assert "before 1.17" in (parse_go_mod(old, "go.mod").incomplete or "")
    assert parse_go_mod(old.replace("go 1.16\n", ""), "go.mod").incomplete
    assert parse_go_mod("module m\n", "go.mod").incomplete is None  # nothing to miss


@pytest.mark.parametrize("text", ["", "go 1.21\n", "module m\nrequire example.com/a\n"])
def test_go_mod_that_cannot_be_read(text: str) -> None:
    with pytest.raises(LockfileError):
        parse_go_mod(text, "go.mod")


CRATES = "registry+https://github.com/rust-lang/crates.io-index"
CARGO_LOCK = f"""
version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["core", "rand 0.8.5", "serde", "tempfile", "git-dep"]

[[package]]
name = "core"
version = "0.1.0"
dependencies = ["rand 0.7.3 ({CRATES})"]

[[package]]
name = "rand"
version = "0.7.3"
source = "{CRATES}"
checksum = "abc"

[[package]]
name = "rand"
version = "0.8.5"
source = "{CRATES}"

[[package]]
name = "serde"
version = "1.0.0"
source = "{CRATES}"

[[package]]
name = "tempfile"
version = "3.0.0"
source = "{CRATES}"
dependencies = ["libc"]

[[package]]
name = "libc"
version = "0.2.0"
source = "{CRATES}"

[[package]]
name = "git-dep"
version = "0.1.0"
source = "git+https://github.com/x/y#abc"
"""
APP_TOML = """
[package]
name = "app"
version = "0.1.0"
[workspace]
members = ["core"]
[workspace.dependencies]
json = { package = "serde", version = "1" }
[dependencies]
core = { path = "core" }
rand = "0.8"
json = { workspace = true, optional = true }
[target.'cfg(unix)'.dev-dependencies]
tempfile = "3"
"""
CORE_TOML = '[package]\nname = "core"\nversion = "0.1.0"\n[dependencies]\nrand = "0.7"\n'


def test_cargo_lock() -> None:
    import tomllib

    graph = parse_cargo_lock(
        CARGO_LOCK, "Cargo.lock", [tomllib.loads(APP_TOML), tomllib.loads(CORE_TOML)]
    )
    assert graph.unresolved == [] and graph.notes == []
    sg = merge([graph])
    nodes = {(n.name, n.version): n for n in sg.nodes.values()}
    assert [r.name for r in sg.roots] == ["app"]
    assert nodes[("core", "0.1.0")].first_party
    # Each member's own dependencies are direct, and resolve to the version it uses.
    assert nodes[("rand", "0.8.5")].is_direct and nodes[("rand", "0.7.3")].is_direct
    old_rand = sg.path_info(nodes[("rand", "0.7.3")].ident).shortest
    assert [sg.nodes[i].name for i in old_rand] == ["app", "core", "rand"]
    assert nodes[("rand", "0.7.3")].integrity == "sha256:abc"
    assert nodes[("rand", "0.7.3")].purl == "pkg:cargo/rand@0.7.3"
    # Development-only status comes from Cargo.toml and carries over to what it pulls in.
    assert nodes[("tempfile", "3.0.0")].dev_only and nodes[("libc", "0.2.0")].dev_only
    assert not nodes[("serde", "1.0.0")].dev_only
    assert nodes[("git-dep", "0.1.0")].is_local


def test_cargo_lock_without_manifests_treats_everything_as_production() -> None:
    graph = parse_cargo_lock(CARGO_LOCK, "Cargo.lock", [{}])
    assert graph.notes
    assert not any(n.dev_only for n in merge([graph]).nodes.values())


def test_cargo_lock_that_cannot_be_read() -> None:
    for text in ("[[", "x = 1\n", '[[package]]\nname = "a"\n'):
        with pytest.raises(LockfileError):
            parse_cargo_lock(text, "Cargo.lock", [])


def test_go_and_rust_copies_are_merged() -> None:
    assert advisories.merge_duplicates(
        {"GHSA-1": ["CVE-1"], "GO-1": ["CVE-1"], "RUSTSEC-1": ["GHSA-1"], "GO-2": ["CVE-2"]}
    ) == {"GHSA-1": ["GO-1", "RUSTSEC-1"], "GO-2": []}


def _advisory(vuln_id: str, ecosystem: str, name: str, fixed: str | None, **specific: str) -> dict:
    events = [{"introduced": "0"}, *([{"fixed": fixed}] if fixed else [])]
    return {
        "id": vuln_id,
        "modified": "2025-01-01T00:00:00Z",
        "summary": f"About {name}",
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "ranges": [{"type": "SEMVER", "events": events}],
                "database_specific": specific,
            }
        ],
    }


def test_go_and_rust_findings_end_to_end(client: TestClient, fake_osv: FakeOsv) -> None:
    crypto = "golang.org/x/crypto"
    fake_osv.add(_advisory("GHSA-go", "Go", crypto, "0.17.0"), (crypto, "v0.14.0"))
    fake_osv.add(_advisory("GHSA-rs", "crates.io", "rand", "0.8.0"), ("rand", "0.7.3"))
    fake_osv.add(
        _advisory("RUSTSEC-old", "crates.io", "serde", None, informational="unmaintained"),
        ("serde", "1.0.0"),
    )
    org, scan = _scan(
        client,
        {
            "p/svc/go.mod": GO_MOD,
            "p/Cargo.lock": CARGO_LOCK,
            "p/Cargo.toml": APP_TOML,
            "p/core/Cargo.toml": CORE_TOML,
        },
    )
    assert scan["status"] == "completed", scan["events"]
    summary = scan["summary"]
    assert [(f["path"], f["status"]) for f in summary["dependencies"]["lockfiles"]] == [
        ("Cargo.lock", "parsed"),
        ("svc/go.mod", "parsed"),
    ]
    assert summary["manifests_without_lockfile"] == []
    assert summary["risk"]["coverage"] == "complete"

    items = client.get(f"/api/v1/orgs/{org}/scans/{scan['id']}/findings").json()["items"]
    found = {f["advisory"]["id"]: f for f in items}
    # "Unmaintained" is shown as a notice; it is not a vulnerability and is not scored.
    assert set(found) == {"GHSA-go", "GHSA-rs"}
    assert [n["id"] for n in summary["vulnerabilities"]["notices"]] == ["RUSTSEC-old"]
    go = found["GHSA-go"]
    assert go["package"]["ecosystem"] == "go" and go["fixed_versions"] == ["0.17.0"]
    assert f"go get {crypto}@v0.17.0" in go["remediation"]["steps"][1]
    assert "Cargo.toml" in found["GHSA-rs"]["remediation"]["steps"][0]


def test_missing_versions_make_the_score_a_minimum(client: TestClient, fake_osv: FakeOsv) -> None:
    _, scan = _scan(
        client,
        {
            "p/a/go.mod": "module m\n\ngo 1.15\n\nrequire example.com/a v1.0.0\n",
            "p/a/go.sum": "",
            "p/lib/Cargo.toml": CORE_TOML,  # a library without a Cargo.lock
            "p/empty/Cargo.toml": '[package]\nname = "empty"\nversion = "0.1.0"\n',
            "p/empty/package.json": '{"name": "x"}',
        },
    )
    assert scan["summary"]["dependencies"]["manifests_not_analysed"] == ["lib/Cargo.toml"]
    assert scan["summary"]["risk"]["coverage"] == "lower_bound"
    assert any("before 1.17" in e["message"] for e in scan["events"])
