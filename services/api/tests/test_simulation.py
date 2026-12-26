"""What-if simulations: ranges, registry clients, graph changes, patches and the API."""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from supplyguard.deps.graph import contained, merge
from supplyguard.deps.model import LockGraph, Package
from supplyguard.deps.npm import parse_package_lock
from supplyguard.simulation import patch, ranges
from supplyguard.simulation.engine import Engine, InvalidChange, updated_spec
from supplyguard.simulation.registry import PackageNotFound, Registry, RegistryUnavailable
from tests.conftest import FakeOsv, register
from tests.test_vulnerability_scan import ADVISORY, LOCK, TRANSITIVE
from tests.zipfactory import build_zip


@pytest.mark.parametrize(
    ("ecosystem", "version", "spec", "expected"),
    [
        ("npm", "1.2.3", "^1.2.0", True),
        ("npm", "2.0.0", "^1.2.0", False),
        ("npm", "0.2.9", "^0.2.3", True),
        ("npm", "0.3.0", "^0.2.3", False),
        ("npm", "0.0.4", "^0.0.3", False),
        ("npm", "1.2.9", "~1.2.3", True),
        ("npm", "1.3.0", "~1.2.3", False),
        ("npm", "1.5.0", "1.x", True),
        ("npm", "2.1.0", ">=1.0.0 <2.0.0 || >=2.1.0", True),
        ("npm", "2.0.5", ">=1.0.0 <2.0.0 || >=2.1.0", False),
        ("npm", "2.3.9", "1.2 - 2.3", True),
        ("npm", "2.4.0", "1.2 - 2.3", False),
        ("npm", "2.0.0-beta.1", "^1.0.0 || ^2.0.0", False),
        ("npm", "2.0.0-beta.2", "^2.0.0-beta.1", True),
        ("npm", "5.0.0", "", True),
        ("npm", "5.0.0", "*", True),
        ("npm", "5.0.0", "latest", None),
        ("npm", "1.0.0", ">= 1.0.0", True),
        ("cargo", "1.4.0", "1.2", True),
        ("cargo", "2.0.0", "1.2", False),
        ("cargo", "1.4.0", ">=1.2, <1.4", False),
        ("cargo", "0.3.0", "=0.3.0", True),
        ("pypi", "2.31.0", ">=2,<3", True),
        ("pypi", "3.0", "~=2.1", False),
        ("pypi", "2.5", "^2.1", True),
        ("pypi", "1.0", "not a range", None),
        ("go", "v1.3.0", "v1.2.0", True),
        ("go", "v1.1.0", "v1.2.0", False),
        ("npm", "1.0.0", None, None),
    ],
)
def test_ranges(ecosystem: str, version: str, spec: str | None, expected: bool | None) -> None:
    assert ranges.satisfies(ecosystem, version, spec) is expected


@pytest.mark.parametrize(
    ("ecosystem", "old", "version", "new"),
    [
        ("npm", "^1.0.0", "2.1.0", "^2.1.0"),
        ("npm", "~1.0.0", "2.1.0", "~2.1.0"),
        ("npm", "1.0.0", "2.1.0", "2.1.0"),
        ("npm", "npm:other@^1.0.0", "2.1.0", "npm:other@^2.1.0"),
        ("pypi", "==1.0", "1.2", "==1.2"),
        ("pypi", ">=1.0,<2", "2.1", ">=2.1"),
        ("cargo", "1.0", "1.2.0", "1.2.0"),
        ("go", None, "v1.2.0", "v1.2.0"),
    ],
)
def test_updated_spec(ecosystem: str, old: str | None, version: str, new: str) -> None:
    assert updated_spec(ecosystem, old, version) == new


# -- Registry clients ------------------------------------------------------------------


class FakeRegistry:
    """npm packages as {name: {version: package.json fields}}; other hosts by URL."""

    def __init__(self) -> None:
        self.npm: dict[str, dict[str, dict]] = {}
        self.pages: dict[str, httpx.Response] = {}
        self.calls: list[str] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.calls.append(url)
        if url in self.pages:
            return self.pages[url]
        if request.url.host == "registry.npmjs.org":
            name = request.url.path[1:]
            versions = self.npm.get(name)
            if versions is None and "/" in name:
                name, _, version = name.rpartition("/")
                if version in self.npm.get(name, {}):
                    return httpx.Response(200, json=self.npm[name][version])
            if versions is not None:
                latest = list(versions)[-1]
                doc = {"dist-tags": {"latest": latest}, "versions": versions}
                return httpx.Response(200, json=doc)
        return httpx.Response(404)

    def open(self, budget: int = 600) -> Registry:
        return Registry(transport=httpx.MockTransport(self.handle), budget=budget)


@pytest.fixture
def registry() -> FakeRegistry:
    return FakeRegistry()


def test_registry_formats(registry: FakeRegistry) -> None:
    registry.npm["web"] = {
        "1.0.0": {"dependencies": {"a": "^1"}, "license": "MIT"},
        "2.0.0-rc.1": {},
        "1.1.0": {
            "dependencies": {"a": "^1", "b": "^2"},
            "optionalDependencies": {"b": "^2"},
            "peerDependencies": {"c": "1", "d": "1"},
            "peerDependenciesMeta": {"d": {"optional": True}},
            "engines": {"node": ">=18"},
            "hasInstallScript": True,
            "deprecated": "use other",
        },
    }
    registry.pages["https://pypi.org/pypi/flask/json"] = httpx.Response(
        200,
        json={
            "info": {"version": "3.0"},
            "releases": {"2.0": [{"yanked": False}], "3.0": [{}], "2.5": [{"yanked": True}]},
        },
    )
    registry.pages["https://pypi.org/pypi/flask/3.0/json"] = httpx.Response(
        200,
        json={
            "info": {
                "requires_python": ">=3.8",
                "requires_dist": [
                    "Werkzeug>=3",
                    'colorama; platform_system == "Windows"',
                    'asgiref>=3.2; extra == "async"',
                ],
            }
        },
    )
    lines = [
        {"vers": "1.0.0", "yanked": False, "deps": []},
        {"vers": "1.1.0", "yanked": True, "deps": []},
        {
            "vers": "1.2.0",
            "yanked": False,
            "rust_version": "1.60",
            "deps": [
                {"name": "libc", "req": "^0.2", "kind": "normal", "optional": False},
                {"name": "quick", "req": "^1", "kind": "dev", "optional": False},
                {"name": "ren", "package": "real", "req": "^1", "optional": True},
            ],
        },
    ]
    registry.pages["https://index.crates.io/se/rd/serde"] = httpx.Response(
        200, text="\n".join(json.dumps(x) for x in lines)
    )
    base = "https://proxy.golang.org/github.com/!burnt!sushi/toml/@v"
    registry.pages[f"{base}/list"] = httpx.Response(200, text="v1.1.0\nv1.10.0\nv1.2.0\n")
    registry.pages[f"{base}/v1.2.0.mod"] = httpx.Response(
        200, text="module github.com/BurntSushi/toml\ngo 1.18\nrequire example.com/x v0.1.0\n"
    )
    with registry.open() as r:
        assert r.listing("npm", "web").versions == ["1.0.0", "1.1.0", "2.0.0-rc.1"]
        release = r.release("npm", "web", "1.1.0")
        assert [(q.name, q.kind, q.conditional) for q in release.requires] == [
            ("a", "prod", False),
            ("b", "optional", False),
            ("c", "peer", False),
            ("d", "peer", True),
        ]
        assert (release.runtime, release.install_script) == ("Node.js >=18", True)
        assert release.deprecated == "use other"
        assert r.best("npm", "web", "^1.0.0") == "1.1.0"
        assert r.license("npm", "web", "1.0.0") == "MIT"
        assert r.listing("pypi", "flask").versions == ["2.0", "3.0"]
        assert [(q.name, q.conditional) for q in r.release("pypi", "flask", "3.0").requires] == [
            ("werkzeug", False),
            ("asgiref", True),
        ]
        assert r.listing("cargo", "serde").versions == ["1.0.0", "1.2.0"]
        assert [(q.name, q.conditional) for q in r.release("cargo", "serde", "1.2.0").requires] == [
            ("libc", False),
            ("real", True),
        ]
        go = "github.com/BurntSushi/toml"
        assert r.listing("go", go).latest == "v1.10.0"
        assert [q.spec for q in r.release("go", go, "v1.2.0").requires] == ["v0.1.0"]
        for bad in ("../etc", "a/../../b", "x?y=1", ""):
            with pytest.raises(PackageNotFound):
                r.listing("npm", bad)


def test_registry_budget_and_outage(registry: FakeRegistry, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr("supplyguard.simulation.registry.time.sleep", lambda _s: None)
    registry.pages["https://registry.npmjs.org/down"] = httpx.Response(500)
    with registry.open() as r, pytest.raises(RegistryUnavailable):
        r.listing("npm", "down")
    with registry.open(budget=0) as r, pytest.raises(RegistryUnavailable):
        r.listing("npm", "web")


# -- Engine ----------------------------------------------------------------------------


def _graph(edges: list[tuple], ecosystem: str = "npm", lockfile: str = "package-lock.json"):  # noqa: ANN202
    """Edges are (parent, child, spec[, kind]); "" is the project."""
    lock = LockGraph(lockfile, "npm", ecosystem=ecosystem)
    lock.add(Package("", "shop", "1.0.0", local=True, root=True, first_party=True))
    for parent, child, spec, *kind in edges:
        name, _, version = child.rpartition("@")
        if child not in lock.packages:
            lock.add(Package(child, name, version))
        lock.link(parent, child, kind[0] if kind else "prod", spec)
    return merge([lock])


def _labels(graph) -> set[str]:  # noqa: ANN001
    return {n.label for n in graph.nodes.values() if not n.is_root}


def _id(name: str, ecosystem: str = "npm") -> tuple:
    package, _, version = name.rpartition("@")
    return (package, version, False, False, ecosystem)


TREE = [
    ("", "web@1.0.0", "^1.0.0"),
    ("", "tool@1.0.0", "^1.0.0", "dev"),
    ("web@1.0.0", "util@1.0.0", "^1.0.0"),
    ("web@1.0.0", "shared@1.0.0", "^1.0.0"),
    ("tool@1.0.0", "shared@1.0.0", "^1.0.0"),
]


def _engine(registry: FakeRegistry, edges: list[tuple], tool: str = "npm", **kw) -> Engine:  # noqa: ANN003
    graph = _graph(edges, **kw)
    lockfile = kw.get("lockfile", "package-lock.json")
    return Engine(graph, registry.open(), {lockfile: tool})


def test_remove_prunes_only_what_nothing_else_needs(registry: FakeRegistry) -> None:
    engine = _engine(registry, TREE)
    engine.remove(_id("web@1.0.0"))
    graph = engine.finish()
    assert _labels(graph) == {"tool@1.0.0", "shared@1.0.0"}
    assert graph.nodes[_id("shared@1.0.0")].dev_only  # it was in production before
    assert [e.action for e in engine.edits] == ["remove"]


def test_remove_reports_who_still_needs_it(registry: FakeRegistry) -> None:
    engine = _engine(registry, [*TREE, ("", "shared@1.0.0", "^1.0.0")])
    engine.remove(_id("shared@1.0.0"))
    assert "shared@1.0.0" in _labels(engine.finish())
    assert {c.required_by for c in engine.conflicts} == {"web@1.0.0", "tool@1.0.0"}


def test_upgrade_resolves_new_dependencies(registry: FakeRegistry) -> None:
    registry.npm = {
        "web": {"1.0.0": {}, "2.0.0": {"dependencies": {"shared": "^1.0.0", "fresh": "^3.0.0"}}},
        "fresh": {"3.0.0": {}, "3.4.0": {"dependencies": {"leaf": "1"}}, "4.0.0": {}},
        "leaf": {"1.0.0": {}},
    }
    engine = _engine(registry, TREE)
    engine.upgrade(_id("web@1.0.0"), "2.0.0")
    assert _labels(engine.finish()) == {
        "web@2.0.0",
        "tool@1.0.0",
        "shared@1.0.0",
        "fresh@3.4.0",
        "leaf@1.0.0",
    }
    (edit,) = engine.edits
    assert (edit.action, edit.name, edit.version, edit.old_spec) == (
        "set",
        "web",
        "2.0.0",
        "^1.0.0",
    )
    assert not engine.conflicts


def test_npm_keeps_old_version_for_a_parent_that_needs_it(registry: FakeRegistry) -> None:
    registry.npm = {"shared": {"1.0.0": {}, "2.0.0": {}}}
    edges = [*TREE, ("", "shared@1.0.0", "^1.0.0")]
    engine = _engine(registry, edges)
    engine.upgrade(_id("shared@1.0.0"), "2.0.0")
    assert {"shared@1.0.0", "shared@2.0.0"} <= _labels(engine.finish())
    assert {c.required_by for c in engine.conflicts} == {"web@1.0.0", "tool@1.0.0"}

    engine = _engine(registry, edges)
    engine.upgrade(_id("shared@1.0.0"), "2.0.0", force=True)
    labels = _labels(engine.finish())
    assert "shared@2.0.0" in labels and "shared@1.0.0" not in labels
    assert "override" in {e.action for e in engine.edits}


def test_flat_ecosystem_moves_the_one_installed_version(registry: FakeRegistry) -> None:
    pages = registry.pages
    pages["https://pypi.org/pypi/web/2.0/json"] = httpx.Response(
        200, json={"info": {"requires_dist": ["shared>=2"]}}
    )
    pages["https://pypi.org/pypi/shared/json"] = httpx.Response(
        200, json={"info": {"version": "2.1"}, "releases": {"1.0": [{}], "2.1": [{}]}}
    )
    pages["https://pypi.org/pypi/shared/2.1/json"] = httpx.Response(200, json={"info": {}})
    edges = [
        ("", "web@1.0", ">=1"),
        ("", "other@1.0", ">=1"),
        ("web@1.0", "shared@1.0", ">=1"),
        ("other@1.0", "shared@1.0", "<2"),
    ]
    engine = _engine(registry, edges, tool="poetry", ecosystem="pypi", lockfile="poetry.lock")
    engine.upgrade(_id("web@1.0", "pypi"), "2.0")
    assert _labels(engine.finish()) == {"web@2.0", "other@1.0", "shared@2.1"}
    (conflict,) = engine.conflicts
    assert (conflict.package, conflict.required_by, conflict.spec) == ("shared", "other@1.0", "<2")


def test_projects_do_not_share_packages(registry: FakeRegistry) -> None:
    registry.npm = {
        "web": {"1.0.0": {}, "1.1.0": {"dependencies": {"leaf": ">=1"}}},
        "leaf": {"1.0.0": {}, "3.0.0": {}},
    }
    engine = _engine(registry, TREE)
    other = _graph([("", "leaf@1.0.0", "^1.0.0")], lockfile="docs/package-lock.json")
    engine.graph.nodes.update(other.nodes)
    engine.graph.edges.update(other.edges)
    engine.upgrade(_id("web@1.0.0"), "1.1.0")
    graph = engine.finish()
    assert (_id("web@1.1.0"), _id("leaf@3.0.0")) in graph.edges
    assert _id("leaf@1.0.0") in graph.nodes


def test_replace_only_for_direct_dependencies(registry: FakeRegistry) -> None:
    registry.npm = {"better": {"1.0.0": {}, "5.0.0": {}}}
    engine = _engine(registry, TREE)
    with pytest.raises(InvalidChange):
        engine.replace(_id("util@1.0.0"), "better", None)
    engine.replace(_id("web@1.0.0"), "better", None)
    assert _labels(engine.finish()) == {"better@5.0.0", "tool@1.0.0", "shared@1.0.0"}


def test_unreadable_metadata_is_reported_not_hidden(registry: FakeRegistry) -> None:
    registry.npm = {
        "web": {"2.0.0": {"dependencies": {"ghost": "^1", "fork": "github:a/b", "old": "^9"}}},
        "old": {"1.0.0": {}},
    }
    engine = _engine(registry, TREE)
    engine.upgrade(_id("web@1.0.0"), "2.0.0")
    notes = " ".join(engine.uncertain)
    assert "ghost" in notes and "github:a/b" in notes and "No published version of old" in notes


def test_fix_prefers_ranges_then_override_then_gives_up(registry: FakeRegistry) -> None:
    registry.npm = {"shared": {v: {} for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0", "3.0.0")}}
    ident = _id("shared@1.0.0")
    engine = _engine(registry, TREE)
    out = engine.fix(ident, lambda v: v < "1.1.0", lambda _versions: {"1.2.0": 3})
    assert out["to"] == "1.1.0"  # the newest one has problems of its own

    engine = _engine(registry, TREE)
    out = engine.fix(ident, lambda v: v < "1.1.0")
    assert (out["to"], out["how"]) == ("1.2.0", "within_ranges")
    assert [e.action for e in engine.edits] == ["refresh"]

    engine = _engine(registry, TREE)
    out = engine.fix(ident, lambda v: v < "2.0.0")
    assert (out["to"], out["how"]) == ("2.0.0", "forced")

    engine = _engine(registry, TREE, tool="poetry")
    out = engine.fix(ident, lambda v: v < "2.0.0")
    assert out["to"] is None and "asks for ^1.0.0" in out["reason"]

    out = _engine(registry, TREE).fix(ident, lambda _v: True)
    assert out["reason"] == "No later version without these advisories is published"


@pytest.mark.parametrize("old_format", [False, True])
def test_copies_inside_other_packages_stay(registry: FakeRegistry, old_format: bool) -> None:
    """npm: nyc brings its own lodash, which no override can change."""
    if old_format:
        inner = {"lodash": {"version": "4.0.0", "bundled": True}}
        data = {
            "lockfileVersion": 1,
            "dependencies": {
                "nyc": {"version": "7.0.0", "requires": {"lodash": "^4"}, "dependencies": inner},
                "lodash": {"version": "4.0.0"},
                "web": {"version": "1.0.0", "requires": {"lodash": "4.0.0"}},
            },
        }
    else:
        data = {
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "p", "dependencies": {"nyc": "7", "web": "1", "own": "1"}},
                "node_modules/nyc": {"version": "7.0.0", "dependencies": {"lodash": "^4"}},
                "node_modules/nyc/node_modules/lodash": {"version": "4.0.0", "inBundle": True},
                "node_modules/lodash": {"version": "4.0.0"},
                "node_modules/web": {"version": "1.0.0", "dependencies": {"lodash": "4.0.0"}},
                # What the project itself bundles is installed like anything else.
                "node_modules/own": {"version": "1.0.0", "inBundle": True},
            },
        }
    lock = parse_package_lock(json.dumps(data), "package-lock.json", None)
    assert [k for k, p in lock.packages.items() if p.inside] == [
        "node_modules/nyc/node_modules/lodash"
    ]
    registry.npm["lodash"] = {"4.0.0": {}, "4.1.0": {}}
    registry.npm["nyc"] = {
        "7.0.0": {"dependencies": {"lodash": "^4"}},
        "8.0.0": {"dependencies": {"lodash": "^4"}, "bundleDependencies": ["lodash"]},
    }

    def engine() -> Engine:
        pairs, loose = contained(lock)
        tools = {"package-lock.json": "npm"}
        return Engine(merge([lock]), registry.open(), tools, contained=pairs, loose=loose)

    old = ("lodash", "4.0.0", False, False, "npm")
    nyc = ("nyc", "7.0.0", False, False, "npm")
    e = engine()
    assert e.fix(old, lambda v: v == "4.0.0")["to"] == "4.1.0"  # the one that web uses
    e.finish()
    assert (nyc, old) in e.graph.edges and len(e._versions("npm", "lodash", {lock.lockfile})) == 2
    assert any("nyc@7.0.0 contains a copy" in c.message for c in e.conflicts)

    e = engine()  # without web, only the copy is left
    e.remove(("web", "1.0.0", False, False, "npm"))
    e.finish()
    out = e.fix(old, lambda v: v == "4.0.0")
    assert out["to"] is None and "only a newer nyc" in out["reason"]
    e.remove(old)
    assert old in e.finish().nodes
    e.upgrade(nyc, "8.0.0")  # takes its old copy along, and brings a new one
    e.finish()
    assert any("nyc@8.0.0 contains copies of 1 packages" in u for u in e.uncertain)
    inner = next(c for p, c in e.graph.edges if p[0] == "nyc")
    assert "nyc@8.0.0 contains" in e.fix(inner, lambda v: v == inner[1])["reason"]


def test_only_demanding_runtimes_are_reported() -> None:
    from supplyguard.simulation.service import _demanding

    assert [_demanding(r) for r in ("Node.js >= 0.4", "Node.js >=20", "Python >=3.8")] == [
        False,
        True,
        False,
    ]
    assert _demanding("Python >=3.12") and _demanding("Rust 1.80 or later")


# -- Patches ---------------------------------------------------------------------------


def _edit(action: str, name: str, lockfile: str, eco: str = "npm", **kw) -> dict:  # noqa: ANN003
    base = {"old_spec": None, "version": None, "new_name": None, "kind": "prod", "project": "shop"}
    return base | {"action": action, "name": name, "lockfile": lockfile, "ecosystem": eco} | kw


PACKAGE_JSON = """{
  "name": "shop",
  "scripts": { "web": "^1.0.0" },
  "dependencies": {
    "lodash": "4.17.20",
    "web": "^1.0.0"
  },
  "devDependencies": {
    "tool": "~1.0.0"
  }
}
"""


def test_package_json_patch() -> None:
    edits = [
        _edit("set", "web", "package-lock.json", version="2.0.0"),
        _edit("remove", "tool", "package-lock.json"),
        _edit("replace", "lodash", "package-lock.json", new_name="lodash-es", version="4.17.21"),
        _edit("override", "deep", "package-lock.json", version="1.0.1"),
        _edit("override", "deep", "package-lock.json", version="3.0.1", old_spec="^3.0.0"),
        _edit("refresh", "leaf", "package-lock.json", version="1.0.1"),
        _edit("refresh", "x; rm -rf /", "package-lock.json", version="1.0.1"),
    ]
    files = {"package.json": PACKAGE_JSON}
    out = patch.build(edits, files, {"package-lock.json": "npm"})
    assert out.diff.startswith("--- a/package.json\n+++ b/package.json\n@@")
    for line in (
        '-    "web": "^1.0.0"\n',
        '+    "web": "^2.0.0"\n',
        '-    "lodash": "4.17.20",\n',
        '+    "lodash-es": "^4.17.21",\n',
        '-    "tool": "~1.0.0"\n',
        '+    "deep": "1.0.1",\n',
        '+    "deep@^3.0.0": "3.0.1"\n',
    ):
        assert line in out.diff
    assert '-  "scripts"' not in out.diff
    assert out.commands == ["npm install", "npm update leaf"]
    assert len(out.manual) == 1  # never put into a command


def test_no_npm_override_for_one_range_next_to_the_same_for_all() -> None:
    """npm keeps the old copy when it gets both."""
    edits = [
        _edit("override", "leaf", "package-lock.json", old_spec="~1.0.0", version="2.0.0"),
        _edit("override", "leaf", "package-lock.json", old_spec="~1.1.0", version="1.1.9"),
        _edit("override", "leaf", "package-lock.json", version="2.0.0"),
        _edit("override", "twig", "package-lock.json", old_spec="~1.0.0", version="2.0.0"),
    ]
    out = patch.build(edits, {"package.json": "{}"}, {"package-lock.json": "npm"})
    keys = [x.split(":")[0].strip('+ "') for x in out.diff.splitlines() if "@" in x or "leaf" in x]
    assert [k for k in keys if k[:4] in ("leaf", "twig")] == ["leaf@~1.1.0", "leaf", "twig@~1.0.0"]


def test_pnpm_overrides_go_where_that_version_reads_them() -> None:
    """From version 11 on, pnpm ignores those in package.json."""
    edits = [
        _edit("override", "leaf", "web/pnpm-lock.yaml", old_spec="~1.0.0", version="2.0.0"),
        _edit("override", "@a/b", "web/pnpm-lock.yaml", version="1.2.3"),
    ]
    tools, manifest, own = (
        {"web/pnpm-lock.yaml": "pnpm"},
        "web/package.json",
        "web/pnpm-workspace.yaml",
    )

    def made(package: str, settings: str | None = None) -> patch.Patch:
        files = {manifest: package} | ({} if settings is None else {own: settings})
        return patch.build(edits, files, tools)

    out = made("{}")
    assert out.diff == (
        f"--- /dev/null\n+++ b/{own}\n@@ -0,0 +1,3 @@\n"
        '+overrides:\n+  "@a/b": "1.2.3"\n+  "leaf@~1.0.0": "2.0.0"\n'
    )
    assert out.commands == ["pnpm install  # in web"]
    text = "packages:\r\n  - apps/*  # all\r\noverrides:\r\n    # kept\r\n    old: 1.0.0\r\n"
    out = made('{"packageManager": "pnpm@12.1.0", "pnpm": {"overrides": {}}}', text)
    assert (
        out.files == [own] and '+    "@a/b": "1.2.3"\r\n' in out.diff and "\n-" not in out.diff[4:]
    )
    assert made("{}", "packages: [a]").files == [own]
    for settings in (
        "overrides: {old: 1.0.0}\n",
        "overrides:\n  '@a/b': 1.0.0\n  leaf@~1.0.0: 1\n",
    ):
        out = made("{}", settings)
        assert out.diff == "" and len(out.manual) == 2
    for package in ('{"packageManager": "pnpm@9.15.0"}', '{"pnpm": {"overrides": {"x": "1.0.0"}}}'):
        assert made(package).files == [manifest]


def test_pdm_commands_move_only_what_changed() -> None:
    files = {"pyproject.toml": '[project]\nname = "shop"\ndependencies = ["web==1.0"]\n'}
    edits = [
        _edit("override", "leaf", "pdm.lock", "pypi", version="2.0"),
        _edit("set", "web", "pdm.lock", "pypi", version="1.1"),
    ]
    out = patch.build(edits, files, {"pdm.lock": "pdm"})
    assert out.commands == ["pdm lock --update-reuse", "pdm update leaf"] and not out.manual


def test_refresh_with_yarn() -> None:
    """Yarn 1 has no command that updates an indirect package."""
    edits = [
        {
            "action": "refresh",
            "ecosystem": "npm",
            "project": "shop",
            "lockfile": "web/yarn.lock",
            "name": name,
            "version": "2.0.0",
            "kind": "prod",
        }
        for name in ("leaf", "@a/b")
    ]
    files = {"web/package.json": "{}", "web/yarn.lock": "# AUTOGENERATED\n# yarn lockfile v1\n"}
    out = patch.build(edits, files, {"web/yarn.lock": "yarn"})
    assert out.commands == [] and len(out.manual) == 1
    assert "web/yarn.lock, then run yarn install" in out.manual[0]
    assert out.manual[0].endswith(": leaf, @a/b")
    files["web/yarn.lock"] = "__metadata:\n  version: 8\n"
    out = patch.build(edits, files, {"web/yarn.lock": "yarn"})
    assert out.commands == ["yarn up -R leaf  # in web", "yarn up -R @a/b  # in web"]


@pytest.mark.parametrize("name", ["lodash", "web"])
def test_package_json_removal_leaves_valid_json(name: str) -> None:
    out = patch._json_edit(PACKAGE_JSON, _edit("remove", name, "l"), "npm")
    assert name not in json.loads(out)["dependencies"]
    assert out.count("\n") == PACKAGE_JSON.count("\n") - 1


def test_python_patches() -> None:
    pyproject = """[project]
name = "shop"
dependencies = [
    "web[fast]>=1.0; python_version > '3.8'",
    "other==1.0",  # keep
]

[tool.other]
note = "web>=1.0 is mentioned"
"""
    out = patch.build(
        [
            _edit("set", "web", "uv.lock", "pypi", version="2.0"),
            _edit("remove", "other", "uv.lock", "pypi"),
            _edit("override", "deep", "uv.lock", "pypi", version="3.1"),
        ],
        {"pyproject.toml": pyproject},
        {"uv.lock": "uv"},
    )
    assert """+    "web[fast]>=2.0; python_version > '3.8'",""" in out.diff
    assert '+override-dependencies = ["deep==3.1"]' in out.diff
    assert "is mentioned" not in "".join(x for x in out.diff.splitlines() if x[0] in "+-")
    assert out.commands == ["uv lock"]

    poetry = '[tool.poetry]\nname = "shop"\n\n[tool.poetry.dependencies]\npython = "^3.9"\n'
    poetry += 'Web = "^1.0"\nother = {version = "~1.0", extras = ["x"]}\n'
    out = patch.build(
        [
            _edit("set", "web", "poetry.lock", "pypi", version="2.0"),
            _edit("set", "other", "poetry.lock", "pypi", version="1.5"),
        ],
        {"pyproject.toml": poetry},
        {"poetry.lock": "poetry"},
    )
    assert '+Web = "^2.0"' in out.diff
    assert '+other = {version = "~1.5", extras = ["x"]}' in out.diff

    requirements = "web==1.0  # pinned\nother==1.0 --hash=sha256:abc\n-r more.txt\n"
    out = patch.build(
        [
            _edit("set", "web", "requirements.txt", "pypi", version="2.0"),
            _edit("set", "other", "requirements.txt", "pypi", version="2.0"),
        ],
        {"requirements.txt": requirements},
        {"requirements.txt": "pip"},
    )
    assert "+web==2.0  # pinned" in out.diff
    assert "+other" not in out.diff and out.manual == ["Set other to 2.0 in requirements.txt"]


def test_go_modules_that_may_not_be_needed_any_more_are_named(registry: FakeRegistry) -> None:
    base = "https://proxy.golang.org/example.com"
    needs = {
        "a/@v/v1.0.0": ["b v1.0.0", "c v1.0.0", "d v1.0.0", "gone v1.0.0"],
        "a/@v/v1.1.0": ["b v1.0.0"],
    }
    for path, wanted in needs.items():
        text = "module example.com/a\ngo 1.21\n"
        text += "".join(f"require example.com/{n}\n" for n in wanted)
        registry.pages[f"{base}/{path}.mod"] = httpx.Response(200, text=text)
    edges = [("", "example.com/a@v1.0.0", None), ("", "example.com/d@v1.0.0", None)]
    edges += [("", f"example.com/{n}@v1.0.0", None, "indirect") for n in "bc"]
    engine = _engine(registry, edges, tool="go", ecosystem="go", lockfile="go.mod")
    engine.upgrade(_id("example.com/a@v1.0.0", "go"), "v1.1.0")
    # b is still needed, the project itself uses d, and nothing brings c in for certain.
    assert "example.com/c@v1.0.0" in _labels(engine.finish())
    (note,) = engine.uncertain
    assert note.startswith("example.com/a@v1.1.0 no longer asks for example.com/c. They are kept")


def test_cargo_and_go_patches() -> None:
    root = '[workspace]\nmembers = ["a"]\n'
    member = '[package]\nname = "a"\n[dependencies]\n'
    member += 'serde = { version = "1.0", features = ["x"] }\nlog = "0.4"\n'
    out = patch.build(
        [
            _edit("set", "serde", "Cargo.lock", "cargo", version="1.2.0", project="a"),
            _edit("remove", "log", "Cargo.lock", "cargo", project="a"),
            _edit("refresh", "libc", "Cargo.lock", "cargo", version="0.2.5"),
        ],
        {"Cargo.toml": root, "a/Cargo.toml": member},
        {"Cargo.lock": "cargo"},
    )
    assert out.files == ["a/Cargo.toml"]
    assert '+serde = { version = "1.2.0", features = ["x"] }' in out.diff
    assert '-log = "0.4"' in out.diff
    # The line of versions tells copies apart, and the manifest alone would allow a newer serde.
    assert out.commands == [
        "cargo update --workspace",
        "cargo update -p serde@1 --precise 1.2.0",
        "cargo update -p libc@0.2 --precise 0.2.5",
    ]

    # The changed project lies outside the lockfile's directory, or cannot be found.
    files = {"fuzz/Cargo.toml": root, "a/Cargo.toml": member}
    edits = [_edit("set", "serde", "fuzz/Cargo.lock", "cargo", version="1.2.0", project="a")]
    assert patch.build(edits, files, {"fuzz/Cargo.lock": "cargo"}).files == ["a/Cargo.toml"]
    edits[0]["project"] = "gone"
    out = patch.build(edits, files | {"fuzz/Cargo.toml": member}, {"fuzz/Cargo.lock": "cargo"})
    assert out.manual == ["Set serde to 1.2.0 in the manifest of gone"]

    go_mod = "module shop\n\ngo 1.21\n\n"
    go_mod += "require (\n\texample.com/a v1.0.0\n\texample.com/ab v1.0.0 // indirect\n)\n"
    out = patch.build(
        [_edit("set", "example.com/a", "go.mod", "go", version="v1.5.0")],
        {"go.mod": go_mod},
        {"go.mod": "go"},
    )
    assert "+\texample.com/a v1.5.0\n" in out.diff and "-\texample.com/ab" not in out.diff
    assert not out.manual

    # `go mod tidy` brings a module back that the code still imports.
    out = patch.build(
        [_edit("remove", "example.com/a", "go.mod", "go")], {"go.mod": go_mod}, {"go.mod": "go"}
    )
    assert "-\texample.com/a v1.0.0" in out.diff
    assert out.manual[0].startswith("Remove the imports of example.com/a from the code before")


@pytest.mark.parametrize(
    ("version", "line"),
    [("1.2.3", "1"), ("0.4.9", "0.4"), ("0.0.3", "0.0.3"), ("1.0.0-rc.1", "1.0.0-rc.1")],
)
def test_the_line_of_a_crate(version: str, line: str) -> None:
    assert patch._crate_line(version) == line


@pytest.mark.parametrize("use", ["log", "dep:log", "log/std", "log?/std"])
def test_a_crate_that_a_feature_names_is_not_removed(use: str) -> None:
    text = '[package]\nname = "a"\n[dependencies]\nlog = { version = "0.4", optional = true }\n'
    text += f'[features]\nloud = ["{use}"]\nother = ["logging"]\n'
    edits = [_edit("remove", "log", "Cargo.lock", "cargo", project="a")]
    out = patch.build(edits, {"Cargo.toml": text}, {"Cargo.lock": "cargo"})
    assert not out.diff and not out.commands
    assert out.manual[0].startswith("Remove log from Cargo.toml. Its features loud name log too")


def test_an_outdated_cargo_lock_never_lowers_a_requirement() -> None:
    text = '[package]\nname = "a"\n[dependencies.serde]\nversion = "1.0.9"\n'
    lock = '[[package]]\nname = "serde"\nversion = "1.0.{}"\n'
    edits = [_edit("set", "serde", "Cargo.lock", "cargo", version="1.0.7", project="a")]
    files = {"Cargo.toml": text, "Cargo.lock": lock.format(5)}
    out = patch.build(edits, files, {"Cargo.lock": "cargo"})
    assert not out.diff and "Cargo.lock is out of date" in out.manual[0]
    # With a lock that fits, going back is what the person asked for.
    out = patch.build(edits, files | {"Cargo.lock": lock.format(12)}, {"Cargo.lock": "cargo"})
    assert '+version = "1.0.7"' in out.diff and not out.manual
    # Changed twice: the second change must not see the first one as a lock that does not fit.
    edits = [edits[0] | {"version": v} for v in ("2.0.0", "3.0.0")]
    out = patch.build(edits, files | {"Cargo.lock": lock.format(12)}, {"Cargo.lock": "cargo"})
    assert '+version = "3.0.0"' in out.diff and not out.manual


# -- API -------------------------------------------------------------------------------


@pytest.fixture
def lab(client: TestClient, registry: FakeRegistry, monkeypatch):  # noqa: ANN001, ANN201
    from supplyguard.api.routes import simulations
    from supplyguard.scanning import dispatch
    from supplyguard.simulation import service

    monkeypatch.setattr(simulations, "get_registry", registry.open)
    monkeypatch.setattr(
        dispatch, "enqueue_simulation", lambda i: service.run_simulation(i, registry.open())
    )
    return client


def _scanned(client: TestClient) -> tuple[str, str, dict[str, str]]:
    org = register(client)["memberships"][0]["organization"]["id"]
    files = {
        "shop/package-lock.json": json.dumps(LOCK),
        "shop/package.json": json.dumps(LOCK["packages"][""], indent=2),
    }
    scan = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("p.zip", build_zip(files), "application/zip")},
        data={"name": "shop"},
    ).json()["scan"]["id"]
    deps = client.get(f"/api/v1/orgs/{org}/scans/{scan}/dependencies").json()["items"]
    return org, scan, {d["name"]: d["id"] for d in deps}


def _run(client: TestClient, org: str, scan: str, *changes: dict) -> dict:
    resp = client.post(f"/api/v1/orgs/{org}/scans/{scan}/simulations", json={"changes": changes})
    assert resp.status_code == 202, resp.text
    return client.get(f"/api/v1/orgs/{org}/simulations/{resp.json()['id']}").json()


def test_simulation_end_to_end(lab: TestClient, fake_osv: FakeOsv, registry: FakeRegistry) -> None:
    fake_osv.add(ADVISORY, ("lodash", "4.17.20"))
    fake_osv.add(TRANSITIVE, ("minimist", "1.2.5"), ("minimist", "1.2.0"))
    registry.npm = {
        "lodash": {"4.17.20": {"license": "MIT"}, "4.17.21": {"license": "GPL-3.0-only"}},
        "minimist": {"1.2.5": {}, "1.2.6": {}, "1.2.8": {}},
    }
    org, scan, ids = _scanned(lab)
    before = lab.get(f"/api/v1/orgs/{org}/scans/{scan}").json()

    options = lab.get(f"/api/v1/orgs/{org}/scans/{scan}/dependencies/{ids['minimist']}/options")
    body = options.json()
    assert [(v["version"], v["advisories"]) for v in body["versions"]] == [
        ("1.2.8", 0),
        ("1.2.6", 0),
        ("1.2.5", 1),
    ]
    assert [p["name"] for p in body["parents"]] == ["web"]

    out = _run(
        lab,
        org,
        scan,
        {"type": "upgrade", "dependency_id": ids["lodash"], "version": "4.17.21"},
    )
    assert out["status"] == "completed", out["error"]
    result = out["result"]
    assert result["before"]["score"] == before["risk_score"]
    # The remaining critical finding holds the score at the floor of 40.
    assert result["after"]["score"] == result["before"]["score"] == 40
    assert result["after"]["raw_points"] < result["before"]["raw_points"]
    assert [f["advisory_id"] for f in result["findings"]["fixed"]["items"]] == [ADVISORY["id"]]
    assert result["findings"]["remaining"]["total"] == 1
    assert result["packages"]["changed"]["items"][0]["to"] == ["4.17.21"]
    assert result["licenses"]["items"][0]["to"] == "GPL-3.0-only"
    assert {n["state"] for n in result["graph"]["nodes"]} == {"same", "added", "removed"}

    url = f"/api/v1/orgs/{org}/simulations/{out['id']}/patch"
    assert '+    "lodash": "4.17.21"' in lab.get(url).json()["diff"]
    download = lab.get(f"{url}.diff")
    assert "attachment" in download.headers["content-disposition"]

    out = _run(lab, org, scan, {"type": "fix_severe"})
    assert out["result"]["after"]["score"] == 0
    assert {(f["package"], f["how"]) for f in out["result"]["fixes"]} == {
        ("lodash@4.17.20", "declared"),
        ("minimist@1.2.5", "within_ranges"),
    }
    # The scan itself is untouched.
    assert lab.get(f"/api/v1/orgs/{org}/scans/{scan}").json() == before
    assert len(lab.get(f"/api/v1/orgs/{org}/scans/{scan}/simulations").json()) == 2


def test_new_version_with_its_own_advisory_is_introduced(
    lab: TestClient, fake_osv: FakeOsv, registry: FakeRegistry
) -> None:
    fake_osv.add(TRANSITIVE, ("minimist", "1.2.0"))
    registry.npm = {
        "web": {"1.1.0": {"dependencies": {"minimist": "1.2.0"}}},
        "minimist": {"1.2.0": {}},
    }
    org, scan, ids = _scanned(lab)
    change = {"type": "upgrade", "dependency_id": ids["web"], "version": "1.1.0"}
    result = _run(lab, org, scan, change)["result"]
    assert result["findings"]["introduced"]["total"] == 1
    assert result["after"]["score"] > result["before"]["score"]


def test_simulation_errors(lab: TestClient, fake_osv: FakeOsv, registry: FakeRegistry) -> None:
    org, scan, ids = _scanned(lab)
    base = f"/api/v1/orgs/{org}/scans/{scan}/simulations"
    out = _run(lab, org, scan, {"type": "upgrade", "dependency_id": ids["web"], "version": "9.9.9"})
    assert out["status"] == "failed" and "does not have" in out["error"]
    assert lab.get(f"/api/v1/orgs/{org}/simulations/{out['id']}/patch").status_code == 409
    registry.npm = {"web": {"2.0.0": {}}}
    fake_osv.fail = True
    out = _run(lab, org, scan, {"type": "upgrade", "dependency_id": ids["web"], "version": "2.0.0"})
    assert out["status"] == "failed" and "OSV.dev" in out["error"]
    for bad in ([], [{"type": "explode"}], [{"type": "remove"}]):
        assert lab.post(base, json={"changes": bad}).status_code == 422
    missing = {"type": "remove", "dependency_id": "00000000-0000-0000-0000-000000000000"}
    assert lab.post(base, json={"changes": [missing]}).status_code == 404

    lab.cookies.clear()
    register(lab, "other@example.com", "Other")
    assert lab.get(base).status_code == 404
    assert lab.get(f"/api/v1/orgs/{org}/simulations/{out['id']}").status_code == 404
