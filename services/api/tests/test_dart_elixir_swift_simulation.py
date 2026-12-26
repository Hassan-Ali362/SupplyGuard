"""What-if changes to Dart, Elixir and Swift projects."""

import gzip
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from supplyguard.deps.graph import ScanGraph, merge
from supplyguard.deps.others import parse_mix_lock, parse_package_resolved, parse_pubspec_lock
from supplyguard.intel import advisories
from supplyguard.simulation import declared, patch, ranges
from supplyguard.simulation.engine import Engine
from supplyguard.simulation.registry import PackageNotFound, Registry, RegistryUnavailable
from supplyguard.simulation.runtimes import allowed_dart
from tests.conftest import FakeOsv, register
from tests.test_more_ecosystems import _advisory
from tests.zipfactory import build_zip


@pytest.mark.parametrize(
    ("eco", "spec", "yes", "no"),
    [
        ("pub", "^1.2.3", "1.2.3 1.9.0", "1.2.2 2.0.0 2.0.0-dev.1"),
        ("pub", "^0.1.2", "0.1.2 0.1.9", "0.2.0 0.1.1"),
        ("pub", "^0.0.3", "0.0.4 0.0.9", "0.1.0"),
        ("pub", ">=1.0.0 <3.0.0", "1.0.0 2.9.9", "3.0.0 3.0.0-beta 0.9.0"),
        ("pub", "1.0.0+2", "1.0.0+2", "1.0.0 1.0.0+3"),
        ("pub", ">1.0.0+1", "1.0.0+2", "1.0.0+1 1.0.0"),
        ("pub", "any", "0.0.1 9.0.0", ""),
        ("hex", "~> 1.2", "1.2.0 1.9.9", "2.0.0 1.1.9 2.0.0-rc.1 1.3.0-rc.0"),
        ("hex", "~> 1.2.3", "1.2.3 1.2.9", "1.3.0 1.2.2"),
        ("hex", "~> 0.4.3 or ~> 1.0", "0.4.9 1.5.0", "0.5.0 2.0.0"),
        ("hex", ">= 1.0.0 and < 1.5.0", "1.4.9", "1.5.0"),
        ("hex", "~> 1.0-rc", "1.0.0-rc.1 1.1.0", "2.0.0"),
        ("hex", "1.0.0", "1.0.0", "1.0.1"),
        ("hex", "== 1.0.0", "1.0.0", "1.0.1"),
        ("swift", ">=1.2.0 <2.0.0", "1.2.0 1.9.0", "2.0.0 1.1.0"),
    ],
)
def test_ranges(eco: str, spec: str, yes: str, no: str) -> None:
    for version in yes.split():
        assert ranges.satisfies(eco, version, spec) is True, version
    for version in no.split():
        assert ranges.satisfies(eco, version, spec) is False, version


def test_ranges_that_are_not_understood() -> None:
    for eco, spec in (("pub", "git:"), ("pub", "latest"), ("hex", "newest"), ("hex", "")):
        assert ranges.satisfies(eco, "1.0.0", spec) is None


def test_which_dart_versions_a_project_allows() -> None:
    def newest(sdk: str) -> str:
        return allowed_dart(f"environment:\n  sdk: '{sdk}'\n")[-1]

    assert newest(">=2.17.0 <3.0.0").startswith("3.")  # Dart 3 accepts that
    assert newest(">=2.7.0 <3.0.0") == "2.19.99"
    assert allowed_dart("name: x\n") == []


# -- Registries ------------------------------------------------------------------------


def _number(value: int) -> bytes:
    out = b""
    while value > 127:
        out, value = out + bytes([value & 127 | 128]), value >> 7
    return out + bytes([value])


def _field(key: int, value: bytes | int | str) -> bytes:
    if isinstance(value, int):
        return _number(key << 3) + _number(value)
    raw = value.encode() if isinstance(value, str) else value
    return _number(key << 3 | 2) + _number(len(raw)) + raw


def _hex_package(name: str, releases: dict[str, dict]) -> bytes:
    body = b""
    for version, more in releases.items():
        release = _field(1, version) + _field(2, b"\x00" * 32)
        for need, spec in more.get("needs", {}).items():
            optional = _field(3, 1) if need in more.get("optional", ()) else b""
            release += _field(3, _field(1, need) + _field(2, spec) + optional)
        if "retired" in more:
            release += _field(4, _field(1, 2) + _field(2, more["retired"]))
        body += _field(1, release)
    return gzip.compress(_field(1, body + _field(2, name)) + _field(2, b"signature"))


PUB = {
    "http": {"0.13.1": {"path": "^1.8.0"}, "0.13.6": {"path": "^1.8.0"}, "1.2.0": {"path": "any"}},
    "client": {"1.0.0": {"http": "^0.13.0"}, "1.1.0": {"http": ">=0.13.0 <2.0.0"}},
    "path": {"1.8.0": {}, "1.9.0": {}},
}
HEX = {
    "plug": {
        "1.12.0": {"needs": {"mime": "~> 1.0"}},
        "1.14.2": {"needs": {"mime": "~> 1.0 or ~> 2.0", "crypto": "~> 1.0"}},
        "1.15.0": {"retired": "broken"},
    },
    "mime": {"1.6.0": {}, "2.0.5": {}},
    "crypto": {"1.2.0": {}},
    "phoenix": {"1.6.0": {"needs": {"plug": "~> 1.10"}}},
}
SWIFT = {
    "org/web": {
        "4.0.0": {"org/nio": 'from: "2.0.0"', "org/check": 'from: "1.0.0"'},
        "4.1.0": {
            "org/nio": '.upToNextMinor(from: "2.5.0")',
            "org/check": 'from: "1.0.0"',
            "org/log": '"1.0.0"..<"3.0.0"',
        },
    },
    "org/nio": {"2.0.0": {}, "2.5.1": {}, "2.6.0": {}, "3.0.0": {}},
    "org/log": {"1.0.0": {}, "2.4.0": {}},
}


def _package_swift(needs: dict[str, str]) -> str:
    entries = "\n".join(
        f'        .package(url: "https://github.com/{n}.git", {r}),  // https://x' for n, r in
        needs.items()
    )  # fmt: skip
    return (
        "// swift-tools-version:5.5\nimport PackageDescription\n\nlet package = Package(\n"
        f"    dependencies: [\n{entries}\n    ],\n    targets: [\n"
        '        .testTarget(name: "T", dependencies: [.product(name: "C", package: "check2")])\n'
        "    ]\n)\n"
    )


def _answer(request: httpx.Request) -> httpx.Response:
    host, path = request.url.host, request.url.path
    if host == "pub.dev":
        found = PUB.get(path.rpartition("/")[2])
        versions = [
            {"version": v, "retracted": v == "1.9.0", "pubspec": {
                "dependencies": needs | {"flutter": {"sdk": "flutter"}},
                "environment": {"sdk": ">=2.17.0 <3.0.0"}}}
            for v, needs in (found or {}).items()
        ]  # fmt: skip
        return httpx.Response(200 if found else 404, json={"versions": versions})
    if host == "repo.hex.pm":
        name = path.rpartition("/")[2]
        if name not in HEX:
            return httpx.Response(404)
        return httpx.Response(200, content=_hex_package(name, HEX[name]))
    if host == "github.com":
        name = path.removeprefix("/").partition(".git")[0]
        if name == "org/old":
            return httpx.Response(301, headers={"Location": "/org/nio.git/info/refs?service=x"})
        if name == "org/away":
            return httpx.Response(301, headers={"Location": "https://evil.test/x"})
        if name not in SWIFT:
            return httpx.Response(404)
        tags = [*SWIFT[name], "nightly", "v0.9"]
        lines = [f"003f{'a' * 40} refs/tags/{t}\n003f{'b' * 40} refs/tags/{t}^{{}}\n" for t in tags]
        return httpx.Response(
            200,
            text="001e# service=git-upload-pack\n0000"
            + f"0155{'c' * 40} HEAD\0multi_ack\n"
            + "".join(lines),
        )
    if host == "raw.githubusercontent.com":
        owner, repo, tag, _ = path.removeprefix("/").split("/")
        return httpx.Response(200, text=_package_swift(SWIFT[f"{owner}/{repo}"][tag]))
    if host == "hex.pm":
        return httpx.Response(200, json={"meta": {"licenses": ["Apache-2.0"]}})
    raise AssertionError(request.url)


def _registry() -> Registry:
    return Registry(transport=httpx.MockTransport(_answer), budget=10_000)


def test_registries() -> None:
    registry = _registry()
    assert registry.listing("pub", "path").versions == ["1.8.0"]  # the other was withdrawn
    http = registry.release("pub", "http", "0.13.1")
    assert [(r.name, r.spec) for r in http.requires] == [("path", "^1.8.0")]
    assert http.runtime == "Dart >=2.17.0 <4.0.0"

    assert registry.listing("hex", "plug").latest == "1.14.2"
    assert registry.release("hex", "plug", "1.15.0").deprecated == "security problem: broken"
    assert registry.license("hex", "plug", "1.12.0") == "Apache-2.0"

    nio = registry.listing("swift", "github.com/org/nio")
    assert nio.latest == "3.0.0" and nio.versions[0] == "0.9.0"  # tagged v0.9
    assert registry.listing("swift", "github.com/org/old").latest == "3.0.0"  # renamed
    web = registry.release("swift", "github.com/org/web", "4.1.0")
    assert {r.name.rpartition("/")[2]: r.spec for r in web.requires} == {
        "nio": ">=2.5.0 <2.6.0", "check": ">=1.0.0 <2.0.0", "log": ">=1.0.0 <3.0.0"
    }  # fmt: skip
    with pytest.raises(RegistryUnavailable):
        registry.listing("swift", "github.com/org/away")
    for eco, name in (("swift", "gitlab.com/a/b"), ("hex", "../x"), ("pub", "a/b")):
        with pytest.raises(PackageNotFound):
            registry.listing(eco, name)


@pytest.mark.parametrize("raw", [b"junk", gzip.compress(b"\x0a\xff"), gzip.compress(b"\xff" * 20)])
def test_a_broken_hex_answer_is_not_a_result(raw: bytes) -> None:
    transport = httpx.MockTransport(lambda _: httpx.Response(200, content=raw))
    with pytest.raises(RegistryUnavailable):
        Registry(transport=transport).listing("hex", "plug")


# -- Whole projects --------------------------------------------------------------------


def _pub_lock(**packages: tuple[str, str]) -> str:
    return "packages:\n" + "".join(
        f'  {n}:\n    dependency: "{kind}"\n    description: {{url: "https://pub.dev"}}\n'
        f'    source: {"sdk" if n == "flutter" else "hosted"}\n    version: "{v}"\n'
        for n, (kind, v) in packages.items()
    )


PUBSPEC = """name: app
environment:
  sdk: ">=3.0.0 <4.0.0"
dependencies:
  client: ^1.0.0  # keep
  http: ^0.13.1
"""
MAIN, OTHER = "direct main", "transitive"
DART = {
    "pubspec.yaml": PUBSPEC,
    "pubspec.lock": _pub_lock(client=(MAIN, "1.0.0"), http=(MAIN, "0.13.1"), path=(OTHER, "1.8.0")),
}
MIX = """defp deps do
  [
    {:phoenix, "~> 1.6.0"},
    # {:plug, "~> 9.0"},
    {:plug, "~> 1.12.0", only: [:dev, :test]}, # keep
    {:local, path: "../local"}
  ]
end
"""


def _mix(name: str, version: str, needs: str = "") -> str:
    return f'  "{name}": {{:hex, :{name}, "{version}", "aa", [:mix], [{needs}], "hexpm", "bb"}},\n'


ELIXIR = {
    "mix.exs": MIX,
    "mix.lock": "%{\n"
    + _mix("phoenix", "1.6.0", '{:plug, "~> 1.10", [hex: :plug, repo: "hexpm", optional: false]}')
    + _mix("plug", "1.12.0", '{:mime, "~> 1.0", [hex: :mime, repo: "hexpm", optional: false]}')
    + _mix("mime", "1.6.0")
    + "}\n",
}


def _resolved(**pins: str) -> str:
    return json.dumps({"version": 2, "pins": [
        {"identity": n, "location": f"https://github.com/org/{n}.git", "state": {"version": v}}
        for n, v in pins.items()
    ]})  # fmt: skip


IOS = {
    "Package.swift": _package_swift({"org/web": 'from: "4.0.0"'}),
    "Package.resolved": _resolved(web="4.0.0", nio="2.0.0"),
}
TOOLS = {"pub": "pub", "hex": "mix", "swift": "swiftpm"}


def _engine(eco: str, files: dict[str, str]) -> Engine:
    lockfile = next(p for p in files if p.endswith((".lock", ".resolved")))
    own = [files[p] for p in declared.beside(eco, lockfile, files)]
    graph = {
        "pub": lambda t: parse_pubspec_lock(t, lockfile),
        "hex": lambda t: parse_mix_lock(t, lockfile, own),
        "swift": lambda t: parse_package_resolved(t, lockfile, own[0] if own else None),
    }[eco](files[lockfile])
    return Engine(
        merge([graph]), _registry(), {lockfile: TOOLS[eco]},
        open_declared=lambda e: {lockfile: declared.read(e, own)},
    )  # fmt: skip


def _ident(graph: ScanGraph, name: str) -> tuple:
    return next(i for i in graph.nodes if i[0].rpartition("/")[2] == name)


def _installed(engine: Engine) -> set[str]:
    engine.finish()
    engine.unfill()
    return {n.label.rpartition("/")[2] for n in engine.graph.registry_packages()}


def _patch(
    engine: Engine, files: dict[str, str], moved: tuple[tuple[str, str], ...] = ()
) -> patch.Patch:
    return patch.build([e.as_dict() for e in engine.edits], files, engine.tools, moved)


def _changed(out: patch.Patch) -> list[str]:
    return [
        line[0] + line[1:].strip()
        for line in out.diff.splitlines()
        if line[:1] in "+-" and not line.startswith(("+++", "---"))
    ]


def test_dart_fix_within_the_range_needs_no_edit() -> None:
    engine = _engine("pub", DART)
    fixed = engine.fix(_ident(engine.graph, "http"), lambda v: v == "0.13.1")
    assert (fixed["to"], fixed["how"]) == ("0.13.6", "within_ranges")
    out = _patch(engine, DART)
    assert out.diff == "" and out.manual == [] and out.commands == ["dart pub upgrade http"]


def test_dart_fix_moves_what_holds_it_back() -> None:
    engine = _engine("pub", DART)
    fixed = engine.fix(_ident(engine.graph, "http"), lambda v: v.startswith("0."))
    # client 1.0.0 refuses http 1.x, and it is known although the lockfile does not say so.
    assert fixed["to"] is None or fixed["how"] == "with_parent"
    engine = _engine("pub", DART)
    engine.upgrade(_ident(engine.graph, "http"), "1.2.0")
    assert engine.conflicts[0].required_by == "client@1.0.0"
    engine.upgrade(_ident(engine.graph, "client"), "1.1.0")
    assert _installed(engine) == {"client@1.1.0", "http@1.2.0", "path@1.8.0"}
    out = _patch(engine, DART)
    assert _changed(out) == ["-http: ^0.13.1", "+http: ^1.2.0"]
    out = _patch(engine, DART, (("pub", "path"), ("pub", "packages"), ("pub", "gone")))
    assert out.commands == ["dart pub upgrade http client path"]


def test_an_older_version_than_the_newest_is_pointed_out() -> None:
    engine = _engine("pub", DART)
    engine.upgrade(_ident(engine.graph, "http"), "0.13.6")
    assert not any("installs the newest" in note for note in engine.uncertain)
    engine = _engine("pub", DART)
    engine.registry._pub("http")["0.13.9"] = {"version": "0.13.9", "pubspec": {}}
    engine.upgrade(_ident(engine.graph, "http"), "0.13.6")
    assert (
        "Dart installs the newest version that fits, for http up to 0.13.9. To get 0.13.6, ask "
        "for exactly that version in pubspec.yaml" in engine.uncertain
    )


def test_the_result_looks_like_a_scan_of_the_new_lockfile() -> None:
    engine = _engine("pub", DART)
    before = set(engine.graph.edges)
    engine._fill("pub")
    assert set(engine.graph.edges) != before
    engine.unfill()
    assert set(engine.graph.edges) == before


def test_flutter_fixes_some_versions() -> None:
    files = {
        "pubspec.yaml": "dependencies:\n  flutter:\n    sdk: flutter\n",
        "pubspec.lock": _pub_lock(flutter=(MAIN, "0.0.0"), path=(OTHER, "1.8.0")),
    }
    engine = _engine("pub", files)
    engine.registry._pub("path")["1.9.5"] = {"version": "1.9.5", "pubspec": {}}
    fixed = engine.fix(_ident(engine.graph, "path"), lambda v: v == "1.8.0")
    assert "newer flutter is needed first" in fixed["reason"]
    assert patch.build(
        [
            {"action": "refresh", "ecosystem": "pub", "lockfile": "pubspec.lock", "name": "http",
             "version": "1.0.0", "project": "x"}
        ],
        files, {"pubspec.lock": "pub"},
    ).commands == ["flutter pub upgrade http"]  # fmt: skip


def test_elixir_fix_edits_the_range() -> None:
    engine = _engine("hex", ELIXIR)
    fixed = engine.fix(_ident(engine.graph, "plug"), lambda v: v == "1.12.0")
    assert (fixed["to"], fixed["how"]) == ("1.14.2", "declared")
    assert _installed(engine) == {"phoenix@1.6.0", "plug@1.14.2", "mime@1.6.0", "crypto@1.2.0"}
    out = _patch(engine, ELIXIR)
    assert _changed(out) == [
        '-{:plug, "~> 1.12.0", only: [:dev, :test]}, # keep',
        '+{:plug, "~> 1.14.2", only: [:dev, :test]}, # keep',
    ]
    assert out.commands == ["mix deps.unlock plug", "mix deps.get"]
    # What follows is unlocked as well, or Mix would keep it; what is not locked is left out.
    out = _patch(engine, ELIXIR, (("hex", "mime"), ("hex", "new"), ("pub", "crypto")))
    assert out.commands == ["mix deps.unlock plug mime", "mix deps.get"]


def test_swift_fixes() -> None:
    engine = _engine("swift", IOS)
    fixed = engine.fix(_ident(engine.graph, "nio"), lambda v: v == "2.0.0")
    assert (fixed["to"], fixed["how"]) == ("2.6.0", "within_ranges")
    assert _patch(engine, IOS).commands == ["swift package update nio"]
    # Swift reports success and changes nothing unless what has to follow is named as well.
    moved = (("swift", "github.com/org/nio"), ("swift", "github.com/org/web"), ("swift", "x.org/a"))
    assert _patch(engine, IOS, moved).commands == ["swift package update nio web"]

    engine = _engine("swift", IOS)
    engine.upgrade(_ident(engine.graph, "web"), "4.1.0")
    # "check" was asked for before too, yet is not installed: only tests use it.
    assert _installed(engine) == {"web@4.1.0", "nio@2.5.1", "log@2.4.0"}
    assert engine.conflicts == []

    engine = _engine("swift", {"App.xcodeproj/x/Package.resolved": IOS["Package.resolved"]})
    engine.fix(_ident(engine.graph, "web"), lambda v: v == "4.0.0")
    out = _patch(engine, {})
    assert out.manual == ["Update github.com/org/web to 4.1.0 in Xcode"] and out.commands == []


# -- Editing files ---------------------------------------------------------------------


def _edit(eco: str, text: str, action: str, name: str, spec: str | None, **more: str) -> str:
    change = {"action": action, "ecosystem": eco, "name": name} | more
    path = declared.FILES[eco]
    return declared.edit({path: text}, [path], change, lambda *_: spec)[path]


def test_pubspec_edits() -> None:
    text = PUBSPEC.replace("\n", "\r\n") + "dev_dependencies:\r\n  own:\r\n    path: ../own\r\n"
    after = _edit("pub", text, "set", "client", "^2.0.0", version="2.0.0")
    assert after == text.replace("client: ^1.0.0  #", "client: ^2.0.0  #")
    assert _edit("pub", text, "remove", "http", None) == text.replace("  http: ^0.13.1\r\n", "")
    after = _edit("pub", text, "replace", "http", "^5.0.0", new_name="dio", version="5.0.0")
    assert after == text.replace("http: ^0.13.1", "dio: ^5.0.0")
    for name in ("own", "missing"):
        with pytest.raises(declared.CannotEdit):
            _edit("pub", text, "remove", name, None)


def test_mix_edits() -> None:
    assert _edit("hex", MIX, "remove", "phoenix", None) == MIX.replace(
        '    {:phoenix, "~> 1.6.0"},\n', ""
    )
    after = _edit("hex", MIX, "replace", "phoenix", "~> 2.0", new_name="other", version="2.1.0")
    assert after == MIX.replace(':phoenix, "~> 1.6.0"', ':other, "~> 2.0"')
    with pytest.raises(declared.CannotEdit):
        _edit("hex", MIX, "set", "local", "~> 2.0", version="2.0.0")
    files = {"mix.exs": MIX, "apps/a/mix.exs": MIX, "deps/plug/mix.exs": MIX, "b/mix.lock": ""}
    assert declared.beside("hex", "mix.lock", files) == ["apps/a/mix.exs", "mix.exs"]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('from: "1.0.0"', 'from: "2.1.0"'),
        ('exact: "1.0.0"', 'exact: "2.1.0"'),
        ('.upToNextMajor(from: "1.0.0")', '.upToNextMajor(from: "2.1.0")'),
        ('"1.0.0"..<"1.5.0"', 'from: "2.1.0"'),
    ],
)
def test_package_swift_edits(old: str, new: str) -> None:
    text = _package_swift({"org/a": 'from: "1.0.0"', "org/b": old})
    after = _edit("swift", text, "set", "github.com/org/b", "", version="2.1.0")
    assert after == text.replace(f'b.git", {old}', f'b.git", {new}')
    for args in (("remove", "github.com/org/b", None), ("set", "github.com/org/c", "")):
        with pytest.raises(declared.CannotEdit):
            _edit("swift", text, *args, version="2.1.0")


# -- Through the API -------------------------------------------------------------------


def test_simulation_end_to_end(
    client: TestClient, fake_osv: FakeOsv, monkeypatch: pytest.MonkeyPatch
) -> None:
    from supplyguard.scanning import dispatch
    from supplyguard.simulation import service

    monkeypatch.setattr(
        dispatch, "enqueue_simulation", lambda i: service.run_simulation(i, _registry())
    )
    fake_osv.add(_advisory("Pub", "http", "0.13.6"), ("http", "0.13.1"))
    fake_osv.add(_advisory("Hex", "plug", "1.14.2") | {"id": "GHSA-plug"}, ("plug", "1.12.0"))
    nio = "github.com/org/nio"
    fake_osv.add(_advisory("SwiftURL", nio, "2.5.1") | {"id": "GHSA-nio"}, (nio, "2.0.0"))
    org = register(client)["memberships"][0]["organization"]["id"]
    files = {
        f"p/{folder}/{path}": text
        for folder, part in (("dart", DART), ("elixir", ELIXIR), ("ios", IOS))
        for path, text in part.items()
    }
    scan = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("p.zip", build_zip(files), "application/zip")},
        data={"name": "mixed"},
    ).json()["scan"]["id"]
    made = client.post(
        f"/api/v1/orgs/{org}/scans/{scan}/simulations", json={"changes": [{"type": "fix_severe"}]}
    ).json()
    base = f"/api/v1/orgs/{org}/simulations/{made['id']}"
    sim = client.get(base).json()
    assert sim["status"] == "completed", sim["error"]
    result = sim["result"]
    assert {f["package"]: f["to"] for f in result["fixes"]} == {
        "http@0.13.1": "0.13.6", "plug@1.12.0": "1.14.2", f"{nio}@2.0.0": "2.6.0"
    }  # fmt: skip
    assert result["findings"]["fixed"]["total"] == 3
    assert result["packages"]["added"]["total"] == 1  # crypto, which plug now needs
    diff = client.get(f"{base}/patch").json()
    assert diff["files"] == ["elixir/mix.exs"] and diff["manual"] == []
    assert sorted(diff["commands"]) == [
        "dart pub upgrade http  # in dart", "mix deps.get  # in elixir",
        "mix deps.unlock plug  # in elixir",
        "swift package update nio  # in ios",
    ]  # fmt: skip


def test_short_versions_in_swift_advisories() -> None:
    record = _advisory("SwiftURL", "github.com/org/nio", "1.20")
    for version, hit in (("1.19.9", True), ("1.20.0", False)):
        match = advisories.match(record, "SwiftURL", "github.com/org/nio", version)
        assert match.confirmed is hit


def test_swift_can_pin_an_older_version_afterwards() -> None:
    engine = _engine("swift", IOS)
    versions = engine.registry.listing("swift", "github.com/org/nio").versions
    engine.upgrade(_ident(engine.graph, "nio"), "2.5.1")
    assert versions[-1] != "2.5.1"
    assert any(
        note.endswith("run swift package resolve nio --version 2.5.1 after the update")
        for note in engine.uncertain
    )
