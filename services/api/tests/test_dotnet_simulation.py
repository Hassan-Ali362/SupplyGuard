"""What-if changes to .NET projects: NuGet's rules, project files and lockfiles."""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from supplyguard.deps.graph import ScanGraph
from supplyguard.simulation import frameworks, patch, ranges
from supplyguard.simulation.dotnet import DotnetProject
from supplyguard.simulation.engine import Engine, InvalidChange
from supplyguard.simulation.msbuild import edit_project
from supplyguard.simulation.pom import CannotEdit
from supplyguard.simulation.registry import PackageNotFound, Registry, normal_nuget
from tests.conftest import FakeOsv, register
from tests.test_more_ecosystems import _advisory
from tests.zipfactory import build_zip

NET6 = "net6.0"


# -- Rules -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("spec", "yes", "no"),
    [
        ("1.0", "1.0.0 1.0.1 3.0", "0.9 1.0.0-beta"),
        ("[1.0]", "1.0.0", "1.0.1"),
        ("[1.0, 2.0)", "1.0.0 1.9.9", "2.0.0 0.9"),
        ("(1.0, 2.0]", "1.0.1 2.0.0", "1.0.0 2.0.1"),
        ("(, 2.0]", "0.1 2.0.0", "2.0.1"),
        ("[1.0, )", "1.0.0 9.0", "0.9"),
        ("6.*", "6.0.0 6.9.1", "7.0.0 5.9 7.0.0-rc.1"),
        ("*", "0.1 9.0", ""),
    ],
)
def test_ranges(spec: str, yes: str, no: str) -> None:
    for version in yes.split():
        assert ranges.satisfies("nuget", version, spec) is True, version
    for version in no.split():
        assert ranges.satisfies("nuget", version, spec) is False, version


def test_ranges_that_are_not_understood() -> None:
    for spec in ("", "latest", "[1.0, 2.0", "1.0-*", "[a, b]"):
        assert ranges.satisfies("nuget", "1.0.0", spec) is None
    assert ranges.nuget_floor("(, 2.0]") is None
    assert ranges.nuget_floor("[6.0.1, )") == "6.0.1"
    assert normal_nuget("1.0") == normal_nuget("1.0.0.0") == normal_nuget("1.0.0+abc") == "1.0.0"
    assert normal_nuget("4.8.1.2-Beta") == "4.8.1.2-Beta"


@pytest.mark.parametrize(
    ("project", "groups", "best"),
    [
        ("net6.0", ".NETStandard2.0 net5.0 net6.0 net8.0", "net6.0"),
        ("net7.0", ".NETStandard2.1 net6.0", "net6.0"),
        ("net6.0", ".NETFramework4.6.1 .NETStandard2.1", ".NETStandard2.1"),
        ("net6.0", "net8.0", None),
        ("net6.0", ".NETFramework4.6.1", ".NETFramework4.6.1"),
        ("net6.0", "net6.0-windows7.0 net5.0", "net5.0"),
        ("net6.0-windows", "net6.0-windows7.0 net6.0", "net6.0-windows7.0"),
        ("netcoreapp2.1", ".NETStandard2.1 .NETStandard1.6", ".NETStandard1.6"),
        (".NETCoreApp,Version=v3.1", ".NETStandard2.1 .NETStandard2.0", ".NETStandard2.1"),
        ("net472", ".NETFramework4.5 .NETStandard2.0 net6.0", ".NETFramework4.5"),
        ("net472", ".NETStandard2.0", ".NETStandard2.0"),
        ("net45", ".NETStandard2.0", None),
        ("net6.0", ".NETFramework4.6.1 .NETFramework5.0 .NETStandard2.0", ".NETFramework5.0"),
        (".NETFramework,Version=v4.6.1", ".NETFramework4.7.2 .NETStandard1.3", ".NETStandard1.3"),
        ("netstandard2.0", ".NETStandard1.3 .NETStandard2.1", ".NETStandard1.3"),
    ],
)
def test_nearest_framework(project: str, groups: str, best: str | None) -> None:
    target = frameworks.parse(project)
    assert target is not None
    assert frameworks.nearest(target, groups.split()) == best


# -- A small registry ------------------------------------------------------------------


def _entry(name: str, version: str, needs: dict | None, **more: object) -> dict:
    """`needs`: framework -> packages, or None for a package that lists no frameworks."""
    entry: dict = {"id": name, "version": version, "listed": True} | more
    if needs is not None:
        entry["dependencyGroups"] = [
            {"targetFramework": f, "dependencies": [{"id": n, "range": r} for n, r in w.items()]}
            for f, w in needs.items()
        ]
    return {"catalogEntry": entry}


class Feed:
    def __init__(self, *entries: dict) -> None:
        self.entries = entries
        self.calls: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.nuget.org"
        self.calls.append(request.url.path)
        name = request.url.path.split("/")[3]
        found = [e for e in self.entries if e["catalogEntry"]["id"].lower() == name]
        if not found:
            return httpx.Response(404)
        if request.url.path.endswith("/page/1.json"):
            return httpx.Response(200, json={"items": found[1:]})
        base = str(request.url).removesuffix("index.json")
        rest = [{"@id": f"{base}page/1.json"}] if found[1:] else []
        return httpx.Response(200, json={"items": [{"items": found[:1]}, *rest]})


def _registry(*entries: dict) -> Registry:
    return Registry(transport=httpx.MockTransport(Feed(*entries)), budget=10_000)


FEED = (
    _entry("Web", "1.0.0", {NET6: {"Json": "[9.0.0, )", "Log": "[1.0.0, )"}}),
    _entry("Web", "1.1.0", {NET6: {"Json": "[13.0.0, )", "Log": "[2.0.0, )"}}),
    _entry("Web", "2.0.0", {"net8.0": {"Json": "[13.0.0, )"}}),
    _entry("Json", "9.0.0", {".NETStandard2.0": {}}),
    _entry("Json", "12.0.0", {".NETStandard2.0": {}}),
    _entry("Json", "13.0.0-beta1", {".NETStandard2.0": {}}),
    _entry("Json", "13.0.1", {".NETStandard2.0": {}}),
    _entry("Json", "13.0.2", {".NETStandard2.0": {}}, listed=False),
    _entry("Json", "14.0.0", {".NETStandard2.0": {}}),
    _entry("Log", "1.0.0", {"": {}}),
    _entry("Log", "2.0.0", {"": {"Text": "[1.0.0, )"}}),
    _entry("Text", "1.0.0", None),
    _entry("Strict", "1.0.0", {NET6: {"Json": "[9.0.0, 10.0.0)"}}),
)


def test_registry_reads_pages_and_hides_withdrawn_versions() -> None:
    registry = _registry(
        *FEED,
        _entry(
            "Old", "1.0", {"net45": {}}, licenseExpression="MIT",
            deprecation={"reasons": ["Legacy", "CriticalBugs"]},
        ),
    )  # fmt: skip
    listing = registry.listing("nuget", "JSON")
    assert listing.latest == "14.0.0" and "13.0.2" not in listing.versions
    assert registry.release("nuget", "json", "13.0.2").listed is False
    old = registry.release("nuget", "Old", "1.0.0")
    assert old.deprecated == "Legacy, CriticalBugs"
    assert registry.license("nuget", "Old", "1.0.0") == "MIT"
    with pytest.raises(PackageNotFound):
        registry.release("nuget", "Json", "8.0.0")
    with pytest.raises(PackageNotFound):
        registry.listing("nuget", "../secret")


# -- Whole projects --------------------------------------------------------------------


def _csproj(*references: str, framework: str = NET6, more: str = "") -> str:
    lines = "\n".join(f"    {r}" for r in references)
    return (
        f'<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n    <TargetFramework>{framework}'
        f"</TargetFramework>\n  </PropertyGroup>\n  <ItemGroup>\n{lines}\n  </ItemGroup>\n{more}"
        "</Project>\n"
    )


def _ref(name: str, version: str | None = None) -> str:
    return f'<PackageReference Include="{name}"' + (
        f' Version="{version}" />' if version else " />"
    )


def _lock(framework: str = NET6, **entries: tuple) -> str:
    """name=(type, version, needs)"""
    out = {}
    for name, (kind, version, needs) in entries.items():
        entry: dict = {"type": kind, "dependencies": needs}
        if kind != "Project":
            entry |= {"resolved": version, "contentHash": "aGFzaA=="}
        if kind == "Direct":
            entry["requested"] = f"[{version}, )"
        out[name] = entry
    return json.dumps({"version": 1, "dependencies": {framework: out}})


WEB = ("Direct", "1.0.0", {"Json": "9.0.0", "Log": "1.0.0"})
APP = {
    "app/App.csproj": _csproj(_ref("Web", "1.0.0")),
    "app/packages.lock.json": _lock(
        Web=WEB, Json=("Transitive", "9.0.0", {}), Log=("Transitive", "1.0.0", {})
    ),
}


def _engine(files: dict[str, str], *entries: dict) -> Engine:
    registry = _registry(*(entries or FEED))
    locked = [p for p in files if p.endswith("packages.lock.json")]
    paths = locked or [p for p in files if p.endswith("proj")]
    project = DotnetProject(files, paths, registry)
    return Engine(
        project.merged(), registry, dict.fromkeys(paths, "nuget"), open_dotnet=lambda: project
    )


def _ident(graph: ScanGraph, name: str) -> tuple:
    return next(i for i in graph.nodes if i[0] == name)


def _installed(engine: Engine) -> set[str]:
    return {n.label for n in engine.finish().registry_packages()}


def _patch(engine: Engine, files: dict[str, str]) -> patch.Patch:
    return patch.build([e.as_dict() for e in engine.edits], files, engine.tools)


def _changed(diff: str) -> list[str]:
    return [
        line[0] + line[1:].strip()
        for line in diff.splitlines()
        if line[:1] in "+-" and not line.startswith(("+++", "---"))
    ]


def test_direct_upgrade_takes_the_lowest_version_that_is_enough() -> None:
    engine = _engine(APP)
    engine.upgrade(_ident(engine.graph, "Web"), "1.1.0")
    # 13.0.0 was never published and 13.0.0-beta1 is not final, so the next one up.
    assert _installed(engine) == {"Web@1.1.0", "Json@13.0.1", "Log@2.0.0", "Text@1.0.0"}
    assert engine.conflicts == []
    out = _patch(engine, APP)
    assert _changed(out.diff) == [f"-{_ref('Web', '1.0.0')}", f"+{_ref('Web', '1.1.0')}"]
    assert out.commands == ["dotnet restore --force-evaluate  # in app"] and out.manual == []


def test_a_package_brought_in_by_another_is_named_in_the_project() -> None:
    engine = _engine(APP)
    fixed = engine.fix(_ident(engine.graph, "Json"), lambda v: v.startswith("9."))
    assert (fixed["to"], fixed["how"]) == ("12.0.0", "pinned")
    assert _installed(engine) == {"Web@1.0.0", "Json@12.0.0", "Log@1.0.0"}
    assert engine.graph.nodes[_ident(engine.graph, "Json")].is_direct
    assert _changed(_patch(engine, APP).diff) == [f"+{_ref('Json', '12.0.0')}"]


def test_a_version_for_another_framework_is_not_chosen() -> None:
    engine = _engine(APP)
    fixed = engine.fix(_ident(engine.graph, "Web"), lambda v: v != "2.0.0")
    assert fixed["to"] is None and "needs .NET 8.0" in fixed["reason"]
    assert engine.edits == []
    engine.upgrade(_ident(engine.graph, "Web"), "2.0.0")
    assert "NuGet will refuse it" in engine.conflicts[0].message


def test_an_older_direct_version_is_raised_when_something_needs_more() -> None:
    files = {
        "App.csproj": _csproj(_ref("Web", "1.0.0"), _ref("Json", "9.0.0")),
        "packages.lock.json": _lock(
            Web=WEB, Json=("Direct", "9.0.0", {}), Log=("Transitive", "1.0.0", {})
        ),
    }
    engine = _engine(files)
    engine.upgrade(_ident(engine.graph, "Web"), "1.1.0")
    assert {"Web@1.1.0", "Json@13.0.1"} <= _installed(engine)
    assert _changed(_patch(engine, files).diff) == [
        f"-{_ref('Web', '1.0.0')}", f"-{_ref('Json', '9.0.0')}",
        f"+{_ref('Web', '1.1.0')}", f"+{_ref('Json', '13.0.1')}",
    ]  # fmt: skip
    # Asking for an older one than needed is shown as the refusal it would be.
    engine = _engine(files)
    engine.upgrade(_ident(engine.graph, "Web"), "1.1.0")
    engine.upgrade(_ident(engine.graph, "Json"), "12.0.0")
    assert "refuse the older 12.0.0" in engine.conflicts[-1].message


def test_removing_lets_versions_fall_back() -> None:
    files = {
        "App.csproj": _csproj(_ref("Web", "1.1.0"), _ref("Old", "1.0.0")),
        "packages.lock.json": _lock(
            Web=("Direct", "1.1.0", {"Json": "13.0.0", "Log": "2.0.0"}),
            Old=("Direct", "1.0.0", {"Json": "9.0.0"}),
            Json=("Transitive", "13.0.1", {}),
            Log=("Transitive", "2.0.0", {"Text": "1.0.0"}),
            Text=("Transitive", "1.0.0", {}),
        ),
    }
    engine = _engine(files)
    engine.remove(_ident(engine.graph, "Web"))
    assert _installed(engine) == {"Old@1.0.0", "Json@9.0.0"}  # older than before, as NuGet would
    with pytest.raises(InvalidChange, match="cannot leave out"):
        engine.remove(_ident(engine.graph, "Json"))


def test_upper_bounds_warn_for_named_packages_only() -> None:
    files = {
        "App.csproj": _csproj(_ref("Strict", "1.0.0")),
        "packages.lock.json": _lock(
            Strict=("Direct", "1.0.0", {"Json": "[9.0.0, 10.0.0)"}),
            Json=("Transitive", "9.0.0", {}),
        ),
    }
    engine = _engine(files)
    fixed = engine.fix(_ident(engine.graph, "Json"), lambda v: v.startswith("9."))
    assert (fixed["to"], fixed["how"]) == ("12.0.0", "pinned")
    assert "NuGet will warn about 12.0.0" in engine.conflicts[0].message


def test_projects_that_use_another_follow_it() -> None:
    files = APP | {
        "tests/Tests.csproj": _csproj(more='  <!-- <ProjectReference Include="x" /> -->\n'),
        "tests/packages.lock.json": _lock(
            app=("Project", None, {"Web": "[1.0.0, )"}), Web=("Transitive", *WEB[1:]),
            Json=("Transitive", "9.0.0", {}), Log=("Transitive", "1.0.0", {}),
        ),
        "alone/Alone.csproj": _csproj(_ref("Log", "1.0.0")),
        "alone/packages.lock.json": _lock(Log=("Direct", "1.0.0", {})),
        "All.sln": "",
    }  # fmt: skip
    engine = _engine(files)
    engine.upgrade(_ident(engine.graph, "Web"), "1.1.0")
    assert [e.lockfile for e in engine.edits] == ["app/packages.lock.json"]
    # The project apart from them keeps its own version.
    assert _installed(engine) == {
        "Web@1.1.0", "Json@13.0.1", "Log@2.0.0", "Log@1.0.0", "Text@1.0.0"
    }  # fmt: skip
    out = _patch(engine, files)
    assert out.files == ["app/App.csproj"]
    assert out.commands == ["dotnet restore --force-evaluate"]

    engine = _engine(files)  # one named line is enough for both
    engine.fix(_ident(engine.graph, "Json"), lambda v: v.startswith("9."))
    assert "Json@9.0.0" not in _installed(engine)
    assert [e.lockfile for e in engine.edits] == ["app/packages.lock.json"]


def test_projects_without_a_lockfile() -> None:
    files = {
        "lib/Lib.csproj": _csproj(_ref("Web", "1.0.0")),
        "app/App.csproj": _csproj(
            _ref("Json", "9.0.0"), '<ProjectReference Include="..\\lib\\Lib.csproj" />'
        ),
    }
    engine = _engine(files)
    engine.upgrade(_ident(engine.graph, "Web"), "1.1.0")
    # What Web brings in is not listed, but the version named elsewhere has to follow.
    assert _installed(engine) == {"Web@1.1.0", "Json@13.0.1"}
    assert any("neither before nor after" in text for text in engine.uncertain)
    out = _patch(engine, files)
    assert out.files == ["app/App.csproj", "lib/Lib.csproj"]
    assert sorted(out.commands) == ["dotnet restore  # in app", "dotnet restore  # in lib"]


def test_replace() -> None:
    engine = _engine(APP)
    engine.replace(_ident(engine.graph, "Web"), "Log", "2.0.0")
    assert _installed(engine) == {"Log@2.0.0", "Text@1.0.0"}
    assert _changed(_patch(engine, APP).diff) == [
        f"-{_ref('Web', '1.0.0')}", f"+{_ref('Log', '2.0.0')}"
    ]  # fmt: skip


def test_packages_config_is_refused() -> None:
    engine = _engine(APP)
    ident = _ident(engine.graph, "Json")
    engine.graph.nodes[ident].sources = {"old/packages.config"}
    with pytest.raises(InvalidChange, match="packages.config"):
        engine.upgrade(ident, "12.0.0")
    assert "packages.config" in engine.fix(ident, lambda v: v == "9.0.0")["reason"]


# -- Editing files ---------------------------------------------------------------------


def _change(action: str, name: str, **more: str | None) -> dict:
    return {"action": action, "ecosystem": "nuget", "name": name} | more


CENTRAL = """<Project>
  <PropertyGroup>
    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>
    <WebVersion>1.0.0</WebVersion>
    <SharedVersion>9.0.0</SharedVersion>
  </PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="Web" Version="$(WebVersion)" /> <!-- é keep -->
    <PackageVersion Include="Json" Version="$(SharedVersion)" />
    <PackageVersion Include="Log" Version="$(SharedVersion)" />
  </ItemGroup>
</Project>
"""


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_central_versions(newline: str) -> None:
    files = {
        "Directory.Packages.props": "\ufeff" + CENTRAL.replace("\n", newline),
        "a/A.csproj": _csproj(_ref("Web"), _ref("Json")).replace("\n", newline),
    }
    props = files["Directory.Packages.props"]
    # A property of its own is changed; one that others share is left alone.
    edit = _change("set", "web", version="1.1.0", old_spec="1.0.0")
    done = edit_project(files, "a/A.csproj", edit)
    assert done == {
        "Directory.Packages.props": props.replace("<WebVersion>1.0.0", "<WebVersion>1.1.0")
    }
    assert edit_project(files | done, "a/A.csproj", edit) == {}  # already done
    done = edit_project(
        files, "a/A.csproj", _change("set", "Json", version="13.0.1", old_spec="9.0.0")
    )
    assert done["Directory.Packages.props"] == props.replace(
        '"Json" Version="$(SharedVersion)"', '"Json" Version="13.0.1"'
    )
    done = edit_project(files, "a/A.csproj", _change("override", "Text", version="1.0.0"))
    assert (
        f'    <PackageVersion Include="Text" Version="1.0.0" />{newline}'
        in done["Directory.Packages.props"]
    )
    assert done["a/A.csproj"].count(f"    {_ref('Text')}{newline}") == 1


def test_other_ways_to_write_a_reference() -> None:
    text = _csproj(
        '<PackageReference Include="Child">\n      <Version>1.0.0</Version>\n'
        "    </PackageReference>",
        "<PackageReference Version='[1.0.0]' Include='Exact'/>",
        _ref("Twice", "1.0.0"),
    )
    files = {"A.csproj": text}

    def edit(*args: str, **more: str) -> str:
        return edit_project(files, "A.csproj", _change(*args, **more))["A.csproj"]

    assert edit("set", "Child", version="2.0", old_spec="1.0.0") == text.replace(
        "<Version>1.0.0", "<Version>2.0"
    )
    assert edit("set", "Exact", version="2.0", old_spec="[1.0.0]") == text.replace(
        "'[1.0.0]'", "'[2.0]'"
    )
    assert "Child" not in edit("remove", "Child") and "Exact" in edit("remove", "Child")
    empty = {"A.csproj": '<Project Sdk="x">\n  <PropertyGroup />\n</Project>\n'}
    added = edit_project(empty, "A.csproj", _change("override", "Json", version="12.0.0"))
    assert added["A.csproj"] == (
        '<Project Sdk="x">\n  <PropertyGroup />\n  <ItemGroup>\n'
        f"    {_ref('Json', '12.0.0')}\n  </ItemGroup>\n</Project>\n"
    )
    for change in (
        _change("set", "Missing", version="2.0", old_spec="1.0"),
        _change("override", "Twice", version="2.0"),
        _change("set", "Twice", version="2.0", old_spec="0.5"),
    ):
        with pytest.raises(CannotEdit):
            edit_project(files, "A.csproj", change)


# -- Through the API -------------------------------------------------------------------


def test_simulation_end_to_end(
    client: TestClient, fake_osv: FakeOsv, monkeypatch: pytest.MonkeyPatch
) -> None:
    from supplyguard.api.routes import simulations
    from supplyguard.scanning import dispatch
    from supplyguard.simulation import service

    monkeypatch.setattr(simulations, "get_registry", lambda: _registry(*FEED))
    monkeypatch.setattr(
        dispatch, "enqueue_simulation", lambda i: service.run_simulation(i, _registry(*FEED))
    )
    fake_osv.add(_advisory("NuGet", "Json", "13.0.1"), ("Json", "9.0.0"), ("Json", "12.0.0"))
    org = register(client)["memberships"][0]["organization"]["id"]
    old = '<packages><package id="Log" version="1.0.0" targetFramework="net45" /></packages>'
    files = {f"p/{path}": text for path, text in APP.items()} | {"p/old/packages.config": old}
    scan = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("p.zip", build_zip(files), "application/zip")},
        data={"name": "net"},
    ).json()["scan"]["id"]
    url = f"/api/v1/orgs/{org}/scans/{scan}"
    ids = {d["name"]: d["id"] for d in client.get(f"{url}/dependencies").json()["items"]}
    options = client.get(f"{url}/dependencies/{ids['Json']}/options").json()
    assert options["latest"] == "14.0.0"

    made = client.post(f"{url}/simulations", json={"changes": [{"type": "fix_severe"}]})
    base = f"/api/v1/orgs/{org}/simulations/{made.json()['id']}"
    sim = client.get(base).json()
    assert sim["status"] == "completed", sim["error"]
    result = sim["result"]
    assert result["fixes"][0]["how"] == "pinned" and result["fixes"][0]["to"] == "13.0.1"
    assert result["findings"]["fixed"]["total"] == 1
    assert result["findings"]["introduced"]["total"] == 0
    assert result["after"]["score"] < result["before"]["score"]
    diff = client.get(f"{base}/patch").json()
    assert diff["files"] == ["app/App.csproj"] and diff["manual"] == []
    assert _ref("Json", "13.0.1") in diff["diff"]


def test_problems_that_come_with_a_fix_are_fixed_too(
    client: TestClient, fake_osv: FakeOsv, monkeypatch: pytest.MonkeyPatch
) -> None:
    from supplyguard.scanning import dispatch
    from supplyguard.simulation import service

    monkeypatch.setattr(
        dispatch, "enqueue_simulation", lambda i: service.run_simulation(i, _registry(*FEED))
    )
    fake_osv.add(_advisory("NuGet", "Web", "1.1.0"), ("Web", "1.0.0"))
    newer = _advisory("NuGet", "Json", "14.0.0") | {"id": "GHSA-json"}
    newer["affected"][0]["ranges"][0]["events"][0] = {"introduced": "13.0.0"}
    fake_osv.add(newer, ("Json", "13.0.1"))
    org = register(client)["memberships"][0]["organization"]["id"]
    scan = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={
            "file": (
                "p.zip",
                build_zip({f"p/{k}": v for k, v in APP.items()}),
                "application/zip",
            )
        },
        data={"name": "net"},
    ).json()["scan"]["id"]
    made = client.post(
        f"/api/v1/orgs/{org}/scans/{scan}/simulations", json={"changes": [{"type": "fix_severe"}]}
    ).json()
    result = client.get(f"/api/v1/orgs/{org}/simulations/{made['id']}").json()["result"]
    assert [(f["package"], f["to"], f["how"]) for f in result["fixes"]] == [
        ("Web@1.0.0", "1.1.0", "declared"),
        ("Json@13.0.1", "14.0.0", "pinned"),
    ]
    assert result["findings"]["introduced"]["total"] == 0
