"""What-if changes to older .NET projects with a packages.config."""

import pytest
from fastapi.testclient import TestClient

from supplyguard.simulation import patch
from supplyguard.simulation.engine import Engine, InvalidChange
from supplyguard.simulation.packages_config import ConfigProjects
from tests.conftest import FakeOsv, register
from tests.test_dotnet_simulation import APP, _entry, _registry
from tests.test_more_ecosystems import _advisory
from tests.zipfactory import build_zip

NET = ".NETFramework4.5"
FEED = (
    _entry("Web", "1.0.0", {NET: {"Core": "[1.0.0, )"}}),
    _entry("Web", "2.0.0", {NET: {"Core": "[2.0.0, )", "New": "[1.0.0, )"}}),
    _entry("Web", "3.0.0", {"net6.0": {}}),
    _entry("Core", "1.0.0", {NET: {}}),
    _entry("Core", "2.0.0", {NET: {}}),
    _entry("Core", "2.1.0", {NET: {}}),
    _entry("New", "1.0.0", {NET: {}}),
    _entry("Held", "1.0.0", {NET: {"Core": "[1.0.0, 2.0.0)"}}),
)


def _config(*packages: str, more: str = "") -> str:
    lines = "".join(
        f'  <package id="{n}" version="{v}" targetFramework="net472"{more} />\n'
        for n, v in (p.split("@") for p in packages)
    )
    return f'<?xml version="1.0" encoding="utf-8"?>\n<packages>\n{lines}</packages>\n'


def _engine(files: dict[str, str]) -> Engine:
    registry = _registry(*FEED)

    def opened() -> ConfigProjects:
        return ConfigProjects(files, list(files), registry)

    graph = opened().merged()
    graph.recompute()
    return Engine(graph, registry, dict.fromkeys(files, "nuget"), open_configs=opened)


def _id(label: str) -> tuple:
    return (*label.split("@"), False, False, "nuget")


def _installed(engine: Engine) -> set[str]:
    return {n.label for n in engine.finish().nodes.values() if not n.is_root}


def _patch(engine: Engine, files: dict[str, str]) -> patch.Patch:
    return patch.build([e.as_dict() for e in engine.edits], files, engine.tools)


def test_update_raises_and_adds() -> None:
    files = {
        "a/packages.config": _config("Web@1.0.0", "Core@1.0.0"),
        "b/packages.config": _config("Core@1.0.0"),
    }
    engine = _engine(files)
    done = engine.fix(_id("Web@1.0.0"), lambda v: v == "1.0.0")
    assert (done["to"], done["how"]) == ("2.0.0", "installed")
    # The lowest version that is enough, and only in the project that has Web.
    assert _installed(engine) == {"Web@2.0.0", "Core@2.0.0", "New@1.0.0", "Core@1.0.0"}
    out = _patch(engine, files)
    assert out.commands == ["nuget update packages.config -Id Web -Version 2.0.0  # in a"]
    assert out.diff == "" and out.manual == [
        "Run nuget restore for the solution before the updates"
    ]
    # `nuget update` needs the unpacked packages, which a fresh copy of the code does not have.
    out = _patch(engine, files | {"All.sln": "", "a/Web.sln": "", "ab/Other.sln": ""})
    assert out.commands[0] == "nuget restore" and out.manual == []
    out = _patch(engine, files | {"a/Web.sln": "", "ab/Other.sln": ""})
    assert out.commands[0] == "nuget restore  # in a"


def test_what_does_not_fit_is_said() -> None:
    engine = _engine({"packages.config": _config("Core@1.0.0", "Held@1.0.0")})
    reason = engine.fix(_id("Core@1.0.0"), lambda v: v == "1.0.0")["reason"]
    assert "Held@1.0.0" in reason and "[1.0.0, 2.0.0)" in reason
    assert _installed(engine) == {"Core@1.0.0", "Held@1.0.0"} and engine.edits == []
    engine.upgrade(_id("Core@1.0.0"), "2.0.0")  # asked for, so shown with its problem
    assert ["will refuse" in c.message for c in engine.conflicts] == [True]

    engine = _engine({"packages.config": _config("Core@1.0.0", "Held@1.0.0.0")})
    assert engine.fix(_id("Core@1.0.0"), lambda v: v == "1.0.0")["to"] is None  # same as 1.0.0

    engine = _engine({"packages.config": _config("Web@2.0.0", "Core@2.0.0", "New@1.0.0")})
    reason = engine.fix(_id("Web@2.0.0"), lambda v: v != "3.0.0")["reason"]
    assert "does not support the framework" in reason

    limited = _config("Core@1.0.0", more=' allowedVersions="[1.0,2.1)"')
    engine = _engine({"packages.config": limited})
    assert engine.fix(_id("Core@1.0.0"), lambda v: v != "2.1.0")["to"] is None
    assert engine.fix(_id("Core@1.0.0"), lambda v: v == "1.0.0")["to"] == "2.0.0"


def test_remove_and_replace() -> None:
    files = {"packages.config": _config("Web@1.0.0", "Core@1.0.0")}
    engine = _engine(files)
    engine.remove(_id("Web@1.0.0"))
    assert _installed(engine) == {"Core@1.0.0"} and not engine.conflicts
    assert _patch(engine, files).manual == ["Remove Web from packages.config, with NuGet"]

    engine = _engine(files)
    engine.remove(_id("Core@1.0.0"))
    assert [c.required_by for c in engine.conflicts] == ["Web@1.0.0"]

    engine = _engine(files)
    engine.replace(_id("Web@1.0.0"), "Held", "1.0.0")
    assert _installed(engine) == {"Held@1.0.0", "Core@1.0.0"}
    with pytest.raises(InvalidChange, match="already used"):
        _engine(files).replace(_id("Web@1.0.0"), "Core", "2.0.0")


def test_old_and_new_projects_in_one_repository(
    client: TestClient, fake_osv: FakeOsv, monkeypatch: pytest.MonkeyPatch
) -> None:
    from supplyguard.api.routes import simulations
    from supplyguard.scanning import dispatch
    from supplyguard.simulation import service
    from tests.test_dotnet_simulation import FEED as MODERN

    def registry():  # noqa: ANN202
        return _registry(*MODERN)

    monkeypatch.setattr(simulations, "get_registry", registry)
    monkeypatch.setattr(
        dispatch, "enqueue_simulation", lambda i: service.run_simulation(i, registry())
    )
    fake_osv.add(_advisory("NuGet", "Json", "13.0.1"), ("Json", "9.0.0"), ("Json", "12.0.0"))
    org = register(client)["memberships"][0]["organization"]["id"]
    files = {f"p/{path}": text for path, text in APP.items()}
    files["p/old/packages.config"] = _config("Json@9.0.0")
    scan = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("p.zip", build_zip(files), "application/zip")},
        data={"name": "net"},
    ).json()["scan"]["id"]
    url = f"/api/v1/orgs/{org}/scans/{scan}"
    made = client.post(f"{url}/simulations", json={"changes": [{"type": "fix_severe"}]}).json()
    base = f"/api/v1/orgs/{org}/simulations/{made['id']}"
    sim = client.get(base).json()
    assert sim["status"] == "completed", sim["error"]
    assert sim["result"]["findings"]["remaining"]["total"] == 0
    assert sim["result"]["findings"]["fixed"]["total"] == 1
    built = client.get(f"{base}/patch").json()
    assert built["files"] == ["app/App.csproj"]
    assert "nuget update packages.config -Id Json -Version 13.0.1  # in old" in built["commands"]
