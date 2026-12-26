"""What-if changes to Maven projects: editing pom.xml and resolving the result."""

import pytest
from fastapi.testclient import TestClient

from supplyguard.deps.graph import ScanGraph
from supplyguard.simulation import patch, ranges
from supplyguard.simulation.engine import Engine, InvalidChange
from supplyguard.simulation.java import JavaProject, review
from supplyguard.simulation.pom import CannotEdit, edit_pom
from supplyguard.simulation.registry import Listing, PackageNotFound
from tests.conftest import FakeOsv, FakePackages, register
from tests.test_more_ecosystems import _advisory, _dep, _pom
from tests.zipfactory import build_zip

POM = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <artifactId>shop</artifactId>
    <groupId>com.shop</groupId>
    <version>1</version>
    <properties>
        <!-- keep -->
        <web.version>1.0</web.version>
    </properties>
    <dependencies>
        <dependency>
            <groupId>g</groupId>
            <artifactId>web</artifactId>
            <version>${web.version}</version>
        </dependency>
        <!-- text -->
        <dependency>
            <groupId>g</groupId>
            <artifactId>text</artifactId>
            <version>1.0</version> <!-- pinned -->
        </dependency>
    </dependencies>
</project>
"""


def _change(action: str, name: str, **more: str) -> dict:
    return {"action": action, "ecosystem": "maven", "lockfile": "pom.xml", "name": name} | more


def _changed_lines(before: str, after: str) -> list[str]:
    old, new = before.splitlines(), after.splitlines()
    return [f"-{x.strip()}" for x in old if x not in new] + [
        f"+{x.strip()}" for x in new if x not in old
    ]


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_pom_edits_touch_only_the_entry(newline: str) -> None:
    pom = POM.replace("\n", newline).replace("keep", "é keep")
    at = {"place": "dependencies", "entry": "g:text"}
    after = edit_pom(pom, _change("set", "g:text", version="2.0", **at))
    assert after == pom.replace("<version>1.0</version> <!-- p", "<version>2.0</version> <!-- p")

    after = edit_pom(pom, _change("set", "g:web", version="3", place="property:web.version"))
    assert after == pom.replace("<web.version>1.0", "<web.version>3")

    after = edit_pom(pom, _change("remove", "g:text", **at))
    assert "g:text" not in after and "<artifactId>text" not in after and "é keep" in after
    assert after.count(newline) == pom.count(newline) - 5

    more = {"new_name": "h:other", "version": "7"}
    after = edit_pom(pom, _change("replace", "g:text", **more, **at))
    assert _changed_lines(pom, after) == [
        "-<artifactId>text</artifactId>",
        "-<version>1.0</version> <!-- pinned -->",
        "+<groupId>h</groupId>",
        "+<artifactId>other</artifactId>",
        "+<version>7</version> <!-- pinned -->",
    ]


def test_pom_additions_follow_the_files_layout() -> None:
    once = edit_pom(POM, _change("override", "g:deep", version="2", place="managed"))
    assert (
        "    </properties>\n    <dependencyManagement>\n        <dependencies>\n"
        "            <dependency>\n                <groupId>g</groupId>\n"
        "                <artifactId>deep</artifactId>\n                <version>2</version>\n"
        "            </dependency>\n        </dependencies>\n    </dependencyManagement>\n"
        "    <dependencies>\n"
    ) in once
    twice = edit_pom(once, _change("override", "g:more", version="3", place="managed"))
    assert twice.count("<dependencyManagement>") == 1 and "<artifactId>more" in twice

    entry = {"place": "dependencies", "entry": "g:web"}
    once = edit_pom(POM, _change("exclude", "g:deep", **entry))
    assert (
        "            <version>${web.version}</version>\n            <exclusions>\n"
        "                <exclusion>\n                    <groupId>g</groupId>\n"
        "                    <artifactId>deep</artifactId>\n                </exclusion>\n"
        "            </exclusions>\n        </dependency>\n"
    ) in once
    twice = edit_pom(once, _change("exclude", "g:more", **entry))
    assert twice.count("<exclusions>") == 1 and twice.count("<exclusion>") == 2

    flat = _pom("s:s:1", _dep("g:a:1"))
    assert "<artifactId>b</artifactId><version>2</version></dependency></dep" in edit_pom(
        flat, _change("override", "g:b", version="2", place="managed")
    )


@pytest.mark.parametrize(
    "change",
    [
        _change("set", "g:none", version="2", place="dependencies", entry="g:none"),
        _change("set", "g:web", version="2", place="property:unknown"),
        _change("remove", "g:none", place="dependencies", entry="g:none"),
    ],
)
def test_pom_edits_that_do_not_fit_are_refused(change: dict) -> None:
    with pytest.raises(CannotEdit):
        edit_pom(POM, change)


@pytest.mark.parametrize(
    ("version", "spec", "expected"),
    [
        ("3.0", "1.0", True),
        ("1.5", "[1.0,2.0)", True),
        ("2.0", "[1.0,2.0)", False),
        ("2.0", "(,1.0],[2.0,)", True),
        ("1.5", "(,1.0],[2.0,)", False),
        ("1.0.0", "[1.0]", True),
        ("1.1", "[1.0]", False),
        ("1.1", "[1.0", None),
    ],
)
def test_maven_ranges(version: str, spec: str, expected: bool | None) -> None:
    assert ranges.satisfies("maven", version, spec) is expected


def test_maven_version_words() -> None:
    pre = ["2.0-beta9", "3.0.0-M1", "1.0-rc2", "2.0.0.Alpha1", "1-SNAPSHOT", "5.0.0.CR1"]
    assert all(ranges.is_prerelease("maven", v) for v in pre)
    final = ["5.3.1.RELEASE", "33.0.0-jre", "9.4.43.v20210629", "1.2.17", "4.1.100.Final"]
    assert not any(ranges.is_prerelease("maven", v) for v in final)
    assert [ranges.maven_variant(v) for v in final] == ["", "jre", "", "", ""]
    assert ranges.breaking("maven", "5.3.1.RELEASE", "6.0") is True
    assert ranges.breaking("maven", "2.14", "2.17.1") is False


# -- Whole projects ----------------------------------------------------------------------


def _java(files: dict[str, str], central: dict[str, str]) -> JavaProject:
    def fetch(group: str, artifact: str, version: str) -> str:
        if (key := f"{group}:{artifact}:{version}") not in central:
            raise PackageNotFound(key)
        return central[key]

    return JavaProject(files, list(files), fetch)


def _central(*published: tuple[str, ...]) -> dict[str, str]:
    return {name: _pom(name, *(_dep(d) for d in deps)) for name, *deps in published}


class _Listed:
    """A registry that knows the versions in `central`."""

    def __init__(self, central: dict[str, str]) -> None:
        self.central = central

    def release(self, _eco: str, name: str, version: str) -> None:
        if f"{name}:{version}" not in self.central:
            raise PackageNotFound(name)


def _engine(files: dict[str, str], central: dict[str, str]) -> tuple[Engine, ScanGraph]:
    tools = dict.fromkeys(files, "maven")
    engine = Engine(
        _java(files, central).merged(),
        _Listed(central),  # type: ignore[arg-type]
        tools,
        open_java=lambda: _java(files, central),
    )
    return engine, _java(files, central).merged()


def _versions(graph: ScanGraph) -> dict[str, str]:
    return {n.name: n.version for n in graph.nodes.values() if not n.is_local}


def _patched(engine: Engine, files: dict[str, str]) -> tuple[patch.Patch, dict[str, str]]:
    """The patch, and the versions a scan of the patched files would find."""
    edits = [e.as_dict() for e in engine.edits]
    built = patch.build(edits, files, engine.tools)
    after = dict(files)
    for edit in edits:
        after[edit["lockfile"]] = edit_pom(after[edit["lockfile"]], edit)
    return built, after


def _id(name: str, version: str) -> tuple:
    return (name, version, False, False, "maven")


CENTRAL = _central(
    ("g:web:1.0", "g:deep:1.0", "g:core:1.0"),
    ("g:web:2.0", "g:deep:1.5"),
    ("g:core:1.0",),
    ("g:core:2.0",),
    ("g:text:1.0", "g:deep:1.0"),
    ("g:deep:1.0",),
    ("g:deep:1.5",),
    ("g:deep:2.0",),
    ("h:other:7",),
)


def test_upgrade_changes_the_variable_and_what_comes_with_it() -> None:
    files = {"pom.xml": POM}
    engine, before = _engine(files, CENTRAL)
    engine.upgrade(_id("g:web", "1.0"), "2.0")
    after = engine.finish()
    # core came only with web 1.0. deep is now 1.5, as web is declared before text.
    assert _versions(after) == {"g:web": "2.0", "g:text": "1.0", "g:deep": "1.5"}
    built, patched = _patched(engine, files)
    assert "+        <web.version>2.0</web.version>" in built.diff and not built.manual
    assert built.commands == ["mvn verify"]
    assert _versions(_java(patched, CENTRAL).merged()) == _versions(after)
    (warning,) = review(before, after)
    assert warning.required_by == "g" and "text would stay at 1.0" in warning.message


def test_variable_shared_with_a_package_that_lacks_the_version() -> None:
    pom = POM.replace("<version>1.0</version> <!--", "<version>${web.version}</version> <!--")
    engine, _ = _engine({"pom.xml": pom}, CENTRAL)
    engine.upgrade(_id("g:web", "1.0"), "2.0")
    # There is no text 2.0, so only web's own entry changes.
    assert _versions(engine.finish())["g:text"] == "1.0"
    assert [e.place for e in engine.edits] == ["dependencies"]


def test_transitive_upgrade_uses_dependency_management() -> None:
    files = {"pom.xml": POM}
    engine, before = _engine(files, CENTRAL)
    engine.upgrade(_id("g:deep", "1.0"), "2.0")
    engine.upgrade(_id("g:deep", "2.0"), "1.5")  # builds on the first edit
    after = engine.finish()
    assert _versions(after)["g:deep"] == "1.5"
    built, _ = _patched(engine, files)
    assert built.diff.count("+                <version>1.5</version>") == 1 and not built.manual

    engine, before = _engine(files, CENTRAL)
    engine.upgrade(_id("g:deep", "1.0"), "2.0")
    warned = {(c.required_by, c.spec) for c in review(before, engine.finish()) if c.spec}
    assert warned == {("g:web@1.0", "1.0"), ("g:text@1.0", "1.0")}


def test_modules_are_changed_through_their_parent() -> None:
    files = {
        "pom.xml": _pom("s:parent:1", managed=_dep("g:web:1.0")),
        "a/pom.xml": _pom("s:a:1", _dep("g:web"), parent="s:parent:1"),
        "b/pom.xml": _pom("s:b:1", _dep("g:web"), _dep("s:a:1"), parent="s:parent:1"),
        "c/pom.xml": _pom("s:c:1", _dep("g:web:1.0")),  # does not use the parent
    }
    engine, _ = _engine(files, CENTRAL)
    engine.upgrade(_id("g:web", "1.0"), "2.0")
    graph = engine.finish()
    assert _versions(graph) == {"g:web": "2.0", "g:deep": "1.5"}
    assert [(e.lockfile, e.place) for e in engine.edits] == [
        ("pom.xml", "managed"),
        ("c/pom.xml", "dependencies"),
    ]
    assert _patched(engine, files)[0].commands == ["mvn verify"]
    assert graph.nodes[_id("g:web", "2.0")].sources == {"a/pom.xml", "b/pom.xml", "c/pom.xml"}


def test_version_from_an_outside_parent_is_overruled() -> None:
    central = CENTRAL | {"boot:starter:3": _pom("boot:starter:3", managed=_dep("g:web:1.0"))}
    files = {"pom.xml": _pom("s:s:1", _dep("g:web"), parent="boot:starter:3")}
    engine, _ = _engine(files, central)
    engine.upgrade(_id("g:web", "1.0"), "2.0")
    assert _versions(engine.finish())["g:web"] == "2.0"
    assert engine.edits[0].action == "override"


def test_remove_and_replace() -> None:
    files = {"pom.xml": POM}
    engine, _ = _engine(files, CENTRAL)
    engine.remove(_id("g:web", "1.0"))
    assert _versions(engine.finish()) == {"g:text": "1.0", "g:deep": "1.0"}
    assert engine.conflicts == []

    engine, _ = _engine(files, CENTRAL)
    engine.remove(_id("g:deep", "1.0"))  # needed by both, so excluded from both
    assert "g:deep" not in _versions(engine.finish())
    assert {(e.action, e.entry) for e in engine.edits} == {
        ("exclude", "g:web"),
        ("exclude", "g:text"),
    }
    assert {c.required_by for c in engine.conflicts} == {"g:web@1.0", "g:text@1.0"}
    assert all("may stop working" in c.message for c in engine.conflicts)
    assert _patched(engine, files)[0].manual == []

    direct = {"pom.xml": _pom("s:s:1", _dep("g:text:1.0"), _dep("g:deep:2.0"))}
    engine, _ = _engine(direct, CENTRAL)
    engine.remove(_id("g:deep", "2.0"))
    assert _versions(engine.finish()) == {"g:text": "1.0", "g:deep": "1.0"}
    assert ["Still installed" in c.message for c in engine.conflicts] == [True]

    engine, _ = _engine(files, CENTRAL)
    engine.replace(_id("g:text", "1.0"), "h:other", "7")
    assert _versions(engine.finish())["h:other"] == "7"
    with pytest.raises(InvalidChange, match="not a direct"):
        engine.replace(_id("g:deep", "1.0"), "h:other", "7")


def test_fixes_move_the_parent_and_keep_groups_together() -> None:
    central = _central(
        ("j:core:2.1",), ("j:bind:2.1", "j:core:2.1"), ("j:core:2.2",), ("j:bind:2.2",),
        ("j:core:2.3",), ("j:bind:2.3", "j:core:2.1"), ("j:bind:3.0",), ("j:core:3.0",),
        ("f:web:5.0",),
        ("f:web:5.1",), ("f:web:6.0",),
    ) | {
        f"boot:starter:{v}": _pom(f"boot:starter:{v}", managed=_dep(f"f:web:{web}"))
        for v, web in {"2.0": "5.0", "2.9": "5.1", "3.0": "6.0"}.items()
    }  # fmt: skip

    class Listed(_Listed):
        def listing(self, _eco: str, name: str) -> Listing:
            found = [k.rpartition(":")[2] for k in self.central if k.startswith(f"{name}:")]
            return Listing(sorted(found), max(found))

        def warm(self, *_: object) -> None:
            pass

    files = {"pom.xml": _pom("s:s:1", _dep("f:web"), _dep("j:bind:2.1"), parent="boot:starter:2.0")}
    engine, _ = _engine(files, central)
    engine.registry = Listed(central)  # type: ignore[assignment]
    assert engine.update_parents({_id("j:bind", "2.1")}) == []  # the parent does not set it
    (moved,) = engine.update_parents({_id("f:web", "5.0")})
    assert (moved["to"], moved["how"]) == ("2.9", "parent")
    assert _versions(engine.finish())["f:web"] == "5.1"

    # bind is clean from 2.2 on, core only from 2.3 on: both go to 2.3.
    def affected(version: str, name: str = "j:bind") -> bool:
        return version < {"j:bind": "2.2", "j:core": "2.3"}[name]

    assert engine.fix(_id("j:bind", "2.1"), affected)["to"] == "2.3"
    assert _versions(engine.finish()) == {"f:web": "5.1", "j:bind": "2.3", "j:core": "2.3"}

    # The project does not choose web's version, so 6.0 is not forced on it.
    refused = engine.fix(_id("f:web", "5.1"), lambda v, *_: v < "6")
    assert refused["to"] is None and "new major version (6.0" in refused["reason"]
    built, _ = _patched(engine, files)
    assert "+" in built.diff and not built.manual and built.diff.count("<version>2.9<") == 1


def test_a_project_that_resolves_differently_now_is_refused() -> None:
    files = {"pom.xml": POM}
    engine, _ = _engine(files, CENTRAL)
    engine.open_java = lambda: _java(files, CENTRAL | _central(("g:text:1.0", "h:other:7")))
    with pytest.raises(InvalidChange, match="scan the repository again"):
        engine.upgrade(_id("g:web", "1.0"), "2.0")


def test_java_simulation_end_to_end(
    client: TestClient,
    fake_osv: FakeOsv,
    fake_packages: FakePackages,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from supplyguard.api.routes import simulations
    from supplyguard.scanning import analysis, dispatch
    from supplyguard.simulation import service

    monkeypatch.setattr(simulations, "get_registry", analysis.open_registry)
    monkeypatch.setattr(
        dispatch,
        "enqueue_simulation",
        lambda i: service.run_simulation(i, analysis.open_registry()),
    )
    fake_packages.poms = _central(
        ("sim:web:1.0", "sim:guava:30.0-jre"),
        ("sim:guava:30.0-jre",),
        ("sim:guava:30.2-android",),
        ("sim:guava:30.2-jre",),
        ("sim:guava:33.0-jre",),
        ("sim:guava:34.0-rc1",),
        ("sim:locked:1.0",),
        ("sim:locked:1.1",),
    )
    fake_osv.add(_advisory("Maven", "sim:guava", "30.2-android"), ("sim:guava", "30.0-jre"))
    locked = _advisory("Maven", "sim:locked", "1.1") | {"id": "GHSA-locked"}
    fake_osv.add(locked, ("sim:locked", "1.0"))
    org = register(client)["memberships"][0]["organization"]["id"]
    files = {
        "p/pom.xml": _pom("s:s:1", _dep("sim:web:1.0")),
        "p/app/build.gradle": "implementation 'sim:locked:1.0'",
        "p/app/gradle.lockfile": "sim:locked:1.0=runtimeClasspath\n",
    }
    scan = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("p.zip", build_zip(files), "application/zip")},
        data={"name": "java"},
    ).json()["scan"]["id"]
    url = f"/api/v1/orgs/{org}/scans/{scan}"
    items = client.get(f"{url}/dependencies").json()["items"]
    ids = {d["name"]: d["id"] for d in items}

    options = client.get(f"{url}/dependencies/{ids['sim:guava']}/options").json()
    assert options["latest"] == "33.0-jre" and options["versions"][0]["version"] == "34.0-rc1"
    options = client.get(f"{url}/dependencies/{ids['sim:locked']}/options").json()
    assert options["latest"] == "1.1"  # from a Gradle project beside it

    created = client.post(f"{url}/simulations", json={"changes": [{"type": "fix_severe"}]})
    out = client.get(f"/api/v1/orgs/{org}/simulations/{created.json()['id']}").json()
    assert out["status"] == "completed", out["error"]
    result = out["result"]
    fixes = {f["package"]: f for f in result["fixes"]}
    guava = fixes["sim:guava@30.0-jre"]
    assert (guava["to"], guava["how"]) == ("30.2-jre", "managed")  # not the Android build
    assert (fixes["sim:locked@1.0"]["to"], fixes["sim:locked@1.0"]["how"]) == ("1.1", "declared")
    assert result["findings"]["fixed"]["total"] == 2
    assert result["findings"]["remaining"]["total"] == 0
    assert result["after"]["raw_points"] < result["before"]["raw_points"]
    built = client.get(f"/api/v1/orgs/{org}/simulations/{out['id']}/patch").json()
    assert (
        built["files"] == ["app/build.gradle", "pom.xml"]
        and "30.2-jre" in built["diff"]
        and not built["manual"]
    )
