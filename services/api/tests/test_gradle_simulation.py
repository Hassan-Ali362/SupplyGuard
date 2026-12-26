"""What-if changes to Gradle projects: reading and editing build files, and Gradle's rules."""

import pytest
from fastapi.testclient import TestClient

from supplyguard.deps.graph import ScanGraph
from supplyguard.simulation import patch, ranges
from supplyguard.simulation.engine import Engine, InvalidChange
from supplyguard.simulation.gradle import GradleProject
from supplyguard.simulation.gradlefiles import Build, CannotEdit, edit_gradle
from supplyguard.simulation.registry import Listing, PackageNotFound, Release
from tests.conftest import FakeOsv, FakePackages, register
from tests.test_java_simulation import _central
from tests.test_more_ecosystems import _advisory, _dep, _pom
from tests.zipfactory import build_zip

LOCK = "gradle.lockfile"
MARK = "<!-- do_not_remove: published-with-gradle-metadata -->"
CENTRAL = _central(
    ("g:web:1.0", "g:text:1.0", "g:only:1.0"),
    ("g:web:1.1", "g:text:1.5"),
    ("g:web:2.0", "g:text:2.0", "g:new:1.0"),
    ("g:text:1.0",), ("g:text:1.5",), ("g:text:2.0",), ("g:only:1.0",), ("g:new:1.0",),
    ("g:other:1.0", "g:text:1.0"), ("g:other:1.1", "g:text:1.0"),
    ("h:swap:7",),
)  # fmt: skip


class _Fake:
    def __init__(self, central: dict[str, str]) -> None:
        self.central = central

    def listing(self, _eco: str, name: str) -> Listing:
        found = [k.rpartition(":")[2] for k in self.central if k.startswith(f"{name}:")]
        if not found:
            raise PackageNotFound(name)
        found.sort(key=lambda v: ranges.order_key("maven", v))
        return Listing(found, found[-1])

    def release(self, _eco: str, name: str, version: str) -> Release:
        if f"{name}:{version}" not in self.central:
            raise PackageNotFound(name)
        return Release(name, version)

    def warm(self, *_: object) -> None:
        pass


def _engine(files: dict[str, str], central: dict = CENTRAL, modules: dict | None = None) -> Engine:
    def fetch(*at: str) -> str:
        if ":".join(at) not in central:
            raise PackageNotFound(":".join(at))
        return central[":".join(at)]

    def module(*at: str) -> dict:
        return (modules or {})[":".join(at)]

    locks = [p for p in files if p.endswith(LOCK)]
    registry = _Fake(central)

    def opened() -> GradleProject:
        return GradleProject(dict(files), locks, registry, fetch, module)  # type: ignore[arg-type]

    graph = opened().merged()
    graph.recompute()
    return Engine(graph, registry, dict.fromkeys(locks, "gradle"), open_gradle=opened)  # type: ignore[arg-type]


def _id(name: str, version: str) -> tuple:
    return (name, version, False, False, "maven")


def _installed(graph: ScanGraph) -> set[str]:
    return {n.label for n in graph.nodes.values() if not n.is_root}


def _patch(engine: Engine, files: dict[str, str]) -> patch.Patch:
    readable = {p: t for p, t in files.items() if patch.wanted(p)}
    return patch.build([e.as_dict() for e in engine.edits], readable, engine.tools)


def _lines(diff: str) -> list[str]:
    return [x for x in diff.splitlines() if x[:1] in "+-" and x[:3] not in ("+++", "---")]


def _lock(**confs: str) -> str:
    used: dict[str, list[str]] = {}
    for conf, packages in confs.items():
        for package in packages.split():
            used.setdefault(package, []).append(conf)
    return "".join(f"{p}={','.join(c)}\n" for p, c in sorted(used.items())) + "empty=\n"


MAIN = "g:web:1.0 g:text:1.0 g:only:1.0"
APP = {
    "build.gradle": "dependencies {\n    implementation 'g:web:1.0' // keep\n}\n",
    LOCK: _lock(compileClasspath=MAIN, runtimeClasspath=MAIN, testRuntimeClasspath=MAIN),
}


# -- Gradle's rules --------------------------------------------------------------------


def test_upgrade_raises_adds_and_drops() -> None:
    engine = _engine(APP)
    engine.upgrade(_id("g:web", "1.0"), "2.0")
    assert _installed(engine.finish()) == {"g:web@2.0", "g:text@2.0", "g:new@1.0"}
    out = _patch(engine, APP)
    assert _lines(out.diff) == [
        "-    implementation 'g:web:1.0' // keep", "+    implementation 'g:web:2.0' // keep"
    ]  # fmt: skip
    assert out.commands == ["gradle dependencies --update-locks g:web"] and not out.manual


def test_a_package_named_nowhere_gets_a_constraint() -> None:
    engine = _engine(APP)
    engine.upgrade(_id("g:text", "1.0"), "2.0")
    assert _installed(engine.finish()) == {"g:web@1.0", "g:text@2.0", "g:only@1.0"}
    assert [c.message for c in engine.conflicts] == [
        "Was built with 1.0, so 2.0 may not work with it"
    ]
    out = _patch(engine, APP)
    assert _lines(out.diff) == [
        "+", "+dependencies {", "+    constraints {", '+        implementation("g:text:2.0")',
        "+    }", "+}",
    ]  # fmt: skip


def test_each_configuration_has_its_own_versions() -> None:
    files = {
        "build.gradle.kts": 'dependencies {\n    testImplementation("g:other:1.0")\n}\n',
        LOCK: _lock(
            runtimeClasspath="g:text:1.5",
            testRuntimeClasspath="g:other:1.0 g:text:1.5",
            annotationProcessor="g:text:1.0",
            checkstyle="g:text:1.0",
        ),
    }
    engine = _engine(files)
    engine.upgrade(_id("g:text", "1.0"), "2.0")
    assert _installed(engine.finish()) == {"g:other@1.0", "g:text@1.5", "g:text@2.0"}
    diff = _patch(engine, files).diff
    assert (
        '+        annotationProcessor("g:text:2.0")\n+        add("checkstyle", "g:text:2.0")'
        in diff
    )
    engine.upgrade(_id("g:text", "1.5"), "2.0")
    assert _installed(engine.finish()) == {"g:other@1.0", "g:text@2.0"}
    assert _patch(engine, files).diff.count("constraints {") == 1  # added to the same block

    engine = _engine(files)
    engine.upgrade(_id("g:other", "1.0"), "1.1")
    assert "g:text@1.5" in _installed(engine.finish())  # asks for 1.0, but never lowers it


def test_a_shared_version_moves_all_that_use_it() -> None:
    files = {
        "settings.gradle": "include ':app', ':lib'",
        "gradle.properties": "# versions\nwebVersion=1.0\n",
        "app/build.gradle": (
            "dependencies {\n  implementation \"g:web:$webVersion\"\n"
            "  implementation \"g:other:${webVersion}\"\n  implementation project(':lib')\n}\n"
        ),
        "app/" + LOCK: _lock(runtimeClasspath=f"{MAIN} g:other:1.0"),
        "lib/build.gradle": "dependencies { api 'g:text:1.0' }",
        "lib/" + LOCK: _lock(runtimeClasspath="g:text:1.0"),
    }  # fmt: skip
    engine = _engine(files)
    engine.upgrade(_id("g:web", "1.0"), "1.1")
    # Only app has web, so text goes up there and not in lib.
    assert _installed(engine.finish()) == {
        "g:web@1.1", "g:other@1.1", "g:text@1.0", "g:text@1.5"
    }  # fmt: skip
    assert _lines(_patch(engine, files).diff) == ["-webVersion=1.0", "+webVersion=1.1"]

    # There is no 2.0 of the other package, so the shared version stays.
    engine = _engine(files)
    engine.upgrade(_id("g:web", "1.0"), "2.0")
    assert {"g:web@2.0", "g:other@1.0"} <= _installed(engine.finish())
    assert '+        implementation("g:web:2.0")' in _patch(engine, files).diff

    # What lib passes on reaches app without an edit there.
    engine = _engine(files)
    engine.upgrade(_id("g:text", "1.0"), "2.0")
    assert "g:text@1.0" not in _installed(engine.finish())
    out = _patch(engine, files)
    assert out.files == ["lib/build.gradle"]
    assert sorted(out.commands) == [
        "gradle dependencies --update-locks g:text  # in app",
        "gradle dependencies --update-locks g:text  # in lib",
    ]


def test_ranges_and_strict_versions() -> None:
    def build(text: str) -> dict[str, str]:
        line = (
            f"dependencies {{\n  implementation 'g:web:1.0'\n  implementation 'g:text:{text}'\n}}\n"
        )
        return {"build.gradle": line, LOCK: _lock(runtimeClasspath=MAIN)}

    engine = _engine(build("[1.0, 2.0)"))
    done = engine.fix(_id("g:text", "1.0"), lambda v, *_: v == "1.0")
    assert (done["to"], done["how"]) == ("1.5", "within_ranges")
    assert _patch(engine, build("[1.0, 2.0)")).diff == ""

    # The range leads to an affected version, so the version is written instead.
    engine = _engine(build("[1.0, 2.0]"))
    done = engine.fix(_id("g:text", "1.0"), lambda v, *_: v != "1.5")
    assert (done["to"], done["how"]) == ("1.5", "declared")
    assert "+  implementation 'g:text:1.5'" in _patch(engine, build("[1.0, 2.0]")).diff

    engine = _engine(build("1.0!!"))
    refused = engine.fix(_id("g:web", "1.0"), lambda v, *_: v != "2.0")
    assert refused["to"] is None and "Gradle will stop" in refused["reason"]
    assert "g:web@1.0" in _installed(engine.finish()) and engine.edits == []
    engine.upgrade(_id("g:text", "1.0"), "2.0")
    assert "+  implementation 'g:text:2.0!!'" in _patch(engine, build("1.0!!")).diff


def test_going_back_only_works_where_nothing_needs_more() -> None:
    files = {
        "build.gradle": "dependencies { implementation 'g:text:2.0' }",
        LOCK: _lock(runtimeClasspath="g:text:2.0"),
    }
    engine = _engine(files)
    engine.upgrade(_id("g:text", "2.0"), "1.5")
    assert _installed(engine.finish()) == {"g:text@1.5"}
    files = {
        "build.gradle": "dependencies { implementation 'g:web:1.1' }",
        LOCK: _lock(runtimeClasspath="g:web:1.1 g:text:1.5"),
    }
    with pytest.raises(InvalidChange, match="cannot go back"):
        _engine(files).upgrade(_id("g:text", "1.5"), "1.0")


def test_springs_plugin_decides_versions_itself() -> None:
    files = APP | {
        "build.gradle": "plugins { id 'io.spring.dependency-management' version '1.1.7' }\n"
        "dependencies {\n    implementation 'g:web'\n}\n"
    }
    engine = _engine(files)
    engine.upgrade(_id("g:web", "1.0"), "2.0")
    assert _installed(engine.finish()) == {"g:web@2.0", "g:text@2.0", "g:new@1.0"}
    added = [x for x in _lines(_patch(engine, files).diff) if "g:" in x]
    assert added == ['+        dependency("g:web:2.0")', '+        dependency("g:text:2.0")']


def test_gradles_own_metadata() -> None:
    central = CENTRAL | {
        f"k:multi:{v}": _pom(f"k:multi:{v}").replace("<project", f"{MARK}<project", 1)
        for v in ("1.0", "2.0")
    } | {
        f"k:multi-jvm:{v}": _pom(f"k:multi-jvm:{v}", _dep(f"g:text:{v}")) for v in ("1.0", "2.0")
    }  # fmt: skip

    def variant(usage: str, version: str, platform: str = "jvm") -> dict:
        return {
            "attributes": {
                "org.gradle.usage": usage,
                "org.jetbrains.kotlin.platform.type": platform,
            },
            "available-at": {"group": "k", "module": f"multi-{platform}", "version": version},
        }

    modules = {
        f"k:multi:{v}": {
            "variants": [variant("kotlin-runtime", v, "js"), variant("java-runtime", v)]
        }
        for v in ("1.0", "2.0")
    }
    files = {
        "build.gradle.kts": 'dependencies {\n  implementation("k:multi:1.0")\n}\n',
        LOCK: _lock(runtimeClasspath="k:multi:1.0 k:multi-jvm:1.0 g:text:1.0"),
    }
    engine = _engine(files, central, modules)
    engine.upgrade(_id("k:multi", "1.0"), "2.0")
    assert _installed(engine.finish()) == {"k:multi@2.0", "k:multi-jvm@2.0", "g:text@2.0"}


def test_remove_and_replace() -> None:
    engine = _engine(APP)
    engine.remove(_id("g:web", "1.0"))
    assert _installed(engine.finish()) == set()
    out = _patch(engine, APP)
    assert _lines(out.diff) == ["-    implementation 'g:web:1.0' // keep"]
    assert out.commands == ["gradle dependencies --write-locks"]

    engine = _engine(APP)
    engine.remove(_id("g:text", "1.0"))
    assert _installed(engine.finish()) == {"g:web@1.0", "g:only@1.0"}
    assert ["may stop working" in c.message for c in engine.conflicts] == [True]
    assert '+    exclude group: "g", module: "text"' in _patch(engine, APP).diff

    engine = _engine(APP)
    engine.replace(_id("g:web", "1.0"), "h:swap", "7")
    assert _installed(engine.finish()) == {"h:swap@7"}
    assert "+    implementation 'h:swap:7' // keep" in _patch(engine, APP).diff
    with pytest.raises(InvalidChange, match="No build file names"):
        _engine(APP).replace(_id("g:text", "1.0"), "h:swap", "7")


def test_unknown_needs_keep_packages() -> None:
    files = APP | {LOCK: _lock(runtimeClasspath=f"{MAIN} private:lib:3")}
    engine = _engine(files)
    engine.upgrade(_id("g:web", "1.0"), "2.0")
    assert "g:only@1.0" in _installed(engine.finish())
    assert any("private:lib" in text and "kept" in text for text in engine.uncertain)


def test_a_lockfile_that_reads_differently_is_refused() -> None:
    engine = _engine(APP)
    other = _engine(APP | {LOCK: _lock(runtimeClasspath="g:text:1.0")})
    engine.open_gradle = other.open_gradle
    with pytest.raises(InvalidChange, match="scan the repository again"):
        engine.upgrade(_id("g:web", "1.0"), "2.0")


# -- Build files -----------------------------------------------------------------------


def test_ways_to_write_a_version() -> None:
    files = {
        "settings.gradle": "",
        LOCK: "empty=\n",
        "gradle/libs.versions.toml": (
            '[versions]\n# a = "0"\na = "1.0"\nb = { strictly = "2.0" }\n[libraries]\n'
            'lib-one = { module = "t:one", version.ref = "a" }\n'
            'two = { group = "t", name = "two", version.ref = "b" }\n'
            'three = "t:three:3.0"\nfour = { module = "t:four", version = "4.0" }\n'
            'five = { module = "t:five" }\n'
        ),
        "versions.gradle": "ext.versions = [ six: '6.0', twice: '1' ]\next.twice = '2'\n",
        "build.gradle": (
            "buildscript { dependencies { classpath 'c:c:1' } }\n"
            "def seven = \"7.0\"\n// implementation 'x:comment:1'\n/* 'x:comment:2' */\n"
            "dependencies {\n  implementation libs.lib.one\n  api(libs.two)\n"
            "  implementation \"t:six:${versions.six}\"\n  compileOnly 't:seven:' + seven\n"
            "  runtimeOnly group: 't', name: 'eight', version: '8.0'\n"
            "  implementation \"t:nine:$twice\"\n  testImplementation 't:ten:10:tests@jar'\n"
            "  implementation platform('t:bom:11')\n}\n"
        ),
    }  # fmt: skip
    build = Build(files, LOCK)
    found = {e.name: (e.spec, e.strict, e.at[0]) for e in build.entries}
    toml, own = "gradle/libs.versions.toml", "build.gradle"
    assert found == {
        "t:one": ("1.0", False, toml), "t:two": ("2.0", True, toml),
        "t:three": ("3.0", False, toml), "t:four": ("4.0", False, toml),
        "t:six": ("6.0", False, "versions.gradle"), "t:seven": ("7.0", False, own),
        "t:eight": ("8.0", False, own), "t:ten": ("10", False, own), "t:bom": ("11", False, own),
    }  # fmt: skip
    assert {n: [u.bucket for u in build.usages(n)] for n in ("t:one", "t:two", "t:bom")} == {
        "t:one": ["implementation"], "t:two": ["api"], "t:bom": ["implementation"]
    }  # fmt: skip
    for entry in build.entries:
        change = {
            "action": "set", "lockfile": LOCK, "name": entry.name, "place": entry.at[0],
            "old_spec": entry.spec, "version": "99",
        }  # fmt: skip
        done = files | edit_gradle(files, change)
        now = {e.name: e.spec for e in Build(done, LOCK).entries}
        assert now == {e.name: e.spec for e in build.entries} | {entry.name: "99"}


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_appended_blocks(newline: str) -> None:
    text = "dependencies {\n    implementation 'g:web:1.0'\n}".replace("\n", newline)
    files = {"build.gradle": text, LOCK: "empty=\n"}
    change = {"action": "override", "lockfile": LOCK, "version": "2", "entry": "implementation"}
    files |= edit_gradle(files, change | {"name": "a:a"})
    files |= edit_gradle(files, change | {"name": "b:b", "entry": "integrationImplementation"})
    assert files["build.gradle"] == text + newline.join(
        ["", "", "dependencies {", "    constraints {", '        implementation("a:a:2")',
         '        add("integrationImplementation", "b:b:2")', "    }", "}", ""]
    )  # fmt: skip


def test_statements_over_several_lines_are_left_alone() -> None:
    text = "dependencies {\n  implementation('g:web:1.0') {\n    transitive = false\n  }\n}\n"
    with pytest.raises(CannotEdit):
        edit_gradle(
            {"build.gradle": text, LOCK: ""},
            {"action": "remove", "lockfile": LOCK, "name": "g:web"},
        )


# -- Through the API -------------------------------------------------------------------


def test_gradle_and_maven_in_one_repository(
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
        dispatch, "enqueue_simulation",
        lambda i: service.run_simulation(i, analysis.open_registry()),
    )  # fmt: skip
    fake_packages.poms = CENTRAL
    fake_osv.add(_advisory("Maven", "g:text", "1.5"), ("g:text", "1.0"))
    org = register(client)["memberships"][0]["organization"]["id"]
    files = {f"p/app/{path}": text for path, text in APP.items()} | {
        "p/pom.xml": _pom("s:s:1", _dep("g:other:1.0"))
    }
    scan = client.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("p.zip", build_zip(files), "application/zip")},
        data={"name": "java"},
    ).json()["scan"]["id"]
    url = f"/api/v1/orgs/{org}/scans/{scan}"
    created = client.post(f"{url}/simulations", json={"changes": [{"type": "fix_severe"}]})
    out = client.get(f"/api/v1/orgs/{org}/simulations/{created.json()['id']}").json()
    assert out["status"] == "completed", out["error"]
    result = out["result"]
    assert [(f["to"], f["how"]) for f in result["fixes"]] == [("1.5", "constraint")]
    assert (
        result["findings"]["fixed"]["total"] == 1 and not result["findings"]["remaining"]["total"]
    )
    built = client.get(f"/api/v1/orgs/{org}/simulations/{out['id']}/patch").json()
    assert built["files"] == ["app/build.gradle", "pom.xml"] and not built["manual"]
    assert "gradle dependencies --update-locks g:text  # in app" in built["commands"]
