"""Java, .NET, PHP, Ruby, Dart, Elixir and Swift, and the Yarn 2+ and Bun lockfiles."""

import itertools
import json

import pytest
from fastapi.testclient import TestClient

from supplyguard.deps.bun import parse_bun_lock
from supplyguard.deps.bundler import development_gems, parse_gemfile_lock
from supplyguard.deps.composer import parse_composer_lock
from supplyguard.deps.graph import merge
from supplyguard.deps.maven import MavenResolver, parse_gradle_lock
from supplyguard.deps.model import LockfileError
from supplyguard.deps.nuget import parse_packages_config, parse_packages_lock, parse_project
from supplyguard.deps.others import (
    parse_mix_lock,
    parse_package_resolved,
    parse_pubspec_lock,
    swift_name,
)
from supplyguard.deps.yarnberry import parse_yarn_berry_lock
from supplyguard.intel import advisories, semver
from supplyguard.simulation.registry import PackageNotFound, RegistryUnavailable
from tests.conftest import FakeOsv, FakePackages
from tests.test_python_deps import _scan


def _nodes(graph):  # noqa: ANN001, ANN202
    return {n.name: n for n in merge([graph]).nodes.values() if not n.is_root}


def _path(graph, name: str) -> list[str]:  # noqa: ANN001
    sg = merge([graph])
    node = next(n for n in sg.nodes.values() if n.name == name)
    return [sg.nodes[i].name for i in sg.path_info(node.ident).shortest]


# -- Version order -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ecosystem", "ascending"),
    [
        (
            "Maven",
            "1-alpha-1 1-beta-1 1-milestone-1 1-rc1 1-SNAPSHOT 1 1-sp1 1-abc 1-1 1.1 2.0.0.RC1 "
            "2.0.0.RELEASE 2.0.1 2.9.10 2.9.10.8 2.10.0",
        ),
        ("NuGet", "1.0.0-alpha 1.0.0-alpha.1 1.0.0-beta.2 1.0.0-beta.11 1.0 1.0.0.1 1.0.1 1.10"),
        (
            "Packagist",
            "1.0.0-dev 1.0.0-alpha1 v1.0.0-beta2 1.0.0-RC1 1.0.0-RC2 1.0 1.0.0-p1 1.0.1 1.10",
        ),
        ("RubyGems", "1.0.a 1.0.b1 1.0.rc1 1.0.rc2 1.0 1.0.0.1 1.0.1 1.9.3 1.10"),
    ],
)
def test_version_order(ecosystem: str, ascending: str) -> None:
    scheme = semver.scheme_for(ecosystem)
    versions = [scheme.parse(v) for v in ascending.split()]
    assert None not in versions
    assert all(scheme.zero < v for v in versions)
    for older, newer in itertools.combinations(versions, 2):
        assert older < newer and not newer < older and older != newer


@pytest.mark.parametrize(
    ("ecosystem", "a", "b"),
    [
        ("Maven", "1", "1.0.0"),
        ("Maven", "1.0.0.RELEASE", "1.0.0.Final"),
        ("Maven", "1.0-cr2", "1.0-RC2"),
        ("Maven", "1.0a1", "1.0-alpha-1"),
        ("NuGet", "1.0", "1.0.0.0"),
        ("NuGet", "1.0.0-Beta", "1.0.0-beta+build.5"),
        ("Packagist", "v5.4.0", "5.4"),
        ("RubyGems", "1.0", "1"),
        ("RubyGems", "1.0.0.rc1", "1.rc1"),
    ],
)
def test_versions_that_are_equal(ecosystem: str, a: str, b: str) -> None:
    parse = semver.scheme_for(ecosystem).parse
    assert parse(a) == parse(b)


@pytest.mark.parametrize(
    ("ecosystem", "text"),
    [
        ("Maven", "${spring.version}"),
        ("Maven", "[1.0,2.0)"),
        ("Maven", "LATEST"),
        ("NuGet", "1.*"),
        ("NuGet", "[1.0, 2.0)"),
        ("Packagist", "dev-main"),
        ("Packagist", "2.x-dev"),
        ("RubyGems", "~> 1.0"),
        ("Maven", "9" * 500),
    ],
)
def test_versions_that_are_not_guessed(ecosystem: str, text: str) -> None:
    assert semver.scheme_for(ecosystem).parse(text) is None


def test_names_that_ignore_case() -> None:
    record = {
        "affected": [
            {
                "package": {"ecosystem": "NuGet", "name": "Newtonsoft.Json"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "13.0.1"}]}
                ],
            },
            {"ranges": []},  # some records have an entry without a package
        ]
    }
    match = advisories.match(record, "NuGet", "newtonsoft.json", "12.0.3")
    assert match.confirmed and match.fixed == ["13.0.1"]
    assert advisories.match(record, "NuGet", "Newtonsoft.Json", "13.0.1").confirmed is False
    assert advisories.match(record, "npm", "Newtonsoft.Json", "12.0.3").confirmed is False


# -- Maven -------------------------------------------------------------------------------


def _dep(coordinates: str, extra: str = "") -> str:
    group, artifact, *version = coordinates.split(":")
    v = f"<version>{version[0]}</version>" if version else ""
    return (
        f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>{v}{extra}"
        "</dependency>"
    )


def _pom(coordinates: str, *deps: str, parent: str = "", head: str = "", managed: str = "") -> str:
    group, artifact, version = coordinates.split(":")
    if parent:
        g, a, v = parent.split(":")
        parent = (
            f"<parent><groupId>{g}</groupId><artifactId>{a}</artifactId>"
            f"<version>{v}</version></parent>"
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<project xmlns="http://maven.apache.org/POM/4.0.0">{parent}<groupId>{group}</groupId>'
        f"<artifactId>{artifact}</artifactId><version>{version}</version>{head}"
        f"<dependencyManagement><dependencies>{managed}</dependencies></dependencyManagement>"
        f"<dependencies>{''.join(deps)}</dependencies></project>"
    )


def _resolve(files: dict[str, str], central: dict[str, str], path: str = "pom.xml"):  # noqa: ANN202
    def fetch(group: str, artifact: str, version: str) -> str:
        if (key := f"{group}:{artifact}:{version}") not in central:
            raise PackageNotFound(key)
        return central[key]

    return MavenResolver(files, files.get, fetch).resolve(files[path], path)


def test_maven_nearest_version_wins_and_scopes_apply() -> None:
    root = _pom(
        "com.shop:shop:1",
        _dep("g:a:1"),
        _dep("g:b:1", "<exclusions><exclusion><groupId>g</groupId><artifactId>gone</artifactId>"
             "</exclusion></exclusions>"),
        _dep("g:junit:4", "<scope>test</scope>"),
        _dep("g:${name}:[1.5]"),
        _dep("g:ranged:[1,2)"),
        head="<properties><name>exact</name></properties>",
    )  # fmt: skip
    central = {
        "g:a:1": _pom("g:a:1", _dep("g:deep:1")),
        "g:deep:1": _pom("g:deep:1", _dep("g:log:1.0")),
        "g:b:1": _pom(
            "g:b:1",
            _dep("g:log:2.0"),
            _dep("g:gone:1"),
            _dep("g:opt:1", "<optional>true</optional>"),
            _dep("g:t:1", "<scope>test</scope>"),
        ),
        "g:log:2.0": _pom("g:log:2.0"),
        "g:junit:4": _pom("g:junit:4", _dep("g:hamcrest:1")),
        "g:hamcrest:1": _pom("g:hamcrest:1"),
        "g:exact:1.5": _pom("g:exact:1.5"),
    }
    graph = _resolve({"pom.xml": root}, central)
    nodes = _nodes(graph)
    versions = {name.split(":")[1]: n.version for name, n in nodes.items()}
    # log 2.0 is one step closer than log 1.0; excluded, optional and test ones are left out.
    assert versions == {
        "a": "1", "b": "1", "deep": "1", "log": "2.0", "junit": "4", "hamcrest": "1",
        "exact": "1.5",
    }  # fmt: skip
    assert graph.unpinned == ["g:ranged:[1,2)"] and graph.incomplete is None
    assert nodes["g:hamcrest"].dev_only and not nodes["g:log"].dev_only
    assert nodes["g:a"].is_direct and not nodes["g:log"].is_direct
    assert nodes["g:log"].purl == "pkg:maven/g/log@2.0"


def test_maven_parents_and_imported_versions() -> None:
    files = {
        "pom.xml": _pom(
            "com.shop:parent:1",
            _dep("g:everywhere"),
            parent="boot:starter:3",
            managed=_dep("g:deep:9") + _dep("boot:bom:3", "<type>pom</type><scope>import</scope>"),
        ),
        "web/pom.xml": _pom(
            "com.shop:web:1", _dep("g:web"), _dep("com.shop:core:1"), parent="com.shop:parent:1"
        ),
        "core/pom.xml": _pom("com.shop:core:1", parent="com.shop:parent:1"),
    }
    central = {
        "boot:starter:3": _pom(
            "boot:starter:3",
            head="<properties><e.version>5</e.version></properties>",
            managed=_dep("g:everywhere:${e.version}"),
        ),
        "boot:bom:3": _pom("boot:bom:3", managed=_dep("g:web:7") + _dep("g:deep:1")),
        "g:everywhere:5": _pom("g:everywhere:5"),
        "g:web:7": _pom("g:web:7", _dep("g:deep:2")),
        "g:deep:9": _pom("g:deep:9"),
    }
    graph = _resolve(files, central, "web/pom.xml")
    nodes = _nodes(graph)
    assert {n: x.version for n, x in nodes.items() if not x.is_local} == {
        "g:everywhere": "5", "g:web": "7", "g:deep": "9",  # the project's rule beats both
    }  # fmt: skip
    assert nodes["com.shop:core"].is_local and nodes["com.shop:core"].first_party
    assert graph.incomplete is None and graph.unpinned == []


def test_maven_profiles_and_managed_exclusions() -> None:
    def profile(activation: str, dep: str) -> str:
        return (
            f"<profile><activation>{activation}</activation>"
            f"<dependencies>{_dep(dep)}</dependencies></profile>"
        )

    def exclude(artifact: str) -> str:
        return (
            f"<exclusions><exclusion><groupId>g</groupId><artifactId>{artifact}</artifactId>"
            "</exclusion></exclusions>"
        )

    profiles = [
        profile("<property><name>!off</name></property>", "p:unset:1"),
        profile("<property><name>on</name></property>", "p:set:1"),
        profile("<jdk>[9,)</jdk>", "p:newjava:1"),
        profile("<jdk>1.8</jdk>", "p:java8:1"),
        profile("<os><family>windows</family></os>", "p:windows:1"),
        profile("<activeByDefault>true</activeByDefault>", "p:default:1"),
    ]
    root = _pom(
        "s:s:1",
        _dep("g:own", exclude("x")),
        _dep("g:none"),
        head=f"<profiles>{''.join(profiles)}</profiles>",
        managed=_dep("g:own:1", exclude("y")) + _dep("g:none:1", exclude("y")),
    )
    both = _dep("g:x:1") + _dep("g:y:1")
    central = {
        "g:own:1": _pom("g:own:1", both),
        "g:none:1": _pom("g:none:1", _dep("g:z:1") + _dep("g:y:2")),
    }
    graph = _resolve({"pom.xml": root}, central)
    # "own" has exclusions of its own, so the managed one does not apply to it: y stays.
    # A profile that is on by default steps back once another one is active.
    assert set(_nodes(graph)) == {"g:own", "g:none", "g:y", "g:z", "p:unset", "p:newjava"}
    assert _nodes(graph)["g:y"].version == "1"
    assert any("off by default" in note for note in graph.notes)
    alone = root.replace("!off", "off").replace("[9,)", "[1,9)")
    assert "p:default" in _nodes(_resolve({"pom.xml": alone}, central))


def test_maven_gaps_are_reported() -> None:
    root = _pom("s:s:1", _dep("g:private:1"), _dep("g:noversion"), parent="corp:parent:1")
    graph = _resolve({"pom.xml": root}, {})
    assert "corp:parent:1" in (graph.incomplete or "") and "not found on Maven Central" in (
        graph.incomplete or ""
    )
    assert graph.unpinned == ["g:noversion"] and "g:private" in _nodes(graph)

    def down(*_: str) -> str:
        raise RegistryUnavailable("x")

    offline = MavenResolver(["pom.xml"], {"pom.xml": root}.get, down).resolve(root, "pom.xml")
    assert "could not be reached" in (offline.incomplete or "")


def test_published_poms_with_small_mistakes_are_read() -> None:
    odd = _pom("g:a:1", _dep("g:b:1")).replace(
        "</project>", "<x:note a='1'>&#233;</x:note></project>"
    )
    central = {"g:a:1": odd, "g:b:1": _pom("g:b:1")}
    graph = _resolve({"pom.xml": _pom("s:s:1", _dep("g:a:1"))}, central)
    assert set(_nodes(graph)) == {"g:a", "g:b"} and graph.incomplete is None


def test_maven_loops_end() -> None:
    files = {"pom.xml": _pom("a:a:1", _dep("g:x:1"), parent="a:b:1"),
             "b/pom.xml": _pom("a:b:1", parent="a:a:1")}  # fmt: skip
    central = {"g:x:1": _pom("g:x:1", _dep("g:y:1")), "g:y:1": _pom("g:y:1", _dep("g:x:1"))}
    assert set(_nodes(_resolve(files, central))) == {"g:x", "g:y"}


@pytest.mark.parametrize(
    "text",
    [
        "<project>",
        "<other/>",
        '<!DOCTYPE p [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><project>&b;</project>',
    ],
)
def test_pom_that_cannot_be_read(text: str) -> None:
    with pytest.raises(LockfileError):
        _resolve({"pom.xml": text}, {})


def test_gradle_lock() -> None:
    lock = (
        "# This is a Gradle generated file\n"
        "com.google.guava:guava:31.0-jre=compileClasspath,runtimeClasspath\n"
        "com.google.code.findbugs:jsr305:3.0.2=compileClasspath,testRuntimeClasspath\n"
        "junit:junit:4.13=testCompileClasspath,testRuntimeClasspath\n"
        "empty=annotationProcessor\n"
    )
    build = "dependencies { implementation 'com.google.guava:guava:31.0-jre' }"
    nodes = _nodes(parse_gradle_lock(lock, "app/gradle.lockfile", [build]))
    assert nodes["com.google.guava:guava"].is_direct
    assert not nodes["com.google.code.findbugs:jsr305"].is_direct
    assert not nodes["com.google.code.findbugs:jsr305"].dev_only
    assert nodes["junit:junit"].dev_only
    with pytest.raises(LockfileError):
        parse_gradle_lock("nonsense\n", "gradle.lockfile", [])


# -- .NET --------------------------------------------------------------------------------


def test_nuget_lock() -> None:
    lock = {
        "version": 1,
        "dependencies": {
            "net8.0": {
                "Serilog": {
                    "type": "Direct",
                    "requested": "[3.0.0, )",
                    "resolved": "3.0.0",
                    "contentHash": "abc=",
                    "dependencies": {"system.text.json": "6.0.0"},
                },
                "System.Text.Json": {"type": "Transitive", "resolved": "6.0.0"},
                "core": {"type": "Project", "dependencies": {"Dapper": "[2.0.0, )"}},
                "Dapper": {"type": "Transitive", "resolved": "2.0.0"},
            }
        },
    }
    graph = parse_packages_lock(json.dumps(lock), "packages.lock.json")
    nodes = _nodes(graph)
    assert nodes["Serilog"].is_direct and nodes["Serilog"].integrity == "sha512-abc="
    assert _path(graph, "System.Text.Json")[1:] == ["Serilog", "System.Text.Json"]
    assert nodes["core"].first_party and nodes["Dapper"].is_direct
    assert graph.unresolved == [] and graph.incomplete is None
    for bad in ("[]", "{", '{"version": 1}'):
        with pytest.raises(LockfileError):
            parse_packages_lock(bad, "packages.lock.json")


def test_nuget_project_files() -> None:
    files = {
        "Directory.Packages.props": "<Project><ItemGroup>"
        '<PackageVersion Include="Dapper" Version="$(DapperVersion)"/></ItemGroup></Project>',
        "Directory.Build.props": "<Project><PropertyGroup><DapperVersion>2.0.1</DapperVersion>"
        "</PropertyGroup></Project>",
    }
    project = """<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>
      <PackageReference Include="Newtonsoft.Json" Version="12.0.3" />
      <PackageReference Include="Dapper" />
      <PackageReference Include="StyleCop.Analyzers"><Version>1.1.118</Version>
        <PrivateAssets>all</PrivateAssets></PackageReference>
      <PackageReference Include="Exact" Version="[1.0.0]" />
      <PackageReference Include="Floating" Version="1.*" />
    </ItemGroup></Project>"""
    graph = parse_project(project, "src/App/App.csproj", files.get)
    nodes = _nodes(graph)
    assert {n: x.version for n, x in nodes.items()} == {
        "Newtonsoft.Json": "12.0.3", "Dapper": "2.0.1", "StyleCop.Analyzers": "1.1.118",
        "Exact": "1.0.0",
    }  # fmt: skip
    assert nodes["StyleCop.Analyzers"].dev_only and not nodes["Dapper"].dev_only
    assert graph.unpinned == ["Floating 1.*"] and "only direct" in (graph.incomplete or "")
    assert merge([graph]).roots[0].name == "App"
    # Nothing in a test project is shipped.
    test = project.replace("Floating", "Microsoft.NET.Test.Sdk").replace("1.*", "17.0.0")
    assert all(n.dev_only for n in _nodes(parse_project(test, "T.csproj", files.get)).values())
    assert parse_project("<Project/>", "Empty.csproj", files.get).incomplete is None


def test_nuget_packages_config() -> None:
    text = (
        '<packages><package id="jQuery" version="1.7.1" />'
        '<package id="Tool" version="1.0" developmentDependency="true" /></packages>'
    )
    nodes = _nodes(parse_packages_config(text, "packages.config"))
    assert not nodes["jQuery"].is_direct and nodes["Tool"].dev_only


# -- PHP ---------------------------------------------------------------------------------

PUBLIC = "https://packagist.org/downloads/"
COMPOSER_LOCK = {
    "packages": [
        {
            "name": "laravel/framework",
            "version": "v8.20.0",
            "require": {"php": "^7.3", "ext-json": "*", "guzzlehttp/psr7": "^1.0"},
            "replace": {"illuminate/support": "self.version"},
            "notification-url": PUBLIC,
            "license": ["MIT"],
        },
        {"name": "guzzlehttp/psr7", "version": "1.8.3", "notification-url": PUBLIC},
        {
            "name": "acme/helpers",
            "version": "1.0.0",
            "require": {"illuminate/support": "^8", "missing/one": "^1"},
        },
        {"name": "acme/branch", "version": "dev-main", "notification-url": PUBLIC},
    ],
    "packages-dev": [{"name": "phpunit/phpunit", "version": "9.5.0", "notification-url": PUBLIC}],
}
COMPOSER_JSON = {
    "name": "acme/shop",
    "require": {"php": "^8", "Laravel/Framework": "^8", "acme/helpers": "^1", "acme/branch": "*"},
    "require-dev": {"phpunit/phpunit": "^9"},
}


def test_composer_lock() -> None:
    graph = parse_composer_lock(json.dumps(COMPOSER_LOCK), "composer.lock", COMPOSER_JSON)
    nodes = _nodes(graph)
    assert nodes["laravel/framework"].is_direct and nodes["laravel/framework"].license == "MIT"
    assert nodes["laravel/framework"].purl == "pkg:composer/laravel/framework@v8.20.0"
    assert not nodes["guzzlehttp/psr7"].is_direct
    assert nodes["phpunit/phpunit"].dev_only
    assert nodes["acme/helpers"].is_local  # not from Packagist
    assert nodes["acme/branch"].is_local  # a branch has no version to compare
    # illuminate/support is part of laravel/framework, so its range is not Laravel's.
    specs = {(e.parent, e.child): e.spec for e in graph.edges}
    assert specs[("acme/helpers", "laravel/framework")] is None
    assert graph.unresolved == ["acme/helpers -> missing/one@^1"]
    for bad in ("{}", "[", "[]"):
        with pytest.raises(LockfileError):
            parse_composer_lock(bad, "composer.lock", None)


# -- Ruby --------------------------------------------------------------------------------

GEMFILE_LOCK = """PATH
  remote: .
  specs:
    shop (0.1.0)
      rack (>= 2.0)

GIT
  remote: https://github.com/x/y.git
  revision: abc
  specs:
    y (1.0.0)

GEM
  remote: https://rubygems.org/
  specs:
    mini_portile2 (2.8.0)
    nokogiri (1.13.3)
      mini_portile2 (~> 2.8.0)
      racc (~> 1.4)
    nokogiri (1.13.3-x86_64-linux)
      racc (~> 1.4)
    racc (1.6.0)
    rack (2.2.3)
    rspec (3.10.0)
      rspec-core (~> 3.10.0)
    rspec-core (3.10.1)

PLATFORMS
  ruby
  x86_64-linux

DEPENDENCIES
  nokogiri (~> 1.13)
  rspec
  shop!
  y!

BUNDLED WITH
   2.3.7
"""
GEMFILE = """
source "https://rubygems.org"
gemspec
gem "nokogiri", "~> 1.13" # parser
gem 'both'
gem "y", github: "x/y"
group :development, :test do
  gem "rspec"
  gem 'both'
  platforms :ruby do
    gem "nested"
  end
end
gem "late"
gem "inline", group: :test
gem "listed", groups: [:test, :production]
"""


def test_gemfile_groups() -> None:
    assert development_gems(GEMFILE, []) == {"rspec", "nested", "inline"}
    spec = 's.add_development_dependency "rake"\ns.add_dependency "rack"'
    assert development_gems("", [spec]) == {"rake"}


def test_gemfile_lock() -> None:
    graph = parse_gemfile_lock(GEMFILE_LOCK, "Gemfile.lock", GEMFILE, [])
    nodes = _nodes(graph)
    assert nodes["nokogiri"].version == "1.13.3" and nodes["nokogiri"].is_direct
    assert nodes["nokogiri"].purl == "pkg:gem/nokogiri@1.13.3"
    assert nodes["rspec-core"].dev_only and not nodes["racc"].dev_only
    assert nodes["shop"].first_party and nodes["rack"].is_direct
    assert nodes["y"].is_local and not nodes["y"].first_party
    assert graph.unresolved == []
    with pytest.raises(LockfileError):
        parse_gemfile_lock("hello", "Gemfile.lock", None, [])
    with pytest.raises(LockfileError):
        parse_gemfile_lock("GEM\n<<<<<<< HEAD\n", "Gemfile.lock", None, [])


# -- Dart, Elixir, Swift -----------------------------------------------------------------


def test_pubspec_lock() -> None:
    text = """
packages:
  http:
    dependency: "direct main"
    description: {name: http, sha256: "abc", url: "https://pub.dev"}
    source: hosted
    version: "0.13.1"
  flutter:
    dependency: "direct main"
    description: flutter
    source: sdk
    version: "0.0.0"
  lints:
    dependency: "direct dev"
    description: {name: lints, url: "https://pub.dartlang.org"}
    source: hosted
    version: "1.0.0"
  path:
    dependency: transitive
    description: {name: path, url: "https://pub.dev"}
    source: hosted
    version: 1.8.0
sdks: {dart: ">=2.12.0"}
"""
    nodes = _nodes(parse_pubspec_lock(text, "pubspec.lock"))
    assert nodes["http"].is_direct and nodes["http"].integrity == "sha256:abc"
    assert nodes["flutter"].is_local and nodes["lints"].dev_only
    assert not nodes["path"].is_direct and nodes["path"].version == "1.8.0"
    with pytest.raises(LockfileError):
        parse_pubspec_lock("a: 1", "pubspec.lock")


MIX_LOCK = """%{
  "phoenix": {:hex, :phoenix, "1.6.0", "aa", [:mix], [{:plug, "~> 1.10", [hex: :plug, repo: "hexpm", optional: false]}, {:jason, "~> 1.0", [hex: :jason, repo: "hexpm", optional: true]}], "hexpm", "bb"},
  "plug": {:hex, :plug, "1.12.0", "aa", [:mix], [], "hexpm", "bb"},
  "credo": {:hex, :credo, "1.6.0", "aa", [:mix], [], "hexpm", "bb"},
  "secret": {:hex, :secret, "1.0.0", "aa", [:mix], [], "acme", "bb"},
  "fork": {:git, "https://github.com/x/fork.git", "abc", []},
}
"""  # noqa: E501


def test_mix_lock() -> None:
    mix = """
      defp deps do
        [
          {:phoenix, "~> 1.6"},
          # {:plug, "~> 1.0"},
          {:credo, "~> 1.6", only: [:dev, :test], runtime: false},
          {:fork, github: "x/fork"}
        ]
      end
    """
    graph = parse_mix_lock(MIX_LOCK, "mix.lock", [mix])
    nodes = _nodes(graph)
    assert nodes["phoenix"].is_direct and not nodes["plug"].is_direct
    assert _path(graph, "plug")[1:] == ["phoenix", "plug"]
    assert nodes["credo"].dev_only
    assert nodes["secret"].is_local and nodes["fork"].is_local  # private and Git
    assert graph.unresolved == []
    for bad in ("", "x", '%{\n  "a": {:hex, :a},\n}'):
        with pytest.raises(LockfileError):
            parse_mix_lock(bad, "mix.lock", [])


@pytest.mark.parametrize(
    ("location", "name"),
    [
        ("https://github.com/apple/swift-nio.git", "github.com/apple/swift-nio"),
        ("https://github.com/Vapor/vapor", "github.com/vapor/vapor"),
        ("git@github.com:apple/swift-log.git", "github.com/apple/swift-log"),
        ("ssh://git@github.com/apple/swift-log", "github.com/apple/swift-log"),
        ("../local", None),
    ],
)
def test_swift_names(location: str, name: str | None) -> None:
    assert swift_name(location) == name


def test_package_resolved() -> None:
    pins = [
        {
            "identity": "swift-nio",
            "location": "https://github.com/apple/swift-nio.git",
            "state": {"revision": "aa", "version": "2.40.0"},
        },
        {
            "identity": "vapor",
            "location": "https://github.com/vapor/vapor",
            "state": {"branch": "main", "revision": "0123456789abcdef"},
        },
    ]
    swift = '.package(url: "https://github.com/apple/swift-nio", from: "2.0.0")'
    nodes = _nodes(
        parse_package_resolved(json.dumps({"pins": pins, "version": 2}), "Package.resolved", swift)
    )
    nio = nodes["github.com/apple/swift-nio"]
    assert nio.is_direct and nio.purl == "pkg:swift/github.com/apple/swift-nio@2.40.0"
    assert nodes["github.com/vapor/vapor"].is_local  # a branch has no version
    old = {"object": {"pins": [{"package": "NIO", "repositoryURL": pins[0]["location"],
                                "state": {"version": "2.40.0"}}]}, "version": 1}  # fmt: skip
    assert "github.com/apple/swift-nio" in _nodes(
        parse_package_resolved(json.dumps(old), "Package.resolved", None)
    )
    with pytest.raises(LockfileError):
        parse_package_resolved("{}", "Package.resolved", None)


# -- Yarn 2+ and Bun ---------------------------------------------------------------------

BERRY = """
__metadata:
  version: 8
  cacheKey: 10

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    alias: "npm:lodash@^4.17.0"
    jest: "npm:^29.0.0"
    lib: "workspace:^"
    typescript: "npm:^4.9.0"
  languageName: unknown
  linkType: soft

"lib@workspace:^, lib@workspace:lib":
  version: 0.0.0-use.local
  resolution: "lib@workspace:lib"
  dependencies:
    ms: ^2.0.0
    absent: ^1.0.0
  dependenciesMeta:
    absent:
      optional: true
  linkType: soft

"alias@npm:lodash@^4.17.0":
  version: 4.17.20
  resolution: "lodash@npm:4.17.20"
  linkType: hard

"jest@npm:^29.0.0":
  version: 29.0.0
  resolution: "jest@npm:29.0.0"
  dependencies:
    ms: "npm:^2.0.0"
  linkType: hard

"ms@npm:^2.0.0, ms@npm:^2.1.0":
  version: 2.1.2
  resolution: "ms@npm:2.1.2"
  linkType: hard

"typescript@npm:^4.9.0":
  version: 4.9.5
  resolution: "typescript@npm:4.9.5"
  linkType: hard

"typescript@patch:typescript@npm%3A^4.9.0#optional!builtin<compat/typescript>":
  version: 4.9.5
  resolution: "typescript@patch:typescript@npm%3A4.9.5#optional!builtin<compat/typescript>::version=4.9.5&hash=23ec76"
  linkType: hard
"""  # noqa: E501


def test_yarn_berry() -> None:
    manifests = {
        ".": {"name": "app", "dependencies": {"alias": "x"}, "devDependencies": {"jest": "^29"}},
        "lib": {"name": "lib", "dependencies": {"ms": "^2.0.0"}},
    }
    graph = parse_yarn_berry_lock(BERRY, "yarn.lock", manifests)
    nodes = _nodes(graph)
    assert nodes["lodash"].version == "4.17.20" and nodes["lodash"].is_direct
    assert nodes["jest"].dev_only and not nodes["ms"].dev_only
    assert nodes["lib"].first_party and nodes["ms"].is_direct
    assert nodes["typescript"].version == "4.9.5" and not nodes["typescript"].is_local
    assert graph.unresolved == [] and len(merge([graph]).roots) == 1
    with pytest.raises(LockfileError):
        parse_yarn_berry_lock("__metadata:\n  version: 8\n", "yarn.lock", {})


def test_bun_lock() -> None:
    text = """{
  // written by bun
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": { "a": "^1.0.0", "url": "https://x.test/a,}.tgz", },
      "devDependencies": { "@s/t": "^1.0.0", },
    },
    "packages/lib": { "name": "lib", "dependencies": { "ms": "^1.0.0" } },
  },
  "packages": {
    "@s/t": ["@s/t@1.0.0", "", { "dependencies": { "ms": "^1.0.0" } }, "sha512-tt=="],
    "@s/t/ms": ["ms@1.0.0", "", {}, "sha512-old=="],
    "a": ["a@1.2.3", "", { "dependencies": { "ms": "^2.0.0" } }, "sha512-aa=="],
    "lib": ["lib@workspace:packages/lib"],
    "lib/ms": ["ms@1.5.0", "", {}, "sha512-mid=="],
    "ms": ["ms@2.0.0", "", {}, "sha512-new=="],
    "url": ["url@https://x.test/a,}.tgz", {}],
  },
}"""
    graph = parse_bun_lock(text, "bun.lock")
    sg = merge([graph])
    ms = {n.version: n for n in sg.nodes.values() if n.name == "ms"}
    assert set(ms) == {"1.0.0", "1.5.0", "2.0.0"}
    assert ms["1.0.0"].dev_only and ms["1.5.0"].is_direct and not ms["2.0.0"].is_direct
    nodes = _nodes(graph)
    assert nodes["a"].integrity == "sha512-aa==" and nodes["@s/t"].dev_only
    assert nodes["url"].is_local and nodes["lib"].first_party
    assert graph.unresolved == []
    with pytest.raises(LockfileError) as exc:
        parse_bun_lock('{"lockfileVersion": 9, "workspaces": {"": {}}}', "bun.lock")
    assert exc.value.unsupported


# -- Whole scans -------------------------------------------------------------------------


def _advisory(ecosystem: str, name: str, fixed: str) -> dict:
    return {
        "id": f"GHSA-{ecosystem.lower()}",
        "modified": "2025-01-01T00:00:00Z",
        "summary": f"About {name}",
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}
                ],
            }
        ],
    }


NUGET_LOCK = (
    '{"version": 1, "dependencies": {"net8.0": {"Newtonsoft.Json": {"type": "Direct", '
    '"requested": "[12.0.3, )", "resolved": "12.0.3"}}}}'
)
PUBSPEC_LOCK = (
    'packages:\n  http:\n    dependency: "direct main"\n    description: {url: "https://pub.dev"}'
    '\n    source: hosted\n    version: "0.13.1"\n'
)
RESOLVED = (
    '{"pins": [{"identity": "vapor", "location": "https://github.com/vapor/vapor.git", '
    '"state": {"version": "4.40.0"}}], "version": 2}'
)


def test_findings_end_to_end(
    client: TestClient, fake_osv: FakeOsv, fake_packages: FakePackages
) -> None:
    log4j = "org.apache.logging.log4j:log4j-core"
    fake_packages.poms = {
        "g:starter:1": _pom("g:starter:1", _dep(f"{log4j}:2.14.1")),
        f"{log4j}:2.14.1": _pom(f"{log4j}:2.14.1"),
    }
    expected = {
        "maven": ("Maven", log4j, "2.14.1", "2.15.0", "<dependencyManagement>"),
        "nuget": ("NuGet", "Newtonsoft.Json", "12.0.3", "13.0.1", "dotnet restore"),
        "packagist": ("Packagist", "guzzlehttp/psr7", "1.8.3", "1.8.4", "composer update"),
        "rubygems": ("RubyGems", "rack", "2.2.3", "2.2.3.1", "bundle update rack"),
        "pub": ("Pub", "http", "0.13.1", "0.13.3", "dart pub upgrade http"),
        "hex": ("Hex", "plug", "1.12.0", "1.12.1", "mix deps.update plug"),
        "swift": ("SwiftURL", "github.com/vapor/vapor", "4.40.0", "4.40.1", "swift package"),
    }
    for osv_name, name, version, fixed, _ in expected.values():
        fake_osv.add(_advisory(osv_name, name, fixed), (name, version))
    org, scan = _scan(
        client,
        {
            "p/java/pom.xml": _pom("s:s:1", _dep("g:starter:1")),
            "p/java/src/test/resources/pom.xml": _pom("t:t:1", _dep("g:unknown:1")),
            "p/net/App.csproj": '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" '
            'Version="12.0.3"/></ItemGroup></Project>',
            "p/net/packages.lock.json": NUGET_LOCK,
            "p/php/composer.json": json.dumps(COMPOSER_JSON),
            "p/php/composer.lock": json.dumps(COMPOSER_LOCK),
            "p/ruby/Gemfile": GEMFILE,
            "p/ruby/Gemfile.lock": GEMFILE_LOCK,
            "p/dart/pubspec.yaml": "name: x\n",
            "p/dart/pubspec.lock": PUBSPEC_LOCK,
            "p/elixir/mix.exs": '{:phoenix, "~> 1.6"}',
            "p/elixir/apps/web/mix.exs": '{:plug, "~> 1.6"}',
            "p/elixir/mix.lock": MIX_LOCK,
            "p/swift/Package.swift": '.package(url: "https://github.com/vapor/vapor")',
            "p/swift/Package.resolved": RESOLVED,
        },
    )
    assert scan["status"] == "completed", scan["events"]
    summary = scan["summary"]
    status = {f["path"]: f["status"] for f in summary["dependencies"]["lockfiles"]}
    assert status.pop("java/src/test/resources/pom.xml") == "ignored"
    assert set(status.values()) == {"parsed"} and len(status) == 7  # the .csproj has a lockfile
    assert summary["dependencies"]["manifests_not_analysed"] == []
    assert summary["manifests_without_lockfile"] == []
    assert summary["risk"]["coverage"] == "complete"

    items = client.get(f"/api/v1/orgs/{org}/scans/{scan['id']}/findings").json()["items"]
    found = {f["package"]["ecosystem"]: f for f in items}
    assert set(found) == set(expected)
    for ecosystem, (_, name, _, fixed, advice) in expected.items():
        finding = found[ecosystem]
        assert finding["package"]["name"] == name and finding["fixed_versions"] == [fixed]
        assert advice in " ".join(finding["remediation"]["steps"])

    # What-if changes are refused for these with a reason, not answered with a guess.
    url = f"/api/v1/orgs/{org}/scans/{scan['id']}"
    finding_id = found["pub"]["id"]
    dep = client.get(f"/api/v1/orgs/{org}/findings/{finding_id}").json()["dependency_id"]
    refused = client.get(f"{url}/dependencies/{dep}/options")
    assert refused.status_code == 409 and "Dart" in refused.json()["error"]["message"]
    ecosystems = {e["id"]: e for e in client.get("/api/v1/meta/ecosystems").json()}
    assert ecosystems["maven"]["analysis_supported"]
    assert ecosystems["maven"]["simulation_supported"]
    assert ecosystems["nuget"]["simulation_supported"]
    assert not ecosystems["pub"]["simulation_supported"]


def test_projects_without_known_versions_make_the_score_a_minimum(client: TestClient) -> None:
    _, scan = _scan(
        client,
        {
            "p/a/build.gradle": "dependencies {\n  implementation 'g:a:1.0'\n}",
            "p/b/build.gradle.kts": "plugins { java }",
            "p/c/composer.json": '{"require": {"php": "^8", "x/y": "^1"}}',
            "p/d/composer.json": '{"require": {"php": "^8"}}',
            "p/e/Gemfile": 'source "x"\ngem "rack"\n',
            "p/f/pubspec.yaml": "name: f\ndependencies:\n  http: ^0.13.0\n",
            "p/g/pubspec.yaml": "name: g\nenvironment:\n  sdk: '>=2.12.0'\n",
            "p/h/mix.exs": 'defp deps, do: [{:plug, "~> 1.0"}]',
            "p/i/Package.swift": '.package(url: "https://github.com/a/b", from: "1.0.0")',
        },
    )
    assert scan["summary"]["dependencies"]["manifests_not_analysed"] == [
        "a/build.gradle",
        "c/composer.json",
        "e/Gemfile",
        "f/pubspec.yaml",
        "h/mix.exs",
        "i/Package.swift",
    ]
    assert scan["summary"]["risk"]["coverage"] != "complete"
