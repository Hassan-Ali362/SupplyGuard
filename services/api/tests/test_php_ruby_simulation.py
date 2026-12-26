"""What-if changes to PHP (Composer) and Ruby (Bundler) projects."""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from supplyguard.deps.bundler import parse_gemfile_lock
from supplyguard.deps.composer import parse_composer_lock
from supplyguard.deps.graph import merge
from supplyguard.simulation import patch, ranges
from supplyguard.simulation.engine import Engine, updated_spec
from supplyguard.simulation.runtimes import allowed_runtimes
from tests.conftest import FakeOsv, register
from tests.test_more_ecosystems import PUBLIC, _advisory
from tests.test_simulation import FakeRegistry, _edit, _labels, lab, registry  # noqa: F401
from tests.zipfactory import build_zip


@pytest.mark.parametrize(
    ("version", "spec", "expected"),
    [
        ("v8.20.0", "^8.0", True),
        ("9.0.0", "^8.0", False),
        ("9.0.0-beta1", "^8.0", False),  # belongs to 9, not to 8
        ("8.0.0-RC1", "^8.0", True),
        ("0.3.1", "^0.3", True),
        ("0.4.0", "^0.3", False),
        ("0.0.4", "^0.0.3", False),
        ("1.9.0", "~1.2", True),
        ("2.0.0", "~1.2", False),
        ("1.3.0", "~1.2.3", False),
        ("1.2.9", "1.2.*", True),
        ("1.3.0", "1.2.*", False),
        ("5.4.1", "^4.4|^5.0", True),
        ("6.0.0", "^4.4 || ^5.0", False),
        ("1.5.0", ">=1.0 <2.0, !=1.5.1", True),
        ("1.5.1", ">=1.0 <2.0, !=1.5.1", False),
        ("2.0.9", "1.0 - 2.0", True),
        ("2.1.0", "1.0 - 2.0", False),
        ("2.0.1", "1.0 - 2.0.0", False),
        ("1.0.0", "1.0", True),
        ("3.2.1", "*", True),
        ("1.4.0", "^1.0@dev", True),
        ("1.0.0", "dev-main", False),
        ("1.0.0", "dev-main as 1.0.0", False),
        ("1.0.0", "whatever", None),
    ],
)
def test_composer_ranges(version: str, spec: str, expected: bool | None) -> None:
    assert ranges.satisfies("packagist", version, spec) is expected


@pytest.mark.parametrize(
    ("version", "spec", "expected"),
    [
        ("2.2.8", "~> 2.2", True),
        ("3.0.0", "~> 2.2", False),
        ("2.3.0", "~> 2.2.3", False),
        ("2.2.3.1", "~> 2.2.3", True),
        ("3.0.0.rc1", "~> 2.2", False),
        ("2.9", "~> 2", True),
        ("1.4.1", "~> 1.4, >= 1.4.2", False),
        ("1.5", ">= 1.4, < 2, != 1.5.0", False),  # 1.5 equals 1.5.0
        ("6.1.5", "= 6.1.5", True),
        ("6.1.5.1", "= 6.1.5", False),
        ("1.0", ">= x", None),
    ],
)
def test_gem_ranges(version: str, spec: str, expected: bool | None) -> None:
    assert ranges.satisfies("rubygems", version, spec) is expected


@pytest.mark.parametrize(
    ("ecosystem", "old", "version", "new"),
    [
        ("packagist", "^8.0", "v8.83.28", "^8.83.28"),
        ("packagist", "~1.2.0", "1.3.0", "~1.3.0"),
        ("packagist", "1.2.*", "1.3.4", "~1.3.4"),
        ("packagist", "1.2.0", "1.3.4", "1.3.4"),
        ("packagist", "*", "1.3.4", "^1.3.4"),
        ("rubygems", "~> 1.13", "1.16.5", "~> 1.16, >= 1.16.5"),
        ("rubygems", "~> 2.2.3", "2.2.8.1", "~> 2.2.8.1"),
        ("rubygems", ">= 2.0", "2.2.8", ">= 2.2.8"),
        ("rubygems", "= 2.0", "2.2.8", "2.2.8"),
        ("rubygems", None, "2.2.8", "~> 2.2, >= 2.2.8"),
    ],
)
def test_new_ranges_accept_the_version(
    ecosystem: str, old: str | None, version: str, new: str
) -> None:
    assert updated_spec(ecosystem, old, version) == new
    assert ranges.satisfies(ecosystem, version, new)


# -- Registries --------------------------------------------------------------------------


def _packagist(registry: FakeRegistry, name: str, *entries: dict) -> None:  # noqa: F811
    registry.pages[f"https://repo.packagist.org/p2/{name}.json"] = httpx.Response(
        200, json={"minified": "composer/2.0", "packages": {name: list(entries)}}
    )


def _gem(registry: FakeRegistry, name: str, *lines: str) -> None:  # noqa: F811
    registry.pages[f"https://index.rubygems.org/info/{name}"] = httpx.Response(
        200, text="\n".join(["---", *(f"{line}|checksum:x" for line in lines)]) + "\n"
    )


def test_packagist_metadata(registry: FakeRegistry) -> None:  # noqa: F811
    _packagist(
        registry,
        "acme/web",
        {"version": "v2.0.0-beta1", "require": {"php": ">=8.2"}, "license": ["MIT"]},
        {
            "version": "v1.1.0",
            "require": {"php": "^8.0", "ext-json": "*", "Acme/Log": "^1"},
            "replace": {"acme/part": "self.version"},
            "conflict": {"acme/old": "<2"},
            "type": "composer-plugin",
        },
        {"version": "v1.0.0", "replace": "__unset", "abandoned": "new/web"},
    )
    with registry.open() as reg:
        listing = reg.listing("packagist", "acme/web")
        assert listing.versions == ["v1.0.0", "v1.1.0", "v2.0.0-beta1"]
        assert listing.latest == "v1.1.0"
        new, old = (reg.release("packagist", "acme/web", v) for v in ("1.1.0", "v1.0.0"))
        assert [(r.name, r.spec) for r in new.requires] == [("acme/log", "^1")]
        assert new.provides == {"acme/part": "1.1.0"} and new.conflicts == {"acme/old": "<2"}
        assert new.runtime == "PHP ^8.0" and new.install_script and new.deprecated is None
        # What an entry leaves out is as in the one before it.
        assert old.provides == {} and old.requires == new.requires
        assert old.deprecated == "abandoned; use new/web"
        assert reg.license("packagist", "acme/web", "v1.0.0") == "MIT"


def test_gem_metadata(registry: FakeRegistry) -> None:  # noqa: F811
    registry.pages["https://index.rubygems.org/info/noko"] = httpx.Response(
        200,
        text="---\n1.0.0 |checksum:a\n1.1.0-java jar:>= 1|checksum:b\n"
        "1.2.0-x86_64-linux racc:~> 1.4|checksum:c,ruby:< 4.1.dev&>= 3.0,rubygems:>= 3\n"
        "1.2.0 mini:~> 2.8.2,racc:~> 1.4&>= 1.4.1,bundler:>= 1|checksum:d,ruby:>= 3.0\n"
        "2.0.0.rc1 |checksum:e\n",
    )
    with registry.open() as reg:
        listing = reg.listing("rubygems", "noko")
        assert listing.versions == ["1.0.0", "1.2.0", "2.0.0.rc1"] and listing.latest == "1.2.0"
        release = reg.release("rubygems", "noko", "1.2.0")
        assert [(r.name, r.spec) for r in release.requires] == [
            ("mini", "~> 2.8.2"),
            ("racc", "~> 1.4, >= 1.4.1"),
        ]
        assert release.runtime == "Ruby >= 3.0"


# -- Changes -----------------------------------------------------------------------------


def _composer(registry: FakeRegistry, manifest: dict, *packages: dict) -> Engine:  # noqa: F811
    lock = {"packages": [{"notification-url": PUBLIC} | p for p in packages]}
    graph = parse_composer_lock(json.dumps(lock), "composer.lock", manifest)
    return Engine(merge([graph]), registry.open(), {"composer.lock": "composer"})


def _id(eco: str, name: str, version: str) -> tuple:
    return (name, version, False, False, eco)


def test_composer_replacements_and_private_packages(registry: FakeRegistry) -> None:  # noqa: F811
    engine = _composer(
        registry,
        {"name": "a/shop", "require": {"laravel/framework": "^8.0", "a/web": "^1.0"}},
        {
            "name": "laravel/framework",
            "version": "v8.1.0",
            "replace": {"illuminate/support": "self.version"},
        },
        {"name": "a/web", "version": "1.0.0", "require": {"a/private": "^1"}},
        {"name": "a/private", "version": "1.0.0", "notification-url": "https://repo.example/"},
    )
    _packagist(
        registry,
        "laravel/framework",
        {"version": "v8.1.0", "replace": {"illuminate/support": "self.version"}},
    )
    needs = {"illuminate/support": "^8", "a/private": "^1", "a/new": "^1", "gone/virtual": "1"}
    _packagist(registry, "a/web", {"version": "1.2.0", "require": needs})
    _packagist(registry, "a/new", {"version": "1.3.0", "conflict": {"laravel/framework": "<8.5"}})
    engine.upgrade(_id("packagist", "a/web", "1.0.0"), "1.2.0")
    # Neither the part of Laravel nor the private package is fetched from Packagist.
    assert _labels(engine.finish()) == {
        "laravel/framework@v8.1.0", "a/web@1.2.0", "a/private@1.0.0", "a/new@1.3.0",
    }  # fmt: skip
    assert [c.message for c in engine.conflicts] == [
        "Cannot be installed together with laravel/framework@v8.1.0"
    ]
    assert any("gone/virtual" in note for note in engine.uncertain)


def test_composer_takes_a_version_that_suits_everyone(registry: FakeRegistry) -> None:  # noqa: F811
    engine = _composer(
        registry,
        {"name": "a/shop", "require": {"a/test": "^1.0", "a/ide": "^1.0"}},
        {"name": "a/test", "version": "1.0.0", "require": {"a/parser": "^4.0"}},
        {"name": "a/ide", "version": "1.0.0", "require": {"a/parser": "^4.7"}},
        {"name": "a/parser", "version": "4.8.0"},
    )
    _packagist(registry, "a/test", {"version": "1.1.0", "require": {"a/parser": "^4.19 || ^5.1"}})
    _packagist(registry, "a/parser", *({"version": v} for v in ("5.1.0", "4.19.2", "4.8.0")))
    out = engine.fix(_id("packagist", "a/test", "1.0.0"), lambda v, *_: v < "1.1")
    assert out["to"] == "1.1.0" and engine.conflicts == []
    assert _labels(engine.finish()) == {"a/test@1.1.0", "a/ide@1.0.0", "a/parser@4.19.2"}


RAILS_LOCK = """GEM
  remote: https://rubygems.org/
  specs:
    pack (6.1.5)
      rack (~> 2.0)
      view (= 6.1.5)
    rack (2.2.3)
    rails (6.1.5)
      pack (= 6.1.5)
      view (= 6.1.5)
    view (6.1.5)

DEPENDENCIES
  rails (~> 6.1.5)
"""
RAILS_GEMFILE = "source 'https://rubygems.org'\ngem 'rails', '~> 6.1.5' # web\n"


def _bundler(registry: FakeRegistry) -> Engine:  # noqa: F811
    for version in ("6.1.5", "6.1.7", "7.0.0"):
        same = f"= {version}"
        _gem(registry, "rails", *_seen(registry, "rails"), f"{version} pack:{same},view:{same}")
        _gem(registry, "pack", *_seen(registry, "pack"), f"{version} rack:~> 2.0,view:{same}")
        _gem(registry, "view", *_seen(registry, "view"), f"{version} ")
    _gem(registry, "rack", "2.2.3 ", "2.2.8 ", "3.0.0 ")
    graph = parse_gemfile_lock(RAILS_LOCK, "Gemfile.lock", RAILS_GEMFILE, [])
    return Engine(merge([graph]), registry.open(), {"Gemfile.lock": "bundler"})


def _seen(registry: FakeRegistry, name: str) -> list[str]:  # noqa: F811
    page = registry.pages.get(f"https://index.rubygems.org/info/{name}")
    return [x.partition("|")[0] for x in page.text.splitlines()[1:]] if page else []


def test_gems_with_equal_versions_move_with_what_needs_them(
    registry: FakeRegistry,  # noqa: F811
) -> None:
    engine = _bundler(registry)
    out = engine.fix(_id("rubygems", "view", "6.1.5"), lambda v, *_: v < "6.1.7")
    assert (out["to"], out["how"]) == ("6.1.7", "with_parent")
    assert _labels(engine.finish()) == {"rails@6.1.7", "pack@6.1.7", "view@6.1.7", "rack@2.2.3"}
    assert engine.conflicts == []  # passing ones, while pack was still old, are dropped
    out = engine.fix(_id("rubygems", "rack", "2.2.3"), lambda v, *_: v < "2.2.8")
    assert (out["to"], out["how"]) == ("2.2.8", "within_ranges")
    built = patch.build(
        [e.as_dict() for e in engine.edits], {"Gemfile": RAILS_GEMFILE}, engine.tools
    )
    assert "+gem 'rails', '~> 6.1.7' # web\n" in built.diff
    assert built.commands == ["bundle update rails rack --conservative"]
    # The gems that only follow are named as well, or Bundler would keep them and refuse.
    built = patch.build(
        [e.as_dict() for e in engine.edits],
        {"Gemfile": RAILS_GEMFILE, "Gemfile.lock": RAILS_LOCK},
        engine.tools,
        [("rubygems", n) for n in ("pack", "view", "rails", "not-locked")] + [("npm", "rack")],
    )
    assert built.commands == ["bundle update rails rack pack view --conservative"]

    # Only 7.0 is clean, so the newest 6.1 is as far as it goes, and that is said.
    engine = _bundler(registry)
    out = engine.fix(_id("rubygems", "view", "6.1.5"), lambda v, *_: v < "7")
    assert (out["to"], out["how"]) == ("6.1.7", "partly")


def test_a_fix_that_bundler_would_refuse_is_not_made(registry: FakeRegistry) -> None:  # noqa: F811
    _gem(registry, "stats", "1.0 ", "2.0 view:>= 6", "2.1 view:>= 7")
    lock = RAILS_LOCK.replace("    view (6.1.5)\n", "    stats (1.0)\n    view (6.1.5)\n").replace(
        "DEPENDENCIES\n", "DEPENDENCIES\n  stats\n"
    )

    def engine() -> Engine:
        out = _bundler(registry)
        out.graph = merge([parse_gemfile_lock(lock, "Gemfile.lock", "gem 'stats'", [])])
        out.__post_init__()
        return out

    # 2.1 needs a newer view than Rails 6.1 accepts; 2.0 does not.
    first = engine()
    out = first.fix(_id("rubygems", "stats", "1.0"), lambda v, *_: v < "2")
    assert out["to"] == "2.0" and first.conflicts == []
    second = engine()
    before = _labels(second.graph)
    out = second.fix(_id("rubygems", "stats", "1.0"), lambda v, *_: v < "2.1")
    assert out["to"] is None and "does not fit" in out["reason"] and "view" in out["reason"]
    assert _labels(second.finish()) == before and second.edits == second.conflicts == []


def test_only_versions_the_projects_ruby_can_run(registry: FakeRegistry) -> None:  # noqa: F811
    registry.pages["https://index.rubygems.org/info/rack"] = httpx.Response(
        200,
        text="---\n2.2.3 |checksum:x\n2.2.8 |checksum:x,ruby:>= 2.3\n"
        "2.2.9 |checksum:x,ruby:>= 3.2\n",
    )
    pages = dict(registry.pages)
    engine = _bundler(registry)
    registry.pages |= pages
    engine.runtimes = {"Gemfile.lock": allowed_runtimes("ruby '>= 2.5.0', '< 3.1.0'\n")}
    rack = _id("rubygems", "rack", "2.2.3")
    refused = engine.fix(rack, lambda v, *_: v < "2.2.9")
    assert refused["to"] is None and "needs Ruby >= 3.2" in refused["reason"]
    assert engine.fix(rack, lambda v, *_: v < "2.2.8")["to"] == "2.2.8"
    engine.upgrade(_id("rubygems", "rack", "2.2.8"), "2.2.9")  # asked for, so only a warning
    assert "rule out" in engine.conflicts[0].message


@pytest.mark.parametrize(
    ("text", "allowed"),
    [
        ('{"require": {"php": "^8.2"}}', ["8.2.99", "8.3.99", "8.4.99", "8.5.99"]),
        ('{"require": {"php": "^8.0"}, "config": {"platform": {"php": "8.1.2"}}}', ["8.1.2"]),
        ('{"require": {}}', []),
        ("{", []),
        ('source "x"\nruby "3.2.1"\n', ["3.2.1"]),
        ("ruby '>= 2.6', '< 3.1.0'\n", ["2.6.99", "2.7.99", "3.0.99"]),
        ('ruby file: ".ruby-version"\n', []),
        ("gem 'ruby'\n", []),
    ],
)
def test_runtimes_a_project_allows(text: str, allowed: list[str]) -> None:
    assert allowed_runtimes(text) == allowed


# -- Patches -----------------------------------------------------------------------------

COMPOSER = r"""{
    "name": "acme/shop",
    "require": {
        "php": "^8.0",
        "Guzzle\/Guzzle": "^7.2",
        "acme/web": "1.2.*"
    },
    "require-dev": {
        "phpunit/phpunit": "^9"
    }
}
"""


def test_composer_patch() -> None:
    def edit(action: str, name: str, **kw: str) -> dict:
        return _edit(action, name, "composer.lock", "packagist", project="acme/shop", **kw)

    edits = [
        edit("set", "guzzle/guzzle", version="7.8.1"),
        edit("replace", "acme/web", new_name="new/web", version="v3.0.0"),
        edit("remove", "phpunit/phpunit"),
        edit("refresh", "acme/deep", version="1.0.1"),
    ]
    out = patch.build(edits, {"composer.json": COMPOSER}, {"composer.lock": "composer"})
    assert out.manual == []
    for line in (
        '+        "Guzzle\\/Guzzle": "^7.8.1",\n',
        '+        "new/web": "^3.0.0"\n',
        '-        "phpunit/phpunit": "^9"\n',
    ):
        assert line in out.diff
    assert out.commands == [
        "composer update guzzle/guzzle acme/web new/web phpunit/phpunit acme/deep:1.0.1 "
        "--with-all-dependencies --minimal-changes --no-security-blocking",
    ]


GEMFILE = """source "https://rubygems.org"
gem "nokogiri", "~> 1.13" # parser
gem 'puma', '>= 5', '< 7', require: false
group :test do
  gem "rspec"
  gem("rack-test", "1.0") if ENV["CI"]
end
gem "rails", RAILS_VERSION
gem "long",
  "1.0"
gem "twice", "1"
gem "twice", "2"
gem "loads", "1", require: "x/y"
"""


@pytest.mark.parametrize(
    ("action", "name", "line"),
    [
        ("set", "nokogiri", 'gem "nokogiri", "~> 9.1", ">= 9.1.2" # parser'),
        ("set", "puma", "gem 'puma', '>= 9.1.2', require: false"),
        ("set", "rspec", '  gem "rspec", "~> 9.1", ">= 9.1.2"'),
        ("set", "rack-test", '  gem("rack-test", "9.1.2") if ENV["CI"]'),
        ("set", "loads", 'gem "loads", "9.1.2", require: "x/y"'),
        ("replace", "nokogiri", 'gem "other", "~> 9.1", ">= 9.1.2" # parser'),
        ("remove", "rspec", None),
        ("set", "rails", False),  # a constant
        ("set", "long", False),  # goes on in the next line
        ("remove", "long", False),
        ("set", "twice", False),
        ("replace", "loads", False),
        ("set", "absent", False),
    ],
)
def test_gemfile_edits(action: str, name: str, line: str | bool | None) -> None:
    new_name = "other" if action == "replace" else None
    version = None if action == "remove" else "9.1.2"
    edit = _edit(action, name, "Gemfile.lock", "rubygems", version=version, new_name=new_name)
    out = patch.build([edit], {"Gemfile": GEMFILE}, {"Gemfile.lock": "bundler"})
    if line is False:
        assert out.diff == "" and len(out.manual) == 1
        return
    added = [x[1:] for x in out.diff.splitlines()[2:] if x.startswith("+")]
    assert added == ([line] if line else []) and out.manual == []


def test_gemspec_edit() -> None:
    files = {
        "Gemfile": "gemspec\n",
        "shop.gemspec": 'Gem::Specification.new do |s|\n  s.add_dependency "rack", ">= 2.0"\nend\n',
    }
    edit = _edit("set", "rack", "Gemfile.lock", "rubygems", version="2.2.8")
    out = patch.build([edit], files, {"Gemfile.lock": "bundler"})
    assert out.files == ["shop.gemspec"] and '+  s.add_dependency "rack", ">= 2.2.8"' in out.diff


# -- Through the API -----------------------------------------------------------------------


def test_php_and_ruby_end_to_end(
    lab: TestClient,  # noqa: F811
    fake_osv: FakeOsv,
    registry: FakeRegistry,  # noqa: F811
) -> None:
    fake_osv.add(_advisory("Packagist", "guzzle/psr7", "1.8.4"), ("guzzle/psr7", "1.8.3"))
    fake_osv.add(_advisory("RubyGems", "rack", "2.2.8"), ("rack", "2.2.3"))
    _bundler(registry)
    _packagist(registry, "guzzle/psr7", *({"version": v} for v in ("2.0.0", "1.8.4", "1.8.3")))
    lock = {"packages": [{"name": "guzzle/psr7", "version": "1.8.3", "notification-url": PUBLIC}]}
    files = {
        "p/php/composer.json": '{"name": "a/b", "require": {"guzzle/psr7": "^1.7"}}',
        "p/php/composer.lock": json.dumps(lock),
        "p/ruby/Gemfile": RAILS_GEMFILE,
        "p/ruby/Gemfile.lock": RAILS_LOCK,
    }
    org = register(lab)["memberships"][0]["organization"]["id"]
    scan = lab.post(
        f"/api/v1/orgs/{org}/repositories/upload",
        files={"file": ("p.zip", build_zip(files), "application/zip")},
        data={"name": "both"},
    ).json()["scan"]["id"]
    url = f"/api/v1/orgs/{org}/scans/{scan}"
    created = lab.post(f"{url}/simulations", json={"changes": [{"type": "fix_severe"}]})
    out = lab.get(f"/api/v1/orgs/{org}/simulations/{created.json()['id']}").json()
    assert out["status"] == "completed", out["error"]
    result = out["result"]
    assert {(f["package"], f["to"], f["how"]) for f in result["fixes"]} == {
        ("guzzle/psr7@1.8.3", "1.8.4", "declared"),
        ("rack@2.2.3", "2.2.8", "within_ranges"),
    }
    assert result["findings"]["remaining"]["total"] == 0 and result["after"]["score"] == 0
    built = lab.get(f"/api/v1/orgs/{org}/simulations/{out['id']}/patch").json()
    assert '"guzzle/psr7": "^1.8.4"' in built["diff"] and built["files"] == ["php/composer.json"]
    assert built["commands"] == [
        "composer update guzzle/psr7 --with-all-dependencies --minimal-changes "
        "--no-security-blocking  # in php",
        "bundle update rack --conservative  # in ruby",
    ]
