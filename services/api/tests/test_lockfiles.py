"""Lockfile parsers and the merged dependency graph. Fixtures are written in the real
formats of npm (v1, v3), pnpm (v6, v9) and Yarn Classic."""

import json

import pytest

from supplyguard.deps.graph import MAX_PATHS_COUNTED, ScanGraph, merge
from supplyguard.deps.model import LockfileError, LockGraph, Package
from supplyguard.deps.npm import parse_package_lock
from supplyguard.deps.pnpm import parse_pnpm_lock
from supplyguard.deps.yarn import parse_yarn_lock


def _node(sg: ScanGraph, name: str, version: str):  # noqa: ANN202
    matches = [n for n in sg.nodes.values() if n.name == name and n.version == version]
    assert len(matches) == 1, (name, version, [n.ident for n in sg.nodes.values()])
    return matches[0]


def _children(sg: ScanGraph, name: str, version: str) -> set[str]:
    ident = _node(sg, name, version).ident
    return {sg.nodes[c].label for (p, c) in sg.edges if p == ident}


# -- npm ------------------------------------------------------------------------------

NPM_V3 = {
    "name": "app",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "requires": True,
    "packages": {
        "": {
            "name": "app",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "express": "^4.17.0",
                "alias": "npm:string-width@^4",
                "gitdep": "github:a/b",
            },
            "devDependencies": {"jest": "^29.0.0"},
        },
        "node_modules/express": {
            "version": "4.17.1",
            "resolved": "https://registry.npmjs.org/express/-/express-4.17.1.tgz",
            "integrity": "sha512-express",
            "license": "MIT",
            "dependencies": {"qs": "6.7.0", "debug": "2.6.9"},
        },
        "node_modules/express/node_modules/qs": {"version": "6.7.0"},
        "node_modules/qs": {"version": "6.11.0"},
        "node_modules/debug": {"version": "2.6.9", "dependencies": {"ms": "2.0.0"}},
        "node_modules/ms": {"version": "2.0.0"},
        "node_modules/jest": {
            "version": "29.0.0",
            "dev": True,
            "dependencies": {"debug": "^2.6.0"},
            "optionalDependencies": {"fsevents": "^2"},
            "peerDependencies": {"node-notifier": "^8"},
        },
        "node_modules/alias": {"name": "string-width", "version": "4.2.3"},
        "node_modules/gitdep": {
            "version": "1.0.0",
            "resolved": "git+ssh://git@github.com/a/b.git#0123456789abcdef",
        },
        "node_modules/lib": {"resolved": "packages/lib", "link": True},
        "packages/lib": {
            "name": "lib",
            "version": "0.1.0",
            "dependencies": {"ms": "^2.0.0", "missing-dep": "^1.0.0"},
        },
    },
}


def test_npm_v3_resolution_and_classification() -> None:
    graph = parse_package_lock(json.dumps(NPM_V3), "package-lock.json", None)
    sg = merge([graph])

    # Node-style resolution: express gets its own nested qs, not the hoisted one.
    assert _children(sg, "express", "4.17.1") == {"qs@6.7.0", "debug@2.6.9"}
    hoisted_qs = _node(sg, "qs", "6.11.0")
    assert hoisted_qs.depth is None  # nothing requires it

    express = _node(sg, "express", "4.17.1")
    assert express.is_direct and not express.dev_only and express.depth == 1
    assert express.license == "MIT" and express.integrity == "sha512-express"
    assert express.purl == "pkg:npm/express@4.17.1"

    assert _node(sg, "jest", "29.0.0").dev_only
    debug = _node(sg, "debug", "2.6.9")
    assert not debug.dev_only and not debug.is_direct  # also reached through express

    # The workspace member is first-party, so its dependencies are direct.
    lib = _node(sg, "lib", "0.1.0")
    assert lib.first_party and lib.is_local and not lib.is_root
    assert _node(sg, "ms", "2.0.0").is_direct

    assert _node(sg, "string-width", "4.2.3").is_direct  # alias resolved to real name
    gitdep = _node(sg, "gitdep", "1.0.0")
    assert gitdep.is_local and gitdep.purl is None  # never looked up in OSV

    # A missing required dependency is reported; missing optional/peer ones are not.
    assert graph.unresolved == ["packages/lib -> missing-dep@^1.0.0"]

    root = sg.roots[0]
    assert root.name == "app" and root.version == "package-lock.json"


def test_npm_v3_paths() -> None:
    sg = merge([parse_package_lock(json.dumps(NPM_V3), "package-lock.json", None)])
    info = sg.path_info(_node(sg, "ms", "2.0.0").ident)
    labels = [[sg.nodes[i].label for i in p] for p in info.paths]
    assert labels[0] == ["app", "lib@0.1.0", "ms@2.0.0"]  # shortest first
    assert ["app", "express@4.17.1", "debug@2.6.9", "ms@2.0.0"] in labels
    assert ["app", "jest@29.0.0", "debug@2.6.9", "ms@2.0.0"] in labels
    assert info.count == 3 and not info.truncated


NPM_V1 = {
    "name": "old",
    "version": "1.0.0",
    "lockfileVersion": 1,
    "requires": True,
    "dependencies": {
        "a": {
            "version": "1.0.0",
            "requires": {"b": "^2.0.0"},
            "dependencies": {"b": {"version": "2.0.0"}},
        },
        "b": {"version": "1.0.0"},
        "c": {"version": "3.0.0", "dev": True},
    },
}


def test_npm_v1_with_package_json() -> None:
    package_json = {"dependencies": {"a": "^1", "b": "^1"}, "devDependencies": {"c": "^3"}}
    sg = merge([parse_package_lock(json.dumps(NPM_V1), "package-lock.json", package_json)])
    assert _children(sg, "a", "1.0.0") == {"b@2.0.0"}
    assert _node(sg, "b", "1.0.0").is_direct
    assert not _node(sg, "b", "2.0.0").is_direct
    assert _node(sg, "c", "3.0.0").dev_only


def test_npm_v1_without_package_json_infers_direct_and_says_so() -> None:
    graph = parse_package_lock(json.dumps(NPM_V1), "package-lock.json", None)
    assert graph.notes and "inferred" in graph.notes[0]
    sg = merge([graph])
    assert _node(sg, "a", "1.0.0").is_direct
    assert not _node(sg, "b", "1.0.0").is_direct  # "b" is required by a, so not inferred


def test_npm_rejects_garbage() -> None:
    with pytest.raises(LockfileError):
        parse_package_lock("{not json", "package-lock.json", None)
    with pytest.raises(LockfileError):
        parse_package_lock("[]", "package-lock.json", None)


# -- pnpm -----------------------------------------------------------------------------

PNPM_V9 = """\
lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      '@scope/x':
        specifier: npm:other@^1.0.0
        version: other@1.0.0
      react:
        specifier: ^18.2.0
        version: 18.2.0
      react-dom:
        specifier: ^18.2.0
        version: 18.2.0(react@18.2.0)
    devDependencies:
      typescript:
        specifier: ^5
        version: 5.4.5

  packages/shared:
    dependencies:
      lodash:
        specifier: 4.17.20
        version: 4.17.20

  packages/web:
    dependencies:
      shared:
        specifier: workspace:*
        version: link:../shared

packages:

  lodash@4.17.20:
    resolution: {integrity: sha512-lodash}

  loose-envify@1.4.0:
    resolution: {integrity: sha512-le}
    hasBin: true

  other@1.0.0:
    resolution: {integrity: sha512-other}

  react-dom@18.2.0:
    resolution: {integrity: sha512-reactdom}
    peerDependencies:
      react: ^18.2.0

  react@18.2.0:
    resolution: {integrity: sha512-react}
    engines: {node: '>=0.10.0'}

  typescript@5.4.5:
    resolution: {integrity: sha512-ts}

snapshots:

  lodash@4.17.20: {}

  loose-envify@1.4.0: {}

  other@1.0.0: {}

  react-dom@18.2.0(react@18.2.0):
    dependencies:
      loose-envify: 1.4.0
      react: 18.2.0

  react@18.2.0:
    dependencies:
      loose-envify: 1.4.0

  typescript@5.4.5: {}
"""


def test_pnpm_v9() -> None:
    graph = parse_pnpm_lock(PNPM_V9, "pnpm-lock.yaml")
    sg = merge([graph])
    react_dom = _node(sg, "react-dom", "18.2.0")  # one node despite the peer suffix
    assert react_dom.integrity == "sha512-reactdom" and react_dom.is_direct
    assert _children(sg, "react-dom", "18.2.0") == {"loose-envify@1.4.0", "react@18.2.0"}
    assert _node(sg, "loose-envify", "1.4.0").depth == 2
    assert _node(sg, "other", "1.0.0").is_direct  # alias
    assert _node(sg, "typescript", "5.4.5").dev_only

    # link:../shared from packages/web is the same node as the packages/shared importer.
    shared = [n for n in sg.nodes.values() if n.name == "packages/shared"]
    assert len(shared) == 1 and shared[0].first_party
    lodash = _node(sg, "lodash", "4.17.20")
    assert lodash.is_direct and lodash.depth == 2
    info = sg.path_info(lodash.ident)
    assert info.count == 2  # via the workspace root and via packages/web
    assert [n.name for n in sg.roots] == ["(repository root)"]
    assert graph.unresolved == []


PNPM_V6 = """\
lockfileVersion: '6.0'

dependencies:
  express:
    specifier: ^4.17.1
    version: 4.17.1

devDependencies:
  eslint-plugin-x:
    specifier: ^1.0.0
    version: 1.0.0(eslint@8.0.0)

packages:

  /debug@2.6.9:
    resolution: {integrity: sha512-debug}
    dependencies:
      ms: 2.0.0
    dev: false

  /eslint-plugin-x@1.0.0(eslint@8.0.0):
    resolution: {integrity: sha512-epx}
    peerDependencies:
      eslint: ^8
    dependencies:
      debug: 2.6.9
    dev: true

  /express@4.17.1:
    resolution: {integrity: sha512-express}
    dependencies:
      debug: 2.6.9
    dev: false

  /ms@2.0.0:
    resolution: {integrity: sha512-ms}
    dev: false
"""


def test_pnpm_document_about_itself_is_skipped() -> None:
    tooling = """---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm: {specifier: 12.4.1, version: 12.4.1}
packages:
  pnpm@12.4.1: {resolution: {integrity: sha512-x}}
snapshots:
  pnpm@12.4.1: {}
---
"""
    both = parse_pnpm_lock(tooling + PNPM_V9, "pnpm-lock.yaml")
    assert both.packages.keys() == parse_pnpm_lock(PNPM_V9, "pnpm-lock.yaml").packages.keys()
    with pytest.raises(LockfileError):
        parse_pnpm_lock(f"{PNPM_V9}\n---\n{PNPM_V9}", "pnpm-lock.yaml")


def test_pnpm_v6_single_project() -> None:
    sg = merge([parse_pnpm_lock(PNPM_V6, "web/pnpm-lock.yaml")])
    assert _children(sg, "express", "4.17.1") == {"debug@2.6.9"}
    assert _node(sg, "ms", "2.0.0").depth == 3
    plugin = _node(sg, "eslint-plugin-x", "1.0.0")
    assert plugin.dev_only and plugin.integrity == "sha512-epx"  # v6 metadata keyed per peer set
    assert not _node(sg, "debug", "2.6.9").dev_only
    assert [n.name for n in sg.roots] == ["web"]


def test_pnpm_unsupported_and_invalid() -> None:
    with pytest.raises(LockfileError) as old:
        parse_pnpm_lock("lockfileVersion: 5.4\n", "pnpm-lock.yaml")
    assert old.value.unsupported
    with pytest.raises(LockfileError) as bad:
        parse_pnpm_lock("a: [unclosed", "pnpm-lock.yaml")
    assert not bad.value.unsupported
    with pytest.raises(LockfileError):  # YAML tags never construct objects
        parse_pnpm_lock("lockfileVersion: !!python/object:os.system x\n", "pnpm-lock.yaml")


# -- yarn -----------------------------------------------------------------------------

YARN_V1 = """\
# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@babel/code-frame@^7.0.0", "@babel/code-frame@^7.10.4":
  version "7.12.13"
  resolved "https://registry.yarnpkg.com/@babel/code-frame/-/code-frame-7.12.13.tgz#abc"
  integrity sha512-codeframe
  dependencies:
    "@babel/highlight" "^7.12.13"
  optionalDependencies:
    fsevents "^2.0.0"

"@babel/highlight@^7.12.13":
  version "7.13.10"
  resolved "https://registry.yarnpkg.com/@babel/highlight/-/highlight-7.13.10.tgz#def"
  integrity sha512-highlight
  dependencies:
    "@babel/code-frame" "^7.0.0"

lodash@^4.17.20:
  version "4.17.20"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#ghi"
  integrity sha512-lodash

mything@me/thing#v1:
  version "1.0.0"
  resolved "https://codeload.github.com/me/thing/tar.gz/0123456789abcdef"

"strip@npm:strip-ansi@^6.0.0":
  version "6.0.1"
  resolved "https://registry.yarnpkg.com/strip-ansi/-/strip-ansi-6.0.1.tgz#jkl"
  integrity sha512-strip
"""

YARN_ROOT = {
    "name": "yapp",
    "private": True,
    "workspaces": ["packages/*"],
    "dependencies": {
        "@babel/code-frame": "^7.10.4",
        "strip": "npm:strip-ansi@^6.0.0",
        "mything": "me/thing#v1",
    },
    "devDependencies": {"lodash": "^4.17.20"},
}
YARN_MEMBERS = {
    "packages/a": {"name": "a", "version": "0.0.1", "dependencies": {"lodash": "^4.17.20"}},
    "packages/b": {"name": "b", "dependencies": {"a": "^0.0.1", "gone": "^1.0.0"}},
    "tools/c": {"name": "c", "dependencies": {"left-pad": "1.0.0"}},  # not a workspace
}


def test_yarn_v1_workspaces_and_descriptors() -> None:
    graph = parse_yarn_lock(YARN_V1, "yarn.lock", YARN_ROOT, YARN_MEMBERS)
    sg = merge([graph])
    frame = _node(sg, "@babel/code-frame", "7.12.13")  # two descriptors, one node
    assert frame.is_direct and frame.integrity == "sha512-codeframe"
    assert frame.purl == "pkg:npm/%40babel/code-frame@7.12.13"
    assert _children(sg, "@babel/code-frame", "7.12.13") == {"@babel/highlight@7.13.10"}
    assert _children(sg, "@babel/highlight", "7.13.10") == {"@babel/code-frame@7.12.13"}  # cycle

    lodash = _node(sg, "lodash", "4.17.20")
    assert lodash.is_direct and not lodash.dev_only  # dev at the root, prod in packages/a
    assert _node(sg, "strip-ansi", "6.0.1").is_direct
    assert [n for n in sg.nodes.values() if n.name == "mything"][0].is_local

    # Workspace member "a" resolves by name; missing optional fsevents is not reported.
    assert _children(sg, "b", "0.0.0") == {"a@0.0.1"}
    assert graph.unresolved == ["workspace:packages/b -> gone@^1.0.0"]
    assert not any(n.name == "left-pad" for n in sg.nodes.values())


def test_yarn_berry_is_reported_unsupported() -> None:
    berry = (
        '__metadata:\n  version: 8\n  cacheKey: 10\n\n"lodash@npm:^4.17.20":\n  version: 4.17.20\n'
    )
    with pytest.raises(LockfileError) as exc:
        parse_yarn_lock(berry, "yarn.lock", {"name": "x"})
    assert exc.value.unsupported


def test_yarn_requires_package_json() -> None:
    with pytest.raises(LockfileError):
        parse_yarn_lock(YARN_V1, "yarn.lock", None)


# -- graph ----------------------------------------------------------------------------


def test_merge_deduplicates_across_lockfiles() -> None:
    a = parse_package_lock(json.dumps(NPM_V3), "a/package-lock.json", None)
    b = parse_package_lock(json.dumps(NPM_V3), "b/package-lock.json", None)
    sg = merge([a, b])
    express = _node(sg, "express", "4.17.1")
    assert express.sources == {"a/package-lock.json", "b/package-lock.json"}
    assert len(sg.roots) == 2
    assert sg.path_info(express.ident).count == 2


def test_path_enumeration_is_capped() -> None:
    """A layered graph with 2^12 paths stops counting at the cap and says so."""
    lock = LockGraph(lockfile="package-lock.json", tool="npm")
    lock.add(Package(key="", name="root", version="1.0.0", root=True, local=True, first_party=True))
    previous = [""]
    for layer in range(12):
        current = []
        for side in ("l", "r"):
            key = f"n{layer}{side}"
            lock.add(Package(key=key, name=key, version="1.0.0"))
            for p in previous:
                lock.link(p, key, "prod", None)
            current.append(key)
        previous = current
    lock.add(Package(key="leaf", name="leaf", version="1.0.0"))
    for p in previous:
        lock.link(p, "leaf", "prod", None)
    sg = merge([lock])
    info = sg.path_info(_node(sg, "leaf", "1.0.0").ident)
    assert info.truncated and info.count == MAX_PATHS_COUNTED
    assert len(info.shortest) == 14 and len(info.paths) == 50
