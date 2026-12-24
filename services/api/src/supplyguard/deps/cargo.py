"""Cargo.lock parser.

Cargo.lock covers every platform and optional feature, so it can list crates that a given
build does not use. It does not mark development dependencies; those come from the
Cargo.toml files of the project's own crates.
"""

import re
import tomllib
from typing import Any

from supplyguard.deps.model import LockfileError, LockGraph, Package
from supplyguard.intel import semver

ROOT = "."
_CRATES_IO = (
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
)
_REFERENCE = re.compile(r"^(\S+)(?: (\S+))?(?: \((.+)\))?$")
_KIND_RANK = {"prod": 0, "optional": 1, "dev": 2}


def _table(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def crate_name(manifest: dict[str, Any] | None) -> str | None:
    name = _table(_table(manifest).get("package")).get("name")
    return name if isinstance(name, str) else None


def declared_kinds(manifest: dict[str, Any], workspace: dict[str, Any]) -> dict[str, str]:
    """{crate name: prod | optional | dev} as one Cargo.toml declares them. Build
    dependencies count as prod: they run while the shipped binary is built."""
    shared = _table(_table(workspace.get("workspace")).get("dependencies"))
    out: dict[str, str] = {}
    for scope in (manifest, *(_table(t) for t in _table(manifest.get("target")).values())):
        for section, kind in (
            ("dependencies", "prod"),
            ("build-dependencies", "prod"),
            ("dev-dependencies", "dev"),
        ):
            table = scope.get(section) or scope.get(section.replace("-", "_"))
            for key, spec in _table(table).items():
                spec = _table(spec)
                source = _table(shared.get(key)) if spec.get("workspace") is True else spec
                renamed = source.get("package")
                name = renamed if isinstance(renamed, str) else key
                actual = "optional" if kind == "prod" and spec.get("optional") is True else kind
                if name not in out or _KIND_RANK[actual] < _KIND_RANK[out[name]]:
                    out[name] = actual
    return out


def parse_cargo_lock(text: str, path: str, manifests: list[dict[str, Any]]) -> LockGraph:
    """`manifests`: the Cargo.toml beside the lockfile first, then those below it."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise LockfileError(f"{path} is not valid TOML") from exc
    entries = _list(data.get("package"))
    if isinstance(data.get("root"), dict):  # before Cargo 0.17
        entries = [data["root"], *entries]
    if not entries and "version" not in data:
        raise LockfileError(f"{path} has no package list")

    graph = LockGraph(path, "cargo", ecosystem="cargo")
    workspace = manifests[0] if manifests else {}
    own = [e for e in entries if isinstance(e, dict) and "source" not in e]
    root_name = crate_name(workspace) or (own[0].get("name") if len(own) == 1 else None)
    graph.add(Package(ROOT, root_name or "", "0.0.0", local=True, root=True, first_party=True))

    by_name: dict[str, list[tuple[Package, str | None]]] = {}
    parsed: list[tuple[Package, dict[str, Any]]] = []
    for entry in entries:
        name, version = _table(entry).get("name"), _table(entry).get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise LockfileError(f"{path} has a package without a name or version")
        source = entry.get("source")
        first_party = source is None
        if first_party and name == root_name:
            package = graph.packages[ROOT]
        else:
            # Git crates and other registries: crates.io advisories say nothing about them.
            local = source not in _CRATES_IO or semver.parse(version) is None
            checksum = entry.get("checksum")
            package = graph.add(
                Package(
                    f"{name}@{version}" + (f"#{source}" if local and source else ""),
                    name,
                    version,
                    local=local,
                    first_party=first_party,
                    integrity=f"sha256:{checksum}" if isinstance(checksum, str) else None,
                )
            )
        by_name.setdefault(name, []).append((package, source))
        parsed.append((package, entry))

    kinds = {
        name: declared_kinds(m, workspace) for m in manifests if (name := crate_name(m)) is not None
    }
    has_parent: set[str] = set()
    for package, entry in parsed:
        declared = kinds.get(root_name or "" if package.root else package.name, {})
        for reference in _list(entry.get("dependencies")):
            m = _REFERENCE.match(reference) if isinstance(reference, str) else None
            if m is None:
                raise LockfileError(f"{path} has a dependency that could not be read")
            name, version, source = m.groups()
            matches = [
                p
                for p, src in by_name.get(name, [])
                if version in (None, p.version) and (source is None or source == src)
            ]
            if not matches:
                graph.unresolved.append(f"{package.name} -> {reference}")
            for child in matches:
                kind = declared.get(name, "prod") if package.first_party else "prod"
                graph.link(package.key, child.key, kind, None)
                has_parent.add(child.key)
    for package, _ in parsed:
        if package.first_party and not package.root:
            graph.link(ROOT, package.key, "prod", "workspace")
        elif not package.root and package.key not in has_parent:
            graph.link(ROOT, package.key, "indirect", None)
    if own and not all(e.get("name") in kinds for e in own):
        graph.notes.append(
            f"{path}: some of the project's Cargo.toml files could not be read, so their "
            "development dependencies are shown as production ones"
        )
    return graph
