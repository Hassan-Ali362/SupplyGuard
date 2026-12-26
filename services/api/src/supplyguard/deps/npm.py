"""package-lock.json / npm-shrinkwrap.json (lockfileVersion 1, 2 and 3).

v2/v3 list every installed package by its node_modules path. Edges are resolved the
way Node resolves `require()`: from the requiring package's own node_modules, then each
ancestor's, up to the project root. v1 nests packages instead; it is converted to the
same path scheme and resolved identically.
"""

import json
from typing import Any

from supplyguard.deps.model import LockfileError, LockGraph, Package, is_registry_version

_NM = "node_modules/"

# (manifest field, edge kind). devDependencies only matter for first-party packages.
_DEP_FIELDS = (
    ("dependencies", "prod"),
    ("optionalDependencies", "optional"),
    ("peerDependencies", "peer"),
    ("devDependencies", "dev"),
)


def parse_package_lock(text: str, path: str, package_json: dict[str, Any] | None) -> LockGraph:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LockfileError(f"{path} is not valid JSON") from exc
    if not isinstance(data, dict):
        raise LockfileError(f"{path} is not a package-lock object")

    version = data.get("lockfileVersion", 1)
    graph = LockGraph(lockfile=path, tool="npm")
    if isinstance(version, int) and version >= 2 and isinstance(data.get("packages"), dict):
        entries = data["packages"]
    elif version == 1 or "dependencies" in data:
        entries = _v1_to_paths(data, package_json)
        if not package_json:
            graph.notes.append(
                f"{path}: no package.json beside this v1 lockfile, so direct dependencies "
                "were inferred (top-level packages nothing else requires)"
            )
    else:
        raise LockfileError(f"{path}: unsupported lockfileVersion {version!r}")

    _build(graph, entries, data.get("name"))
    return graph


def _name_from_key(key: str) -> str:
    return key.rsplit(_NM, 1)[1] if _NM in key else key.rsplit("/", 1)[-1]


def _build(graph: LockGraph, entries: dict[str, Any], lock_name: str | None) -> None:
    root_entry = entries.get("", {})
    graph.add(
        Package(
            key="",
            name=root_entry.get("name") or lock_name or "(root)",
            version=root_entry.get("version") or "0.0.0",
            root=True,
            local=True,
            first_party=True,
        )
    )

    links: dict[str, str] = {}
    for key, entry in entries.items():
        if key == "" or not isinstance(entry, dict):
            continue
        if entry.get("link"):
            target = entry.get("resolved")
            if isinstance(target, str):
                links[key] = target
            continue
        in_node_modules = key.startswith(_NM) or f"/{_NM}" in key
        version = str(entry.get("version") or "")
        resolved = str(entry.get("resolved") or "")
        registry = (
            in_node_modules
            and is_registry_version(version)
            and not resolved.startswith(("git+", "git:", "file:", "github:"))
        )
        graph.add(
            Package(
                key=key,
                # `name` is present when the install name differs (npm aliases).
                name=entry.get("name") or _name_from_key(key),
                version=version or "0.0.0-local",
                local=not registry,
                first_party=not in_node_modules,
                optional=bool(entry.get("optional")),
                license=_license(entry.get("license")),
                integrity=entry.get("integrity"),
                inside=_container(entries, key),
            )
        )

    def resolve(from_key: str, name: str) -> str | None:
        base = from_key
        while True:
            candidate = f"{base}/{_NM}{name}" if base else f"{_NM}{name}"
            if candidate in graph.packages:
                return candidate
            if candidate in links:
                target = links[candidate]
                return target if target in graph.packages else None
            if not base:
                return None
            idx = base.rfind(f"/{_NM}")
            base = base[:idx] if idx != -1 else ""

    for key, entry in entries.items():
        if key in links or not isinstance(entry, dict) or key not in graph.packages:
            continue
        first_party = graph.packages[key].first_party
        peer_meta = entry.get("peerDependenciesMeta") or {}
        for field_name, kind in _DEP_FIELDS:
            if kind == "dev" and not first_party:
                continue
            for dep_name, spec in (entry.get(field_name) or {}).items():
                child = resolve(key, dep_name)
                if child is None:
                    optional = kind == "optional" or (
                        kind == "peer" and (peer_meta.get(dep_name) or {}).get("optional")
                    )
                    if not optional and kind != "peer":
                        graph.unresolved.append(f"{key or '(root)'} -> {dep_name}@{spec}")
                    continue
                graph.link(key, child, kind, str(spec))

    # Workspace members (non-node_modules entries) hang off the root.
    root_children = {e.child for e in graph.edges if e.parent == ""}
    for key in list(graph.packages):
        if key and not key.startswith(_NM) and f"/{_NM}" not in key and key not in root_children:
            graph.link("", key, "prod", "workspace")


def _container(entries: dict[str, Any], key: str) -> str | None:
    """The package that has this one in its download. What the project itself bundles is
    installed like anything else."""
    start = key
    while key and isinstance(entries.get(key), dict) and entries[key].get("inBundle"):
        key = key[: at - 1] if (at := key.rfind(f"/{_NM}") + 1) else ""
    return key if key and key != start else None


def _license(value: Any) -> str | None:
    if isinstance(value, str):
        return value[:256]
    if isinstance(value, dict) and isinstance(value.get("type"), str):
        return value["type"][:256]
    return None


def _v1_to_paths(data: dict[str, Any], package_json: dict[str, Any] | None) -> dict[str, Any]:
    """Flatten v1's nested `dependencies` into v2-style node_modules paths."""
    entries: dict[str, Any] = {}
    root: dict[str, Any] = {"name": data.get("name"), "version": data.get("version")}
    if package_json:
        for field_name, _ in _DEP_FIELDS:
            if isinstance(package_json.get(field_name), dict):
                root[field_name] = package_json[field_name]
    entries[""] = root

    stack: list[tuple[str, dict[str, Any]]] = [("", data.get("dependencies") or {})]
    while stack:
        prefix, deps = stack.pop()
        for name, info in deps.items():
            if not isinstance(info, dict):
                continue
            key = f"{prefix}/{_NM}{name}" if prefix else f"{_NM}{name}"
            entries[key] = {
                "version": info.get("version"),
                "resolved": info.get("resolved"),
                "integrity": info.get("integrity"),
                "optional": info.get("optional"),
                "inBundle": info.get("bundled"),
                "dependencies": info.get("requires") or {},
            }
            if isinstance(info.get("dependencies"), dict):
                stack.append((key, info["dependencies"]))

    if not package_json:
        # Without package.json, v1 does not say which packages are direct. Treat
        # top-level packages that nothing else requires as direct, and say so.
        required = {n for e in entries.values() for n in (e.get("dependencies") or {})}
        root["dependencies"] = {
            k[len(_NM) :]: "*"
            for k in entries
            if k.startswith(_NM) and k.count(_NM) == 1 and k[len(_NM) :] not in required
        }
    return entries
