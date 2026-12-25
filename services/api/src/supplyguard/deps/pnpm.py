"""pnpm-lock.yaml, lockfile versions 6.x and 9.x.

Every importer (the project root and each workspace package) becomes a root. Peer
dependency suffixes such as `18.2.0(react@18.2.0)` select a snapshot but do not change
the package identity, so `react-dom@18.2.0` is one node however many peer variants exist.

Parsing uses yaml.safe_load (no object construction). PyYAML shares aliased nodes by
reference, and only fixed-depth fields are read, so alias "bombs" cannot expand here.
"""

import posixpath
from typing import Any

import yaml

from supplyguard.deps.model import (
    LockfileError,
    LockGraph,
    Package,
    is_registry_version,
    split_name_version,
)

_Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

_IMPORTER_FIELDS = (
    ("dependencies", "prod"),
    ("optionalDependencies", "optional"),
    ("devDependencies", "dev"),
)
_SNAPSHOT_FIELDS = (("dependencies", "prod"), ("optionalDependencies", "optional"))


def _strip_peers(version: str) -> str:
    return version.split("(", 1)[0]


def _is_tooling(document: Any) -> bool:
    importers = document.get("importers") if isinstance(document, dict) else None
    root = importers.get(".") if isinstance(importers, dict) else None
    return isinstance(root, dict) and "packageManagerDependencies" in root


def parse_pnpm_lock(text: str, path: str) -> LockGraph:
    try:
        documents = list(yaml.load_all(text, Loader=_Loader))  # SafeLoader variant
    except yaml.YAMLError as exc:
        raise LockfileError(f"{path} is not valid YAML") from exc
    if len(documents) > 1:
        # Newer pnpm puts a document about itself (its own version, config dependencies) in
        # front of the project's. Those are tools for the developer, not project packages.
        documents = [d for d in documents if not _is_tooling(d)]
    data = documents[0] if len(documents) == 1 else None
    if not isinstance(data, dict):
        raise LockfileError(f"{path} is not a pnpm lockfile")

    raw_version = str(data.get("lockfileVersion", ""))
    try:
        major = int(float(raw_version.strip("'\"")))
    except ValueError as exc:
        raise LockfileError(f"{path}: unrecognised lockfileVersion {raw_version!r}") from exc
    if major not in (6, 9):
        raise LockfileError(
            f"{path}: pnpm lockfile version {raw_version} is not supported yet (6.x and 9.x are)",
            unsupported=True,
        )

    graph = LockGraph(lockfile=path, tool="pnpm")
    packages = data.get("packages") or {}
    # v9 splits metadata (packages) from the dependency graph (snapshots); v6 keeps both
    # in `packages`, keyed with a leading slash.
    snapshots = (data.get("snapshots") or {}) if major == 9 else packages
    visit: list[tuple[str, str, str]] = []  # (graph key, name, version incl. peers)

    def snapshot_key(name: str, version: str) -> str:
        return f"{name}@{version}" if major == 9 else f"/{name}@{version}"

    def meta(name: str, version: str) -> dict[str, Any]:
        # v9 keys metadata without peer suffixes; v6 keys it per peer variant.
        base = _strip_peers(version)
        if major == 9:
            return packages.get(f"{name}@{base}") or {}
        return packages.get(f"/{name}@{version}") or packages.get(f"/{name}@{base}") or {}

    def node_for(name: str, version: str, importer_dir: str) -> str:
        """Create (if needed) and return the graph key for a resolved dependency."""
        if version.startswith(("link:", "file:")):
            target = posixpath.normpath(posixpath.join(importer_dir, version.split(":", 1)[1]))
            if f"importer:{target}" in graph.packages:  # a workspace member
                return f"importer:{target}"
            key = f"local:{target}"
            graph.add(Package(key=key, name=name, version=version, local=True, first_party=True))
            return key
        # Aliases name the real package: `/other@1.0.0` (v6) or `other@1.0.0` (v9).
        # Only the part before any peer suffix can carry the name.
        version = version.removeprefix("npm:").removeprefix("/")
        base = _strip_peers(version)
        if "@" in base.lstrip("@"):
            name, real = split_name_version(base)
            version, base = real + version[len(base) :], real
        key = f"{name}@{base}"
        info = meta(name, version)
        resolution = info.get("resolution") or {}
        graph.add(
            Package(
                key=key,
                name=name,
                version=base,
                # Git, tarball-URL and directory resolutions are not registry
                # packages; their "version" is a URL or path, or the resolution says so.
                local=not is_registry_version(base)
                or "repo" in resolution
                or resolution.get("type") in ("git", "directory"),
                optional=bool(info.get("optional")),
                license=info.get("license") if isinstance(info.get("license"), str) else None,
                integrity=resolution.get("integrity"),
            )
        )
        visit.append((key, name, version))
        return key

    importers = data.get("importers")
    if not isinstance(importers, dict):  # single-project v6 lockfile
        importers = {".": {f: data.get(f) for f, _ in _IMPORTER_FIELDS}}

    for importer_dir in importers:
        graph.add(
            Package(
                key=f"importer:{importer_dir}",
                name=importer_dir,
                version="0.0.0",
                root=importer_dir == ".",
                local=True,
                first_party=True,
            )
        )
        if importer_dir != ".":
            graph.link("importer:.", f"importer:{importer_dir}", "prod", "workspace")

    for importer_dir, importer in importers.items():
        root_key = f"importer:{importer_dir}"
        for field_name, kind in _IMPORTER_FIELDS:
            for dep_name, dep in ((importer or {}).get(field_name) or {}).items():
                if isinstance(dep, dict):
                    spec, version = dep.get("specifier"), str(dep.get("version", ""))
                else:  # older v6 shape: plain version string
                    spec, version = None, str(dep)
                if not version:
                    graph.unresolved.append(f"{importer_dir} -> {dep_name}")
                    continue
                child = node_for(dep_name, version, importer_dir)
                graph.link(root_key, child, kind, spec)

    seen: set[str] = set()
    while visit:
        key, name, version = visit.pop()
        snap_id = f"{key}|{version}"
        if snap_id in seen:
            continue
        seen.add(snap_id)
        snapshot = snapshots.get(snapshot_key(name, version))
        if snapshot is None:
            continue
        for field_name, kind in _SNAPSHOT_FIELDS:
            for dep_name, dep_version in (snapshot.get(field_name) or {}).items():
                child = node_for(dep_name, str(dep_version), ".")
                graph.link(key, child, kind, None)

    return graph
