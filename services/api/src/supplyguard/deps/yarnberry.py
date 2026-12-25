"""yarn.lock of Yarn 2 and later ("Berry"), which is YAML and lists the workspaces too."""

import re
from typing import Any
from urllib.parse import unquote

import yaml

from supplyguard.deps.model import LockfileError, LockGraph, Package, is_registry_version

_Loader = getattr(yaml, "CBaseLoader", yaml.BaseLoader)  # every value stays text


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _split(descriptor: str) -> tuple[str, str]:
    at = descriptor.find("@", 1)
    return (descriptor[:at], descriptor[at + 1 :]) if at != -1 else (descriptor, "")


def _identity(resolution: str) -> tuple[str, str | None]:
    """(name, npm version or None) of what a resolution installs."""
    name, reference = _split(resolution)
    if reference.startswith("patch:"):  # a patched copy of a published version
        reference = _split(unquote(reference[6:].split("#")[0]))[1]
    if not reference.startswith("npm:"):
        return name, None
    version = re.split(r"::|#", reference[4:])[0]
    if (at := version.find("@", 1)) != -1:  # an alias: npm:real-name@1.2.3
        name, version = version[:at], version[at + 1 :]
    return name, version if is_registry_version(version) else None


def parse_yarn_berry_lock(text: str, path: str, manifests: dict[str, dict[str, Any]]) -> LockGraph:
    """`manifests`: package.json by directory ("." for the lockfile's own). The lockfile
    mixes development and other dependencies of a workspace."""
    try:
        data = yaml.load(text, Loader=_Loader)  # noqa: S506 - builds only text, lists, dicts
    except (yaml.YAMLError, RecursionError) as exc:
        raise LockfileError(f"{path} is not valid YAML") from exc
    entries = {k: v for k, v in _dict(data).items() if k != "__metadata" and isinstance(v, dict)}
    graph = LockGraph(lockfile=path, tool="yarn")
    by_descriptor: dict[str, str] = {}
    by_name: dict[str, list[str]] = {}
    parsed: list[tuple[str, dict[str, Any], str | None]] = []
    for header, entry in entries.items():
        resolution = str(entry.get("resolution") or "")
        name, reference = _split(resolution)
        if not name or not reference:
            raise LockfileError(f"{path} has an entry without a resolution")
        workspace = reference[10:] if reference.startswith("workspace:") else None
        if workspace is not None:
            package = Package(
                f"workspace:{workspace}", name, "0.0.0", True, workspace == ".", first_party=True
            )
        else:
            real, version = _identity(resolution)
            shown = version or str(entry.get("version") or reference)
            key = f"{real}@{version}" if version else resolution
            package = Package(key, real, shown, local=version is None)
        package = graph.add(package)
        for descriptor in header.split(","):
            by_descriptor[descriptor.strip()] = package.key
            by_name.setdefault(_split(descriptor.strip())[0], []).append(package.key)
        parsed.append((package.key, entry, workspace))
    if not graph.roots:
        raise LockfileError(f"{path} does not list the project itself")

    root = graph.roots[0].key
    for key, entry, workspace in parsed:
        manifest = manifests.get(workspace, {}) if workspace is not None else {}
        dev = (
            _dict(manifest.get("devDependencies")).keys()
            - _dict(manifest.get("dependencies")).keys()
            - _dict(manifest.get("optionalDependencies")).keys()
        )
        if workspace is not None and key != root:
            graph.link(root, key, "prod", "workspace")
        options = _dict(entry.get("dependenciesMeta"))
        for name, spec in _dict(entry.get("dependencies")).items():
            optional = _dict(options.get(name)).get("optional") == "true"
            child = by_descriptor.get(f"{name}@{spec}") or by_descriptor.get(f"{name}@npm:{spec}")
            if child is None and len(same := set(by_name.get(name, []))) == 1:
                child = same.pop()  # "resolutions" in package.json replaced the range
            if child is None:
                if not optional:
                    graph.unresolved.append(f"{key} -> {name}@{spec}")
                continue
            kind = "dev" if name in dev else "optional" if optional else "prod"
            graph.link(key, child, kind, str(spec))
    return graph
