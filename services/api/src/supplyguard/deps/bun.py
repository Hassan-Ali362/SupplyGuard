"""bun.lock (Bun 1.2 and later): JSON with comments and trailing commas."""

import json
import re
from typing import Any

from supplyguard.deps.model import LockfileError, LockGraph, Package, is_registry_version

_FIELDS = (
    ("dependencies", "prod"),
    ("optionalDependencies", "optional"),
    ("devDependencies", "dev"),
    ("peerDependencies", "peer"),
)
# Strings are matched first, so nothing inside one is touched.
_EXTRAS = re.compile(r'("(?:[^"\\]|\\.)*")|//[^\n]*|/\*.*?\*/|,(?=\s*[}\]])', re.DOTALL)
_SEGMENT = re.compile(r"(?:@[^/]+/)?[^/]+")


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def parse_bun_lock(text: str, path: str) -> LockGraph:
    try:
        data = json.loads(_EXTRAS.sub(lambda m: m.group(1) or "", text))
    except (ValueError, RecursionError) as exc:
        raise LockfileError(f"{path} could not be read as a Bun lockfile") from exc
    workspaces, packages = _dict(data).get("workspaces"), _dict(data).get("packages")
    if not isinstance(workspaces, dict) or "" not in workspaces:
        raise LockfileError(f"{path} is not a Bun lockfile")
    if data.get("lockfileVersion") not in (0, 1):
        raise LockfileError(
            f"{path}: Bun lockfile version {data.get('lockfileVersion')} is not supported yet",
            unsupported=True,
        )

    graph = LockGraph(lockfile=path, tool="bun")
    members: dict[str, str] = {}  # workspace directory -> key
    for directory, info in workspaces.items():
        name = _dict(info).get("name")
        package = graph.add(
            Package(
                f"workspace:{directory}",
                name if isinstance(name, str) else directory,
                "0.0.0",
                local=True,
                root=directory == "",
                first_party=True,
            )
        )
        members[directory] = package.key

    # "a" is the shared copy of a package; "b/a" the one only b uses.
    installed: dict[str, str] = {}
    wants: dict[str, dict[str, Any]] = {}
    for place, item in _dict(packages).items():
        if not isinstance(item, list) or not item or not isinstance(item[0], str):
            raise LockfileError(f"{path} has a package that could not be read")
        at = item[0].find("@", 1)
        name, version = (item[0][:at], item[0][at + 1 :]) if at != -1 else (item[0], "")
        if version.startswith("workspace:"):
            installed[place] = members.get(version[10:].removeprefix("./"), "")
            continue
        registry = is_registry_version(version)
        checksum = item[-1] if registry and isinstance(item[-1], str) and "-" in item[-1] else None
        package = graph.add(Package(item[0], name, version, local=not registry, integrity=checksum))
        installed[place] = package.key
        wants[place] = next((x for x in item[1:] if isinstance(x, dict)), {})

    def resolve(place: str, name: str) -> str | None:
        parts = _SEGMENT.findall(place)
        while True:
            candidate = "/".join([*parts, name])
            if candidate in installed:
                return installed[candidate] or None
            if not parts:
                return None
            parts.pop()

    def link(parent: str, place: str, info: dict[str, Any], own: bool) -> None:
        optional_peers = info.get("optionalPeers") or []
        for field, kind in _FIELDS:
            if kind == "dev" and not own:
                continue
            for name, spec in _dict(info.get(field)).items():
                child = resolve(place, name)
                if child is not None:
                    graph.link(parent, child, kind, str(spec))
                elif kind in ("prod", "dev") and name not in optional_peers:
                    graph.unresolved.append(f"{parent} -> {name}@{spec}")

    for directory, key in members.items():
        info = _dict(workspaces[directory])
        link(key, "" if directory == "" else graph.packages[key].name, info, True)
        if directory:
            graph.link(members[""], key, "prod", "workspace")
    for place, info in wants.items():
        link(installed[place], place, info, False)
    return graph
