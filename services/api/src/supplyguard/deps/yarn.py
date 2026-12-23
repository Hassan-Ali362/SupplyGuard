"""yarn.lock, Yarn Classic (v1) format.

A v1 lockfile maps one or more descriptors ("name@range") to a resolved package. It does
not list the project's own dependencies, so roots come from package.json, and from the
package.json of each workspace member when the root declares `workspaces`. Yarn Berry
(v2+) lockfiles are a different format and are reported as not yet supported.
"""

import fnmatch
import posixpath
import re
from typing import Any

from supplyguard.deps.model import LockfileError, LockGraph, Package, is_registry_version

_FIELDS = (
    ("dependencies", "prod"),
    ("optionalDependencies", "optional"),
    ("devDependencies", "dev"),
)
_NON_REGISTRY_PREFIXES = (
    "file:",
    "link:",
    "portal:",
    "git:",
    "git+",
    "git@",
    "github:",
    "gitlab:",
    "bitbucket:",
    "http:",
    "https:",
    "workspace:",
)
_KV = re.compile(r'^("(?:[^"\\]|\\.)*"|[^\s"]+)\s+(.*)$')


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return value


def _split_descriptor(descriptor: str) -> tuple[str, str]:
    """'@scope/a@^1' -> ('@scope/a', '^1'); 'a@npm:b@^1' -> ('a', 'npm:b@^1')."""
    at = descriptor.find("@", 1)
    if at == -1:
        return descriptor, ""
    return descriptor[:at], descriptor[at + 1 :]


def _parse_entries(text: str, path: str) -> dict[str, dict[str, Any]]:
    """Return {descriptor: entry}; descriptors sharing a header share one entry dict."""
    entries: dict[str, dict[str, Any]] = {}
    current: dict[str, Any] | None = None
    block: dict[str, str] | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if indent == 0:
            if not body.endswith(":"):
                raise LockfileError(f"{path}:{lineno}: unexpected top-level line")
            current, block = {}, None
            for descriptor in body[:-1].split(","):
                if descriptor.strip():
                    entries[_unquote(descriptor)] = current
            continue
        if current is None:
            raise LockfileError(f"{path}:{lineno}: field outside of an entry")
        if indent == 2:
            if body.endswith(":"):
                block = {}
                current[_unquote(body[:-1])] = block
                continue
            block = None
            match = _KV.match(body)
            if match:
                current[_unquote(match.group(1))] = _unquote(match.group(2))
            continue
        if indent >= 4 and block is not None:
            match = _KV.match(body)
            if match:
                block[_unquote(match.group(1))] = _unquote(match.group(2))
    return entries


def _is_registry(range_: str, version: str) -> bool:
    if range_.startswith("npm:"):  # alias: judge the range after "npm:real-name@"
        target = range_[4:]
        at = target.find("@", 1)
        range_ = target[at + 1 :] if at != -1 else ""
    if range_.startswith(_NON_REGISTRY_PREFIXES):
        return False
    if "/" in range_:  # GitHub shorthand "user/repo#ref"
        return False
    return is_registry_version(version)


def _workspace_patterns(package_json: dict[str, Any]) -> list[str]:
    ws = package_json.get("workspaces")
    if isinstance(ws, dict):
        ws = ws.get("packages")
    if not isinstance(ws, list):
        return []
    return [p.strip("/").removeprefix("./") for p in ws if isinstance(p, str)]


def parse_yarn_lock(
    text: str,
    path: str,
    package_json: dict[str, Any] | None,
    nested_manifests: dict[str, dict[str, Any]] | None = None,
) -> LockGraph:
    """`nested_manifests` maps directories (relative to the lockfile's directory) to
    their parsed package.json, for workspace members."""
    head = text[:4096]
    if "__metadata:" in head:
        raise LockfileError(
            f"{path}: Yarn Berry (v2+) lockfiles are not supported yet; "
            "only Yarn Classic (v1) lockfiles are analysed",
            unsupported=True,
        )
    if package_json is None:
        raise LockfileError(f"{path}: no readable package.json beside yarn.lock")

    entries = _parse_entries(text, path)
    graph = LockGraph(lockfile=path, tool="yarn")

    # Roots: the project and, when it declares workspaces, each matching member.
    roots: dict[str, dict[str, Any]] = {".": package_json}
    patterns = _workspace_patterns(package_json)
    for rel_dir, manifest in (nested_manifests or {}).items():
        if any(fnmatch.fnmatchcase(rel_dir, p) for p in patterns):
            roots[rel_dir] = manifest
    members = {
        m.get("name"): f"workspace:{d}"
        for d, m in roots.items()
        if d != "." and isinstance(m.get("name"), str)
    }
    for rel_dir, manifest in roots.items():
        graph.add(
            Package(
                key=f"workspace:{rel_dir}",
                name=str(manifest.get("name") or posixpath.basename(rel_dir) or "(root)"),
                version=str(manifest.get("version") or "0.0.0"),
                root=rel_dir == ".",
                local=True,
                first_party=True,
            )
        )
    if len(roots) > 1:
        for rel_dir in roots:
            if rel_dir != ".":
                graph.link("workspace:.", f"workspace:{rel_dir}", "prod", "workspace")

    nodes_by_entry: dict[int, str] = {}
    visit: list[tuple[str, dict[str, Any]]] = []

    def resolve(name: str, range_: str, parent: str) -> str | None:
        entry = entries.get(f"{name}@{range_}")
        if entry is None:
            if name in members:  # yarn v1 omits workspace members from the lockfile
                return members[name]
            graph.unresolved.append(f"{parent} -> {name}@{range_}")
            return None
        key = nodes_by_entry.get(id(entry))
        if key is not None:
            return key
        real_name = name
        if range_.startswith("npm:"):
            alias_target = range_[4:]
            at = alias_target.find("@", 1)
            real_name = alias_target[:at] if at != -1 else alias_target
        version = str(entry.get("version") or "")
        registry = _is_registry(range_, version)
        key = f"{real_name}@{version}" if registry else f"{real_name}@{range_}"
        graph.add(
            Package(
                key=key,
                name=real_name,
                version=version or range_,
                local=not registry,
                integrity=entry.get("integrity")
                if isinstance(entry.get("integrity"), str)
                else None,
            )
        )
        nodes_by_entry[id(entry)] = key
        visit.append((key, entry))
        return key

    for rel_dir, manifest in roots.items():
        root_key = f"workspace:{rel_dir}"
        for field_name, kind in _FIELDS:
            deps = manifest.get(field_name)
            if not isinstance(deps, dict):
                continue
            for name, range_ in deps.items():
                child = resolve(str(name), str(range_), root_key)
                if child is not None:
                    graph.link(root_key, child, kind, str(range_))

    seen: set[str] = set()
    while visit:
        key, entry = visit.pop()
        if key in seen:
            continue
        seen.add(key)
        for field_name, kind in _FIELDS[:2]:
            deps = entry.get(field_name)
            if not isinstance(deps, dict):
                continue
            for name, range_ in deps.items():
                optional = kind == "optional"
                before = len(graph.unresolved)
                child = resolve(name, range_, key)
                if child is None:
                    if optional:  # platform-specific optional deps may be absent
                        del graph.unresolved[before:]
                    continue
                graph.link(key, child, kind, range_)

    return graph
