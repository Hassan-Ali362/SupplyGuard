"""PHP: composer.lock."""

import json
from typing import Any

from supplyguard.deps.model import LockfileError, LockGraph, Package
from supplyguard.intel import versions

ROOT = "."
_PACKAGIST = ("https://packagist.org/", "http://packagist.org/")


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}  # PHP writes an empty object as []


def required(manifest: dict[str, Any] | None, field: str) -> dict[str, str]:
    """Packages a composer.json asks for, without PHP itself and its extensions."""
    return {k.lower(): str(v) for k, v in _dict(_dict(manifest).get(field)).items() if "/" in k}


def parse_composer_lock(text: str, path: str, manifest: dict[str, Any] | None) -> LockGraph:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise LockfileError(f"{path} is not valid JSON") from exc
    if not isinstance(data, dict) or not isinstance(data.get("packages"), list):
        raise LockfileError(f"{path} is not a composer.lock")
    graph = LockGraph(path, "composer", ecosystem="packagist")
    name = _dict(manifest).get("name")
    graph.add(
        Package(ROOT, name if isinstance(name, str) else "", "0.0.0", True, True, first_party=True)
    )

    entries: list[tuple[Package, dict[str, Any], bool]] = []
    by_name: dict[str, str] = {}
    provided: dict[str, str] = {}
    for section, dev in (("packages", False), ("packages-dev", True)):
        for entry in data.get(section) or []:
            entry = _dict(entry)
            name, version = entry.get("name"), entry.get("version")
            if not isinstance(name, str) or not isinstance(version, str):
                raise LockfileError(f"{path} has a package without a name or version")
            own = _dict(entry.get("dist")).get("type") == "path"
            # Private repositories and branches: Packagist advisories say nothing about them.
            public = str(entry.get("notification-url", "")).startswith(_PACKAGIST)
            local = own or not public or versions.parse_composer(version) is None
            licences = [x for x in entry.get("license") or [] if isinstance(x, str)]
            package = graph.add(
                Package(
                    name.lower(),
                    name.lower(),
                    version,
                    local=local,
                    first_party=own,
                    license=" OR ".join(licences)[:256] or None,
                )
            )
            entries.append((package, entry, dev))
            by_name[name.lower()] = package.key
            for field in ("replace", "provide"):  # e.g. laravel/framework stands for its parts
                for other in _dict(entry.get(field)):
                    provided.setdefault(other.lower(), package.key)

    has_parent: set[str] = set()

    def link(parent: str, wanted: dict[str, str], kind: str) -> None:
        for name, spec in wanted.items():
            child = by_name.get(name) or provided.get(name)
            if child is None:
                graph.unresolved.append(f"{parent} -> {name}@{spec}")
            elif child != parent:
                # A range for a package that another stands in for says nothing about its version.
                graph.link(parent, child, kind, spec if name in by_name else None)
                has_parent.add(child)

    for package, entry, _ in entries:
        needs = required(entry, "require")
        own = {n: package.version if s == "self.version" else s for n, s in needs.items()}
        link(package.key, own, "prod")
    link(ROOT, required(manifest, "require"), "prod")
    link(ROOT, required(manifest, "require-dev"), "dev")
    for package, _, dev in entries:
        if package.key not in has_parent:
            graph.link(ROOT, package.key, "indirect-dev" if dev else "indirect", None)
    if manifest is None:
        graph.notes.append(
            f"{path}: no readable composer.json beside it, so direct dependencies are not marked"
        )
    return graph
