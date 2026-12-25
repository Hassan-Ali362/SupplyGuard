""".NET: packages.lock.json, packages.config and project files.

A project file names only direct packages. NuGet installs exactly the version it asks
for, but what those packages bring in is only known from packages.lock.json."""

import json
import posixpath
import re
from collections.abc import Callable
from typing import Any
from xml.etree import ElementTree

from supplyguard.deps.maven import parse_xml
from supplyguard.deps.model import LockfileError, LockGraph, Package
from supplyguard.intel import versions

ROOT = "."
_TEST_SDK = "microsoft.net.test.sdk"  # only test projects refer to it
_PROPERTY = re.compile(r"\$\(([\w.]+)\)")


def _graph(path: str, name: str) -> LockGraph:
    graph = LockGraph(path, "nuget", ecosystem="nuget")
    graph.add(Package(ROOT, name, "0.0.0", local=True, root=True, first_party=True))
    return graph


def _add(graph: LockGraph, name: str, version: str) -> Package:
    known = versions.parse_nuget(version) is not None
    return graph.add(Package(f"{name.lower()}@{version}", name, version, local=not known))


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def parse_packages_lock(text: str, path: str) -> LockGraph:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise LockfileError(f"{path} is not valid JSON") from exc
    frameworks = _dict(data).get("dependencies")
    if not isinstance(frameworks, dict):
        raise LockfileError(f"{path} is not a NuGet lockfile")
    graph = _graph(path, "")
    for entries in frameworks.values():  # one list per target framework
        keys: dict[str, str] = {}
        entries = {str(k): v for k, v in _dict(entries).items() if isinstance(v, dict)}
        is_test = _TEST_SDK in map(str.lower, entries)
        for name, entry in entries.items():
            if entry.get("type") == "Project":
                package = graph.add(
                    Package(f"project:{name.lower()}", name, "0.0.0", local=True, first_party=True)
                )
                graph.link(ROOT, package.key, "prod", "project")
            elif isinstance(entry.get("resolved"), str):
                package = _add(graph, name, entry["resolved"])
                if isinstance(entry.get("contentHash"), str):
                    package.integrity = f"sha512-{entry['contentHash']}"
            else:
                raise LockfileError(f"{path} has a package without a version")
            keys[name.lower()] = package.key
        for name, entry in entries.items():
            key = keys[name.lower()]
            if entry.get("type") == "Direct":
                graph.link(ROOT, key, "dev" if is_test else "prod", str(entry.get("requested")))
            for child, spec in _dict(entry.get("dependencies")).items():
                if (target := keys.get(child.lower())) is not None:
                    graph.link(key, target, "prod", str(spec))
                else:
                    graph.unresolved.append(f"{name} -> {child}")
        reached = {e.child for e in graph.edges}
        for key in keys.values():
            if key not in reached:
                graph.link(ROOT, key, "indirect-dev" if is_test else "indirect", None)
    return graph


def parse_packages_config(text: str, path: str) -> LockGraph:
    """The older format: every installed package, without what brings it in."""
    root = parse_xml(text, path)
    if root.tag != "packages":
        raise LockfileError(f"{path} is not a NuGet packages.config")
    graph = _graph(path, "")
    for entry in root.findall("package"):
        name, version = entry.get("id"), entry.get("version")
        if not name or not version:
            raise LockfileError(f"{path} has a package without a name or version")
        dev = entry.get("developmentDependency", "").lower() == "true"
        graph.link(
            ROOT, _add(graph, name, version).key, "indirect-dev" if dev else "indirect", None
        )
    return graph


def _nearest(path: str, name: str, read: Callable[[str], str | None]) -> ElementTree.Element | None:
    """MSBuild uses the closest such file in the project's directory or above it."""
    directory = posixpath.dirname(path)
    while True:
        candidate = posixpath.join(directory, name)
        if (text := read(candidate)) is not None:
            return parse_xml(text.lstrip("\ufeff"), candidate)
        if not directory:
            return None
        directory = posixpath.dirname(directory)


def parse_project(text: str, path: str, read: Callable[[str], str | None]) -> LockGraph:
    project = parse_xml(text, path)
    if project.tag != "Project":
        raise LockfileError(f"{path} is not a .NET project file")
    shared = [
        e
        for name in ("Directory.Build.props", "Directory.Packages.props", "Directory.Build.targets")
        if (e := _nearest(path, name, read)) is not None
    ]
    files = [*shared, project]
    properties: dict[str, str] = {}
    for element in files:
        for group in element.iter("PropertyGroup"):
            properties |= {p.tag.lower(): (p.text or "").strip() for p in group}

    def filled(value: str | None) -> str | None:
        for _ in range(10):
            if not value or "$(" not in value:
                break
            value = _PROPERTY.sub(lambda m: properties.get(m.group(1).lower(), "?"), value)
        return value.strip() if value else None

    def version_of(item: ElementTree.Element) -> str | None:
        for key in ("VersionOverride", "Version"):
            if value := item.get(key) or item.findtext(key):
                return filled(value)
        return None

    central = {
        (item.get("Include") or item.get("Update") or "").lower(): version_of(item)
        for element in files
        for item in element.iter("PackageVersion")
    }
    items = [i for element in files for i in element.iter("PackageReference")]
    items += [i for element in shared for i in element.iter("GlobalPackageReference")]
    names = {(i.get("Include") or "").lower() for i in items}
    is_test = _TEST_SDK in names or properties.get("istestproject", "").lower() == "true"

    graph = _graph(path, posixpath.splitext(posixpath.basename(path))[0])
    for item in items:
        name = filled(item.get("Include"))
        if not name:
            continue
        spec = version_of(item) or central.get(name.lower())
        exact = re.fullmatch(r"\[([^,\[\]()]+)\]", spec or "")
        version = exact.group(1).strip() if exact else spec
        if version is None or versions.parse_nuget(version) is None:
            graph.unpinned.append(f"{name} {spec or '(no version found)'}")
            continue
        private = item.get("PrivateAssets") or item.findtext("PrivateAssets") or ""
        dev = is_test or private.strip().lower() == "all" or item.tag == "GlobalPackageReference"
        graph.link(ROOT, _add(graph, name, version).key, "dev" if dev else "prod", spec)
    if len(graph.packages) > 1:
        graph.incomplete = (
            f"{path} names only direct packages; what they bring in was not checked. A "
            "packages.lock.json (RestorePackagesWithLockFile) makes the result complete"
        )
    return graph
