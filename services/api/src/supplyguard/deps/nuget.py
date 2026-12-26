""".NET: packages.lock.json, packages.config and project files.

A project file names only direct packages. NuGet installs exactly the version it asks
for, but what those packages bring in is only known from packages.lock.json."""

import json
import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass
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


SHARED = ("Directory.Build.props", "Directory.Packages.props", "Directory.Build.targets")
PROJECT_FILES = (".csproj", ".fsproj", ".vbproj")


def _nearest(path: str, name: str, read: Callable[[str], str | None]) -> str | None:
    """MSBuild uses the closest such file in the project's directory or above it."""
    directory = posixpath.dirname(path)
    while True:
        candidate = posixpath.join(directory, name)
        if read(candidate) is not None:
            return candidate
        if not directory:
            return None
        directory = posixpath.dirname(directory)


@dataclass
class ProjectFile:
    """A project file together with the shared files that apply to it."""

    path: str
    shared: list[str]  # those shared files, by path
    properties: dict[str, str]
    items: list[tuple[str, str | None, bool]]  # package, version asked for, development only
    central: bool  # versions are kept in Directory.Packages.props
    references: list[str]  # other projects, by path

    def fill(self, value: str | None) -> str | None:
        for _ in range(10):
            if not value or "$(" not in value:
                break
            value = _PROPERTY.sub(lambda m: self.properties.get(m.group(1).lower(), "?"), value)
        return value.strip() if value else None

    @property
    def names(self) -> set[str]:
        """What lockfiles of other projects may call this one."""
        own = (self.fill(self.properties.get(k)) for k in ("assemblyname", "packageid"))
        stem = posixpath.splitext(posixpath.basename(self.path))[0]
        return {n.lower() for n in (stem, *own) if n}

    @property
    def frameworks(self) -> list[str]:
        value = self.properties.get("targetframeworks") or self.properties.get("targetframework")
        if not value and (old := self.properties.get("targetframeworkversion")):
            value = f".NETFramework,Version={old}"
        return [f.strip() for f in (self.fill(value) or "").split(";") if f.strip()]


def read_project(text: str, path: str, read: Callable[[str], str | None]) -> ProjectFile:
    project = parse_xml(text.lstrip("\ufeff"), path)
    if project.tag != "Project":
        raise LockfileError(f"{path} is not a .NET project file")
    paths = [p for name in SHARED if (p := _nearest(path, name, read)) is not None]
    shared = [parse_xml((read(p) or "").lstrip("\ufeff"), p) for p in paths]
    files = [*shared, project]
    out = ProjectFile(path, paths, {}, [], False, [])
    for element in files:
        for group in element.iter("PropertyGroup"):
            out.properties |= {p.tag.lower(): (p.text or "").strip() for p in group}

    def version_of(item: ElementTree.Element) -> str | None:
        for key in ("VersionOverride", "Version"):
            if value := item.get(key) or item.findtext(key):
                return out.fill(value)
        return None

    central = {
        (item.get("Include") or item.get("Update") or "").lower(): version_of(item)
        for element in files
        for item in element.iter("PackageVersion")
    }
    out.central = out.properties.get("managepackageversionscentrally", "").lower() == "true"
    items = [i for element in files for i in element.iter("PackageReference")]
    items += [i for element in shared for i in element.iter("GlobalPackageReference")]
    names = {(i.get("Include") or "").lower() for i in items}
    is_test = _TEST_SDK in names or out.properties.get("istestproject", "").lower() == "true"
    for item in items:
        name = out.fill(item.get("Include"))
        if not name:
            continue
        private = item.get("PrivateAssets") or item.findtext("PrivateAssets") or ""
        dev = is_test or private.strip().lower() == "all" or item.tag == "GlobalPackageReference"
        out.items.append((name, version_of(item) or central.get(name.lower()), dev))
    for item in project.iter("ProjectReference"):
        target = (out.fill(item.get("Include")) or "").replace("\\", "/")
        out.references.append(posixpath.normpath(posixpath.join(posixpath.dirname(path), target)))
    return out


def exact_version(spec: str | None) -> str | None:
    """The version a project file asks for, if it names one rather than a range."""
    exact = re.fullmatch(r"\[([^,\[\]()]+)\]", spec or "")
    version = exact.group(1).strip() if exact else spec
    return None if version is None or versions.parse_nuget(version) is None else version


def parse_project(text: str, path: str, read: Callable[[str], str | None]) -> LockGraph:
    graph = _graph(path, posixpath.splitext(posixpath.basename(path))[0])
    for name, spec, dev in read_project(text, path, read).items:
        version = exact_version(spec)
        if version is None:
            graph.unpinned.append(f"{name} {spec or '(no version found)'}")
            continue
        graph.link(ROOT, _add(graph, name, version).key, "dev" if dev else "prod", spec)
    if len(graph.packages) > 1:
        graph.incomplete = (
            f"{path} names only direct packages; what they bring in was not checked. A "
            "packages.lock.json (RestorePackagesWithLockFile) makes the result complete"
        )
    return graph
