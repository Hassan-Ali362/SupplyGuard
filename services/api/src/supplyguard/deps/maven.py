"""Java: pom.xml (Maven) and gradle.lockfile.

A pom.xml names only direct dependencies, and often leaves their versions to a parent or
an imported "bill of materials". Both, and everything a dependency brings in, are worked
out from the POM files on Maven Central by Maven's documented rules: the declaration
nearest to the project wins, dependencyManagement overrides, optional and test
dependencies of libraries are left out. Nothing is executed, and whatever cannot be
worked out is reported instead of assumed.
"""

import copy
import posixpath
import re
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from functools import lru_cache
from xml.etree import ElementTree
from xml.parsers import expat

from supplyguard.deps.model import LockfileError, LockGraph, Package
from supplyguard.intel import versions
from supplyguard.simulation.registry import PackageNotFound, RegistryUnavailable

ROOT = "."
_MAX_PARENTS = 20
_JAVA = "17"  # some libraries need extra packages on newer Java versions
_MAX_PACKAGES = 3000
_PROPERTY = re.compile(r"\$\{([^${}]+)\}")
_COORDINATE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*")

Coordinates = tuple[str, str, str]  # group, artifact, version
Fetch = Callable[[str, str, str], str]  # POM text; PackageNotFound or RegistryUnavailable


def parse_xml(text: str, path: str) -> ElementTree.Element:
    # Neither Maven nor NuGet files need a DOCTYPE, and entities can expand without end.
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise LockfileError(f"{path} has a DOCTYPE, which is not accepted")
    # Like Maven, this ignores namespaces: some published POMs use undeclared prefixes.
    tree = ElementTree.TreeBuilder()
    parser = expat.ParserCreate()
    parser.StartElementHandler = lambda tag, attrs: tree.start(tag.rpartition(":")[2], attrs)
    parser.EndElementHandler = lambda tag: tree.end(tag.rpartition(":")[2])
    parser.CharacterDataHandler = tree.data
    try:
        parser.Parse(text, True)
        return tree.close()
    except (expat.ExpatError, ValueError, AssertionError) as exc:
        raise LockfileError(f"{path} is not valid XML") from exc


@dataclass(frozen=True)
class Dependency:
    group: str
    artifact: str
    version: str | None = None
    scope: str | None = None
    type: str = "jar"
    classifier: str = ""
    optional: bool = False
    exclusions: frozenset[tuple[str, str]] = frozenset()
    asked: str | None = None  # the library's own version, where the project overrules it

    @property
    def name(self) -> str:
        return f"{self.group}:{self.artifact}"

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.group, self.artifact, self.type, self.classifier)


@dataclass
class Pom:
    """One POM file as written."""

    group: str | None
    artifact: str
    version: str | None
    parent: Coordinates | None
    parent_path: str | None  # where the parent is expected beside the project
    properties: dict[str, str]
    managed: list[Dependency]
    dependencies: list[Dependency]
    has_profiles: bool


@dataclass
class Model:
    """A POM with everything its parents and imported POMs add, and variables filled in."""

    dependencies: list[Dependency] = field(default_factory=list)
    managed: dict[tuple[str, str, str, str], Dependency] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)  # parents and imports not found


def _child(element: ElementTree.Element | None, tag: str) -> str | None:
    text = element.findtext(tag) if element is not None else None
    return text.strip() or None if text else None


def _dependencies(parent: ElementTree.Element | None) -> list[Dependency]:
    out = []
    for e in parent.findall("dependency") if parent is not None else ():
        group, artifact = _child(e, "groupId"), _child(e, "artifactId")
        if group and artifact:
            out.append(
                Dependency(
                    group,
                    artifact,
                    _child(e, "version"),
                    _child(e, "scope"),
                    _child(e, "type") or "jar",
                    _child(e, "classifier") or "",
                    _child(e, "optional") == "true",
                    frozenset(
                        (_child(x, "groupId") or "*", _child(x, "artifactId") or "*")
                        for x in e.findall("exclusions/exclusion")
                    ),
                )
            )
    return out


def _is_active(profile: ElementTree.Element) -> bool:
    """Whether a plain `mvn` run on a current Java version would turn the profile on.
    Conditions on the machine (operating system, files) count as not met."""
    activation = profile.find("activation")
    if (
        activation is None
        or activation.find("os") is not None
        or (activation.find("file") is not None)
    ):
        return False
    jdk, name = _child(activation, "jdk"), _child(activation, "property/name")
    if jdk is None and name is None:
        return False
    # "!skip" is met because nobody sets the property "skip".
    return (name is None or name.startswith("!")) and (jdk is None or _jdk_matches(jdk))


def _jdk_matches(spec: str) -> bool:
    if spec.startswith("!"):
        return not _jdk_matches(spec[1:])
    m = re.fullmatch(r"([\[(])([^,]*),([^,]*)([\])])", spec)
    if m is None:
        return f"{_JAVA}.".startswith(f"{spec}.")
    ours = versions.parse_maven(_JAVA)
    low, high = versions.parse_maven(m.group(2)), versions.parse_maven(m.group(3))
    above = low is None or low < ours or (low == ours and m.group(1) == "[")
    return above and (high is None or ours < high or (high == ours and m.group(4) == "]"))


def read_pom(text: str, path: str) -> Pom:
    root = parse_xml(text, path)
    artifact = _child(root, "artifactId")
    if root.tag != "project" or not artifact:
        raise LockfileError(f"{path} is not a Maven project file")
    above = root.find("parent")
    parent = parent_path = None
    if above is not None:
        values = [_child(above, t) for t in ("groupId", "artifactId", "version")]
        if values[0] and values[1]:
            parent = (values[0], values[1], values[2] or "")
        # An empty <relativePath/> means "do not look beside the project".
        relative = above.find("relativePath")
        parent_path = "../pom.xml" if relative is None else (relative.text or "").strip() or None
    # Profiles that are on by default count as part of the file.
    profiles = root.findall("profiles/profile")
    active = [p for p in profiles if _is_active(p)] or [
        p for p in profiles if _child(p, "activation/activeByDefault") == "true"
    ]
    parts = [root, *active]
    return Pom(
        _child(root, "groupId") or (parent[0] if parent else None),
        artifact,
        _child(root, "version") or (parent[2] if parent else None),
        parent,
        parent_path,
        {e.tag: (e.text or "").strip() for part in parts for e in part.findall("properties/*")},
        [d for p in parts for d in _dependencies(p.find("dependencyManagement/dependencies"))],
        [d for p in parts for d in _dependencies(p.find("dependencies"))],
        any(p.find("dependencies") is not None for p in profiles if p not in active),
    )


def fill(value: str | None, properties: dict[str, str]) -> str | None:
    """Replaces ${…}; None if a variable has no value we know."""
    for _ in range(10):
        if value is None or "${" not in value:
            return value
        known = True

        def lookup(m: re.Match) -> str:
            nonlocal known
            known = known and m.group(1).strip() in properties
            return properties.get(m.group(1).strip(), "")

        value = _PROPERTY.sub(lookup, value)
        if not known or len(value) > 1000:
            return None
    return None


class MavenResolver:
    """Shared by all pom.xml files of a scan, so each POM is read once."""

    def __init__(
        self, project_poms: Iterable[str], read: Callable[[str], str | None], fetch: Fetch
    ) -> None:
        self._fetch = fetch
        self._own: dict[str, Pom] = {}  # path -> POM
        self._models: dict[Coordinates, Model | None] = {}
        self._poms: dict[Coordinates, Pom | None] = {}
        self.unavailable = False
        for path in project_poms:
            text = read(path)
            if text is not None:
                try:
                    self._own[path] = read_pom(text, path)
                except LockfileError:
                    continue  # reported when that file itself is analysed
        self._own_names = self._names()

    def _names(self) -> dict[str, str]:
        names: dict[str, str] = {}
        for path, pom in self._own.items():
            names.setdefault(f"{pom.group}:{pom.artifact}", path)
        return names

    def with_files(self, texts: dict[str, str]) -> "MavenResolver":
        """A copy in which some of the project's files differ. Published POMs are shared."""
        other = copy.copy(self)
        other._own = self._own | {path: read_pom(text, path) for path, text in texts.items()}
        other._own_names = other._names()
        return other

    # -- Effective models --------------------------------------------------------------

    def _published(self, at: Coordinates) -> Pom | None:
        if at not in self._poms:
            self._poms[at] = self._read_published(at)
        return self._poms[at]

    def _read_published(self, at: Coordinates) -> Pom | None:
        if not all(_COORDINATE.fullmatch(part) and ".." not in part for part in at):
            return None
        try:
            return read_pom(self._fetch(*at), ":".join(at))
        except (PackageNotFound, LockfileError):
            return None
        except RegistryUnavailable:
            self.unavailable = True
            return None

    def _parent(self, pom: Pom, path: str | None) -> tuple[Pom | None, str | None]:
        """The parent POM, and its path if it belongs to the project."""
        if pom.parent is None:
            return None, None
        if path is not None:
            candidates = []
            if pom.parent_path:
                beside = posixpath.normpath(
                    posixpath.join(posixpath.dirname(path), pom.parent_path)
                )
                candidates = [beside, posixpath.join(beside, "pom.xml")]
            candidates.append(self._own_names.get(f"{pom.parent[0]}:{pom.parent[1]}", ""))
            for candidate in candidates:
                found = self._own.get(candidate)
                if found and candidate != path and found.artifact == pom.parent[1]:
                    return found, candidate
        return self._published(pom.parent), None

    def lineage(
        self, pom: Pom, path: str | None
    ) -> tuple[list[tuple[Pom, str | None]], str | None]:
        """The POM and its parents, with the path of those in the project, and the parent
        that was not found, if any."""
        lineage = [(pom, path)]
        current, where = pom, path
        while current.parent is not None and len(lineage) < _MAX_PARENTS:
            above, where = self._parent(current, where)
            if above is None:
                return lineage, ":".join(current.parent)
            lineage.append((above, where))
            current = above
        return lineage, None

    @staticmethod
    def properties(lineage: list[Pom]) -> dict[str, str]:
        pom = lineage[0]
        properties: dict[str, str] = {}
        for ancestor in reversed(lineage):
            properties |= ancestor.properties
        inherited = {
            "groupId": next((p.group for p in lineage if p.group), None),
            "artifactId": pom.artifact,
            "version": pom.version,
            "parent.version": pom.parent[2] if pom.parent else None,
            "parent.groupId": pom.parent[0] if pom.parent else None,
        }
        for key, value in inherited.items():
            if value:
                for prefix in ("project.", "pom.", ""):
                    properties.setdefault(prefix + key, value)
        return properties

    def outside(self) -> list[tuple[str, Pom, Dependency]]:
        """Parents and imported version lists that the project's files take from Maven
        Central: file, its POM, and the reference. A parent has the scope "parent"."""
        out = []
        for path, pom in self._own.items():
            above, where = self._parent(pom, path)
            if above is not None and where is None and pom.parent is not None:
                out.append((path, pom, Dependency(*pom.parent, scope="parent")))
            out += [
                (path, pom, dep)
                for dep in pom.managed
                if dep.scope == "import" and dep.name not in self._own_names
            ]
        return out

    def own_lineage(self, path: str) -> tuple[list[tuple[Pom, str]], dict[str, str]]:
        """The project's own files that shape `path`, nearest first, and all variables."""
        lineage, _ = self.lineage(self._own[path], path)
        own = [(pom, where) for pom, where in lineage if where is not None]
        return own, self.properties([pom for pom, _ in lineage])

    def _model(self, pom: Pom, path: str | None, depth: int = 0) -> Model:
        model = Model()
        found_lineage, not_found = self.lineage(pom, path)
        if not_found:
            model.missing.append(not_found)
        lineage = [p for p, _ in found_lineage]
        properties = self.properties(lineage)

        def filled(dep: Dependency) -> Dependency:
            written = (dep.group, dep.artifact, dep.version, dep.scope, dep.classifier, dep.type)
            if not any(part and "${" in part for part in written):
                return dep
            return replace(
                dep,
                group=fill(dep.group, properties) or dep.group,
                artifact=fill(dep.artifact, properties) or dep.artifact,
                version=fill(dep.version, properties),
                scope=fill(dep.scope, properties),
                classifier=fill(dep.classifier, properties) or "",
                type=fill(dep.type, properties) or "jar",
            )

        imports = []
        for ancestor in lineage:
            for dep in map(filled, ancestor.managed):
                if dep.scope == "import" and dep.type == "pom":
                    imports.append(dep)
                else:
                    model.managed.setdefault(dep.key, dep)
        for dep in imports:  # explicit entries win over imported ones, earlier over later
            found = self._import(dep, depth)
            if found is None:
                model.missing.append(f"{dep.name}:{dep.version or '?'}")
                continue
            model.missing += found.missing
            for key, entry in found.managed.items():
                model.managed.setdefault(key, entry)

        seen = set()
        for ancestor in lineage:
            for dep in map(filled, ancestor.dependencies):
                if dep.key in seen:
                    continue
                seen.add(dep.key)
                rule = model.managed.get(dep.key)
                if rule is not None:
                    dep = replace(
                        dep,
                        version=dep.version or rule.version,
                        scope=dep.scope or rule.scope,
                        # Managed exclusions only fill in for a dependency without its own.
                        exclusions=dep.exclusions or rule.exclusions,
                    )
                model.dependencies.append(dep)
        return model

    def _import(self, dep: Dependency, depth: int) -> Model | None:
        if depth >= _MAX_PARENTS:
            return None
        if own := self._own_names.get(dep.name):
            return self._model(self._own[own], own, depth + 1)
        return self._library((dep.group, dep.artifact, dep.version or ""), depth + 1)

    def _library(self, at: Coordinates, depth: int = 0) -> Model | None:
        if at not in self._models:
            pom = self._published(at)
            self._models[at] = self._model(pom, None, depth) if pom is not None else None
        return self._models[at]

    def library(self, name: str, version: str) -> Model | None:
        """What a published package asks for; None if that cannot be read."""
        group, _, artifact = name.partition(":")
        return self._library((group, artifact, version))

    # -- Resolution --------------------------------------------------------------------

    def resolve(self, text: str, path: str) -> LockGraph:
        pom = read_pom(text, path)
        model = self._model(pom, path)
        graph = LockGraph(path, "maven", ecosystem="maven")
        root_name = f"{pom.group}:{pom.artifact}" if pom.group else pom.artifact
        graph.add(Package(ROOT, root_name, "0.0.0", local=True, root=True, first_party=True))

        gaps: list[str] = []
        selected: dict[tuple[str, str, str, str], str] = {}
        # (dependency, parent key, exclusions that apply below the project, is direct)
        level = [(d, ROOT, d.exclusions, True) for d in model.dependencies]
        while level:
            opened: list[tuple[Coordinates, str, frozenset[tuple[str, str]]]] = []
            for dep, parent, excluded, direct in level:
                kind = "prod"
                if direct:
                    kind = {"test": "dev"}.get(dep.scope or "", "prod")
                    kind = "optional" if dep.optional and kind == "prod" else kind
                if dep.key in selected:  # the declaration nearest to the project won
                    graph.link(parent, selected[dep.key], kind, dep.asked or dep.version)
                    continue
                version = dep.version
                if version and re.fullmatch(r"\[[^,\[\]()]+\]", version):
                    version = version[1:-1].strip()
                own = dep.name in self._own_names
                if not own and (version is None or versions.parse_maven(version) is None):
                    graph.unpinned.append(f"{dep.name}{f':{version}' if version else ''}")
                    continue
                local = own or dep.scope == "system"
                version = version or "0.0.0"
                if len(graph.packages) >= _MAX_PACKAGES:
                    gaps.append("the rest of a very large tree")
                    level = []
                    opened = []
                    break
                package = graph.add(
                    Package(
                        f"{dep.name}@{version}", dep.name, version, local=local, first_party=own
                    )
                )
                selected[dep.key] = package.key
                graph.link(parent, package.key, kind, dep.asked or dep.version)
                if not local:
                    opened.append(((dep.group, dep.artifact, version), package.key, excluded))
            level = self._below(opened, model, gaps)

        missing = graph.gaps = [*model.missing, *gaps]
        if missing:
            listed = ", ".join(dict.fromkeys(missing[:3]))
            why = (
                "Maven Central could not be reached"
                if self.unavailable
                else "not found on Maven Central"
            )
            graph.incomplete = (
                f"{path}: not every dependency could be worked out ({why}: {listed}"
                f"{f' and {len(missing) - 3} more' if len(missing) > 3 else ''}), so packages "
                "may be missing from the results"
            )
        if pom.has_profiles:
            graph.notes.append(
                f"{path}: dependencies of build profiles that are off by default were not checked"
            )
        return graph

    def _below(
        self,
        opened: list[tuple[Coordinates, str, frozenset[tuple[str, str]]]],
        model: Model,
        gaps: list[str],
    ) -> list[tuple[Dependency, str, frozenset[tuple[str, str]], bool]]:
        unread = dict.fromkeys(at for at, _, _ in opened if at not in self._models)
        if len(unread) > 1:
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(self._library, unread))
        out = []
        for at, parent, excluded in opened:
            library = self._library(at)
            if library is None:
                gaps.append(":".join(at))
                continue
            gaps += library.missing
            for dep in library.dependencies:
                if dep.optional or dep.scope in ("test", "provided", "system", "import"):
                    continue
                if any(
                    group in ("*", dep.group) and artifact in ("*", dep.artifact)
                    for group, artifact in excluded
                ):
                    continue
                rule = model.managed.get(dep.key)  # the project's own rules apply everywhere
                if rule is not None:
                    if rule.scope in ("test", "provided"):
                        continue
                    dep = replace(
                        dep,
                        version=rule.version or dep.version,
                        asked=dep.version,
                        exclusions=dep.exclusions | rule.exclusions,
                    )
                out.append((dep, parent, excluded | dep.exclusions, False))
        return out


# -- Gradle --------------------------------------------------------------------------------

_LOCKED = re.compile(r"([\w.-]+):([\w.-]+):([^=\s]+)=(\S*)")


_NAMED = re.compile(r"(?<![\w.-])(?=([\w.-]+:[\w.-]+))")


@lru_cache(maxsize=256)
def named_in(text: str) -> frozenset[str]:
    """Everything in a build file that looks like group:name."""
    return frozenset(_NAMED.findall(text))


def gradle_build_files(lockfile: str) -> list[str]:
    """Where the direct packages of a gradle.lockfile are named, if these files exist."""
    directory = posixpath.dirname(lockfile)
    out = [posixpath.join(directory, n) for n in ("build.gradle", "build.gradle.kts")]
    while directory:
        out.append(f"{directory}/gradle/libs.versions.toml")
        directory = posixpath.dirname(directory)
    return [*out, "gradle/libs.versions.toml"]


def parse_gradle_lock(text: str, path: str, build_files: list[str]) -> LockGraph:
    """`build_files`: text of the build scripts and version catalog, to tell which packages
    are direct. gradle.lockfile does not record what brings a package in."""
    graph = LockGraph(path, "gradle", ecosystem="maven")
    graph.add(Package(ROOT, "", "0.0.0", local=True, root=True, first_party=True))
    seen_empty = False
    named = frozenset().union(*map(named_in, build_files))
    for line in map(str.strip, text.splitlines()):
        if not line or line.startswith("#"):
            continue
        if line.startswith("empty="):
            seen_empty = True
            continue
        m = _LOCKED.fullmatch(line)
        if m is None:
            raise LockfileError(f"{path} has a line that could not be read")
        group, artifact, version, used_by = m.groups()
        name = f"{group}:{artifact}"
        dev = bool(used_by) and all("test" in c.lower() for c in used_by.split(","))
        known = versions.parse_maven(version) is not None
        package = graph.add(Package(f"{name}@{version}", name, version, local=not known))
        direct = name in named
        kind = ("dev" if dev else "prod") if direct else ("indirect-dev" if dev else "indirect")
        graph.link(ROOT, package.key, kind, None)
    if len(graph.packages) == 1 and not seen_empty:
        raise LockfileError(f"{path} lists no packages")
    return graph
