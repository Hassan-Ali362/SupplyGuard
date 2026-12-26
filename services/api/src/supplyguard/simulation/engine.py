"""Applies proposed dependency changes to a copy of a scan's dependency graph.

New versions are resolved from registry metadata the way the ecosystem's package manager
usually would. The result is a prediction: only running the package manager gives the
real lockfile. Everything that could not be determined is recorded, never assumed away.
"""

import contextlib
from collections import deque
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from supplyguard.deps.graph import INDIRECT_KINDS, Ident, Node, ScanGraph
from supplyguard.intel import semver
from supplyguard.simulation import ranges
from supplyguard.simulation.registry import (
    NotSimulated,
    PackageNotFound,
    Registry,
    RegistryUnavailable,
    Release,
    Requires,
    normal_nuget,
)

if TYPE_CHECKING:
    from supplyguard.simulation.dotnet import DotnetProject, _Plan
    from supplyguard.simulation.gradle import GradleProject
    from supplyguard.simulation.gradle import _Plan as GradlePlan
    from supplyguard.simulation.java import JavaProject
    from supplyguard.simulation.packages_config import ConfigPlan, ConfigProjects

# One version of a package per project; npm can install several side by side, and Cargo
# can do so for incompatible versions.
_FLAT = {"pypi", "go", "packagist", "rubygems", "pub", "hex", "swift"}
# What the project asks for, and for Dart and Swift what packages need, is not in the lockfile.
_FILLED = {"pub", "hex", "swift"}
_NEWEST = {
    "pub": ("Dart", "ask for exactly that version in pubspec.yaml"),
    "hex": ("Mix", "ask for exactly that version in mix.exs"),
    "swift": ("Swift", "run swift package resolve {name} --version {version} after the update"),
}
# Nothing can be forced here, so a fix may need a newer release of what asks for a package.
_LIFTED = {"packagist", "rubygems", *_FILLED}
_TRIES = 8  # versions tried before a fix is given up
# Tools whose command for one package takes the newest version that the ranges allow.
_TAKES_NEWEST = {"npm", "rubygems", *_FILLED}
# Flutter needs exactly one version of these, which changes with Flutter itself.
_FLUTTERS = frozenset(
    [
        *("async", "boolean_selector", "characters", "clock", "collection", "fake_async", "intl"),
        *("leak_tracker", "leak_tracker_flutter_testing", "leak_tracker_testing", "matcher"),
        *("material_color_utilities", "meta", "path", "source_span", "stack_trace"),
        *("stream_channel", "string_scanner", "term_glyph", "test_api", "vector_math"),
        "vm_service",
    ]
)
# Tools that can force a version on packages that did not ask for it.
OVERRIDE_TOOLS = {"npm", "pnpm", "yarn", "bun", "uv", "pdm"}
_MAX_NEW_PACKAGES = 400
_CANDIDATES = 40  # versions checked from each end of the list when choosing a fix


class InvalidChange(Exception):
    """The requested change makes no sense for this scan. The message is shown."""


@dataclass
class ManifestEdit:
    """A change the developer would make to one of the project's own files."""

    # set | remove | replace | override | refresh (lockfile only) | exclude (Maven only)
    action: str
    ecosystem: str
    project: str  # name of the project or workspace member
    lockfile: str
    name: str
    old_spec: str | None = None
    version: str | None = None
    new_name: str | None = None
    kind: str = "prod"
    # For Maven, where `lockfile` is the pom.xml to edit: dependencies, managed or
    # property:<name>, and the package's name as written there, variables included. For
    # Gradle the file that holds a version and its variable, or what a constraint is for.
    place: str | None = None
    entry: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class Conflict:
    package: str
    required_by: str
    spec: str | None
    message: str

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class Engine:
    graph: ScanGraph
    registry: Registry
    tools: dict[str, str]  # lockfile -> tool
    # Reads the project's POM files when the first Maven package is changed.
    open_java: "Callable[[], JavaProject] | None" = None
    # The same for Gradle's build files and lockfiles.
    open_gradle: "Callable[[], GradleProject] | None" = None
    # The same for .NET projects and their lockfiles.
    open_dotnet: "Callable[[], DotnetProject] | None" = None
    open_configs: "Callable[[], ConfigProjects] | None" = None  # with a packages.config
    # Per lockfile, the packages a project asks for itself (simulation/declared.py).
    open_declared: "Callable[[str], dict[str, dict[str, str | None]]] | None" = None
    # lockfile -> the PHP, Ruby or Dart versions its project allows, where it says so
    runtimes: dict[str, list[str]] = field(default_factory=dict)
    # npm: (parent, child) -> the packages whose download contains that child, and the pairs
    # where the parent also uses one that is installed on its own (deps/graph.py).
    contained: dict[tuple[Ident, Ident], set[Ident]] = field(default_factory=dict)
    loose: set[tuple[Ident, Ident]] = field(default_factory=set)
    edits: list[ManifestEdit] = field(default_factory=list)
    conflicts: list[Conflict] = field(default_factory=list)
    uncertain: list[str] = field(default_factory=list)
    added: set[Ident] = field(default_factory=set)
    _reachable: set[Ident] = field(default_factory=set)
    # Conflicts met on the way, with a check whether they still hold in the end.
    _passing: list[tuple[Conflict, Callable[[], bool]]] = field(default_factory=list)
    _filled: set[str] = field(default_factory=set)
    _java: "JavaProject | None" = None
    _java_error: str | None = None
    _gradle: "GradleProject | None" = None
    _gradle_error: str | None = None
    _dotnet: "DotnetProject | None" = None
    _dotnet_error: str | None = None
    _configs: "ConfigProjects | None" = None
    _configs_error: str | None = None

    def __post_init__(self) -> None:
        self._reachable = {i for i, n in self.graph.nodes.items() if n.depth is not None}

    # -- Graph helpers -----------------------------------------------------------------

    def _parents(self, ident: Ident) -> list[Ident]:
        return [p for p, c in self.graph.edges if c == ident]

    def _children(self, ident: Ident) -> list[Ident]:
        return [c for p, c in self.graph.edges if p == ident]

    def _container(self, parent: Ident, child: Ident) -> Node | None:
        """The installed package that brings this child in its own download, if one does."""
        owners = sorted(self.contained.get((parent, child), ()))
        return next((self.graph.nodes[o] for o in owners if o in self.graph.nodes), None)

    def _versions(self, ecosystem: str, name: str, sources: set[str]) -> list[Node]:
        """Installed versions, newest first, in the given lockfiles only: separate projects
        in one repository do not share their packages."""
        found = [
            n
            for n in self.graph.nodes.values()
            if n.name == name
            and n.ecosystem == ecosystem
            and not n.is_local
            and n.sources & sources
        ]
        return sorted(found, key=lambda n: ranges.order_key(ecosystem, n.version), reverse=True)

    def _note(self, text: str) -> None:
        if text not in self.uncertain:
            self.uncertain.append(text)

    def _conflict(self, package: str, required_by: str, spec: str | None, message: str) -> None:
        conflict = Conflict(package, required_by, spec, message)
        if conflict not in self.conflicts:
            self.conflicts.append(conflict)

    def _refused(self, parent: Ident, name: str, spec: str | None) -> Callable[[], bool]:
        def holds() -> bool:
            return any(
                p == parent and c[0] == name and ranges.satisfies(c[4], c[1], spec) is False
                for p, c in self.graph.edges
            )

        return holds

    def _met(self, conflict: Conflict, holds: Callable[[], bool]) -> None:
        if conflict not in self.conflicts:
            self.conflicts.append(conflict)
            self._passing.append((conflict, holds))

    def _release(self, node: Node) -> Release | None:
        try:
            return self.registry.release(node.ecosystem, node.name, node.version)
        except PackageNotFound:
            self._note(f"{node.label} was not found in the public registry")
        except RegistryUnavailable as exc:
            self._note(f"The dependencies of {node.label} could not be read: {exc}")
        return None

    def requirement(self, parent: Node, child: Node) -> str | None:
        """The range `parent` asks for, from the lockfile or else the registry."""
        spec = self.graph.edges[(parent.ident, child.ident)][1]
        if parent.ecosystem == "packagist" and spec is not None:
            # Older scans kept ranges that belong to a package this one stands in for.
            spec = parent.version if spec == "self.version" else spec
            fits = ranges.satisfies("packagist", child.version, spec)
            return None if fits is False else spec
        if spec is not None or parent.is_local:
            return spec
        release = self._release(parent)
        return (
            next((r.spec for r in release.requires if r.name == child.name), None)
            if release
            else None
        )

    def _tool(self, node: Node) -> str:
        return self.tools.get(min(node.sources), "") if node.sources else ""

    def _lockfile(self, node: Node) -> str:
        return node.version if node.is_root else min(node.sources, default="")

    def _node(
        self, ecosystem: str, name: str, version: str, sources: set[str]
    ) -> tuple[Node, bool]:
        ident: Ident = (name, version, False, False, ecosystem)
        if ident in self.graph.nodes:
            self.graph.nodes[ident].sources |= sources
            return self.graph.nodes[ident], False
        if len(self.added) >= _MAX_NEW_PACKAGES:
            raise InvalidChange("This change brings in too many new packages to simulate")
        node = Node(
            ident=ident,
            name=name,
            version=version,
            is_root=False,
            is_local=False,
            first_party=False,
            optional=False,
            license=None,
            integrity=None,
            sources=set(sources),
        )
        self.graph.nodes[ident] = node
        self.added.add(ident)
        return node, True

    def _move(self, parent: Ident, old: Ident, new: Ident, spec: str | None) -> None:
        kind, _ = self.graph.edges.pop((parent, old))
        if parent != new:
            self.graph.edges[(parent, new)] = (kind, spec)

    def _drop(self, ident: Ident) -> None:
        self.graph.nodes.pop(ident, None)
        for edge in [e for e in self.graph.edges if ident in e]:
            del self.graph.edges[edge]

    # -- What the lockfile leaves out ----------------------------------------------------

    def _fill(self, eco: str) -> None:
        """Adds what the project asks for and what packages need, so that a change can be
        checked against it. `unfill` takes that away again."""
        if eco not in _FILLED or eco in self._filled or self.open_declared is None:
            return
        self._filled.add(eco)
        edges = self.graph.edges
        for lockfile, wanted in self.open_declared(eco).items():
            for pair, (kind, _) in list(edges.items()):
                parent, child = self.graph.nodes[pair[0]], self.graph.nodes[pair[1]]
                ours = parent.is_root and parent.version == lockfile and parent.ecosystem == eco
                if ours and child.name in wanted and kind not in INDIRECT_KINDS:
                    edges[pair] = (kind, wanted[child.name])
        if eco == "hex":
            return  # the rest is in its lockfile
        nodes = [n for n in self.graph.registry_packages() if n.ecosystem == eco]
        with ThreadPoolExecutor(max_workers=8) as pool:
            releases = list(pool.map(self._release, nodes))
        for node, release in zip(nodes, releases, strict=True):
            for need in release.requires if release else ():
                for child in self._versions(eco, need.name, node.sources):
                    if ranges.satisfies(eco, child.version, need.spec) is not False:
                        self._link(node, child, need)
        for sdk in [n for n in self.graph.nodes.values() if eco == "pub" and n.name == "flutter"]:
            for child in nodes:
                if child.name in _FLUTTERS and child.sources & sdk.sources:
                    edges[(sdk.ident, child.ident)] = ("prod", child.version)
        for parent_id, child_id in [p for p, (k, _) in edges.items() if k in INDIRECT_KINDS]:
            if child_id[4] == eco and len(self._parents(child_id)) > 1:
                del edges[(parent_id, child_id)]
        self.finish()

    def unfill(self) -> None:
        """Leaves the graph as a scan of the new lockfile would have it."""
        for eco in self._filled - {"hex"}:
            for pair in [p for p in self.graph.edges if p[0][4] == eco and not p[0][2]]:
                del self.graph.edges[pair]
            roots = {n.version: n.ident for n in self.graph.roots if n.ecosystem == eco}
            for node in self.graph.nodes.values():
                for root in (roots.get(s) for s in node.sources if not node.is_root):
                    if node.ecosystem == eco and root:
                        self.graph.edges.setdefault((root, node.ident), ("indirect", None))
        self.graph.recompute()

    # -- Java --------------------------------------------------------------------------

    def _poms(self) -> set[str]:
        return {path for path, tool in self.tools.items() if tool == "maven"}

    def _open_java(self, node: Node) -> "JavaProject":
        if self.open_java is None or not node.sources & self._poms():
            raise InvalidChange("No pom.xml of the project uses this package")
        if self._java_error:
            raise InvalidChange(self._java_error)
        if self._java is None:
            try:
                java = self.open_java()
            except InvalidChange as exc:
                self._java_error = str(exc)
                raise
            poms = self._poms()
            if _part(self.graph, "maven", poms) != _part(java.merged(), "maven", poms):
                self._java_error = (
                    "The Java packages can no longer be worked out the way this scan did; "
                    "scan the repository again"
                )
                raise InvalidChange(self._java_error)
            self._java = java
        return self._java

    def _locks(self) -> set[str]:
        return {path for path, tool in self.tools.items() if tool == "gradle"}

    def _open_gradle(self) -> "GradleProject":
        if self.open_gradle is None:
            raise InvalidChange("The build files of the project are not available")
        if self._gradle_error:
            raise InvalidChange(self._gradle_error)
        if self._gradle is None:
            try:
                gradle = self.open_gradle()
            except InvalidChange as exc:
                self._gradle_error = str(exc)
                raise
            locks = self._locks()
            if _named(self.graph, "maven", locks) != _named(gradle.merged(), "maven", locks):
                self._gradle_error = (
                    "The Gradle lockfiles can no longer be read the way this scan did; "
                    "scan the repository again"
                )
                raise InvalidChange(self._gradle_error)
            self._gradle = gradle
        return self._gradle

    def _change_java(
        self,
        node: Node,
        maven: Callable[["JavaProject"], list[ManifestEdit]],
        gradle: Callable[["GradleProject"], "GradlePlan"],
        strict: bool = False,
    ) -> None:
        """Makes a change where the package is used: in Maven projects, Gradle ones or both."""
        plan = None
        if node.sources & self._locks():
            project = self._open_gradle()
            plan = gradle(project)
            if strict and plan.refused:
                worst = plan.conflicts[0]
                raise InvalidChange(f"{worst.package}, {worst.required_by}: {worst.message}")
        if node.sources & self._poms():
            java = self._open_java(node)
            self._rebuild_java(java, maven(java))
        if plan is not None:
            edits = project.commit(plan)
            self._rebuild("maven", self._locks(), project.merged(), edits, flat=True)
            for conflict in project.conflicts:
                if conflict not in self.conflicts:
                    self.conflicts.append(conflict)
            for text in project.uncertain:
                self._note(text)

    def _rebuild(
        self,
        eco: str,
        files: set[str],
        resolved: ScanGraph,
        edits: list[ManifestEdit],
        flat: bool = False,
    ) -> None:
        """Puts the newly resolved packages in the place of the old ones. Those from other
        kinds of files stay. `flat`: these files do not say what needs what."""
        for edit in edits:
            edit.project = self._root_name(edit.lockfile)
        self.edits += edits
        graph = self.graph
        for pair in list(graph.edges):
            parent = pair[0]
            if parent[4] == eco and (parent[1] in files if parent[2] else not flat):
                del graph.edges[pair]
        known = set(graph.nodes)
        for node in [n for n in graph.nodes.values() if n.ecosystem == eco]:
            node.sources -= files
        for ident, node in resolved.nodes.items():
            graph.nodes.setdefault(ident, node).sources |= node.sources
        graph.edges |= resolved.edges
        for ident in [i for i, n in graph.nodes.items() if i[4] == eco and not n.sources]:
            self._drop(ident)
        self.added |= graph.nodes.keys() - known

    def _rebuild_java(self, java: "JavaProject", edits: list[ManifestEdit]) -> None:
        self._rebuild("maven", self._poms(), java.merged(), edits)
        for path, lock in java.graphs.items():
            for gap in {*lock.gaps, *lock.unpinned} - java.known_gaps:
                self._note(f"{path}: {gap} was not found on Maven Central")

    # -- .NET --------------------------------------------------------------------------

    def _solution(self) -> set[str]:
        return {
            path
            for path, tool in self.tools.items()
            if tool == "nuget" and not path.endswith("packages.config")
        }

    def _open_dotnet(self, node: Node) -> "DotnetProject":
        files = self._solution()
        if self.open_dotnet is None or not node.sources & files:
            raise InvalidChange("No project file or lockfile with this package is available")
        if self._dotnet_error:
            raise InvalidChange(self._dotnet_error)
        if self._dotnet is None:
            try:
                dotnet = self.open_dotnet()
            except InvalidChange as exc:
                self._dotnet_error = str(exc)
                raise
            if _part(self.graph, "nuget", files) != _part(dotnet.merged(), "nuget", files):
                self._dotnet_error = (
                    "The .NET packages can no longer be worked out the way this scan did; "
                    "scan the repository again"
                )
                raise InvalidChange(self._dotnet_error)
            self._dotnet = dotnet
        return self._dotnet

    def _old_style(self) -> set[str]:
        return {path for path in self.tools if path.endswith("packages.config")}

    def _open_configs(self) -> "ConfigProjects":
        if self.open_configs is None:
            raise InvalidChange("The packages.config files of the project are not available")
        if self._configs_error:
            raise InvalidChange(self._configs_error)
        if self._configs is None:
            try:
                configs = self.open_configs()
            except InvalidChange as exc:
                self._configs_error = str(exc)
                raise
            files = self._old_style()
            if _named(self.graph, "nuget", files) != _named(configs.merged(), "nuget", files):
                self._configs_error = (
                    "The packages.config files can no longer be read the way this scan did; "
                    "scan the repository again"
                )
                raise InvalidChange(self._configs_error)
            self._configs = configs
        return self._configs

    def _apply_configs(self, configs: "ConfigProjects", plan: "ConfigPlan") -> None:
        edits = configs.commit(plan)
        self._rebuild("nuget", self._old_style(), configs.merged(), edits, flat=True)
        for c in configs.conflicts:
            self._conflict(c.package, c.required_by, c.spec, c.message)
        for text in configs.uncertain:
            self._note(text)

    def _change_dotnet(
        self,
        node: Node,
        modern: Callable[["DotnetProject"], "_Plan"],
        old_style: Callable[["ConfigProjects"], "ConfigPlan"],
    ) -> None:
        """Makes a change wherever the package is used, in both kinds of projects."""
        dotnet = plan = configs = config_plan = None
        if node.sources & self._solution():
            dotnet = self._open_dotnet(node)
            plan = modern(dotnet)
        if node.sources & self._old_style():
            configs = self._open_configs()
            config_plan = old_style(configs)
        if dotnet and plan:
            self._apply_plan(dotnet, plan)
        if configs and config_plan:
            self._apply_configs(configs, config_plan)

    def _fix_configs(
        self, node: Node, clean: list[str], cleanest: Callable[[list[str]], list[str]]
    ) -> tuple[str | None, str]:
        """Like _fix_dotnet, for projects with a packages.config."""
        configs = self._open_configs()
        usable = [v for v in clean if configs.runs(node.name, node.version, v)]
        if not usable:
            return None, (
                f"Only {clean[0]} or later is free of these advisories, and that does not support "
                "the framework that the project targets"
            )
        best = cleanest(usable)
        gentle = [v for v in best if ranges.breaking("nuget", node.version, v) is False]
        first: Conflict | None = None
        for version in list(dict.fromkeys([*gentle[: _TRIES // 2], *best]))[:_TRIES]:
            plan = configs.upgrade(node.name, node.version, version)
            if not plan.refused:
                self._apply_configs(configs, plan)
                return version, "installed"
            first = first or plan.conflicts[0]
        assert first is not None
        return None, (
            f"{best[0]} does not fit the other packages. {first.package}, {first.required_by}: "
            f"{first.message}"
        )

    def _apply_plan(self, dotnet: "DotnetProject", plan: "_Plan") -> None:
        edits = dotnet.commit(plan)
        self._rebuild("nuget", self._solution(), dotnet.merged(), edits)
        for c in dotnet.conflicts:
            self._conflict(c.package, c.required_by, c.spec, c.message)
        for text in dotnet.uncertain:
            self._note(text)

    def _fix_dotnet(
        self,
        node: Node,
        clean: list[str],
        cleanest: Callable[[list[str]], list[str]],
    ) -> tuple[str | None, str]:
        """The version a package was moved to and how, or None and why it was not."""
        dotnet = self._open_dotnet(node)
        usable, needs = [], None
        for version in clean:
            missing = dotnet.runs(node.name, node.version, version)
            if missing is None:
                usable.append(version)
            needs = needs or (version, missing)
        if not usable:
            version, missing = needs or ("", "")
            return None, (
                f"Only {version} or later is free of these advisories, and that needs {missing}, "
                "which the project does not target"
            )
        others = [
            self.graph.edges[(p, node.ident)][1]
            for p in self._parents(node.ident)
            if not self.graph.nodes[p].first_party
        ]
        fitting = [
            v for v in usable if all(ranges.satisfies("nuget", v, s) is not False for s in others)
        ]
        best = cleanest(fitting or usable)
        gentle = [v for v in best if ranges.breaking("nuget", node.version, v) is False]
        first: Conflict | None = None
        for version in list(dict.fromkeys([*gentle[: _TRIES // 2], *best]))[:_TRIES]:
            plan = dotnet.upgrade(node.name, node.version, version)
            if plan.refused:
                first = first or plan.conflicts[0]
                continue
            named = any(e.action == "set" and e.name == node.name for e in plan.edits)
            how = "declared" if named else "pinned"
            self._apply_plan(dotnet, plan)
            return version, how
        assert first is not None
        return None, (
            f"{best[0]} does not fit the other packages. {first.package}, {first.required_by}: "
            f"{first.message}"
        )

    def update_parents(self, affected: set[Ident]) -> list[dict[str, Any]]:
        """Maven: move parents and version lists that set the version of an affected package
        to their newest compatible release. Its authors tested those versions together."""
        poms, out = self._poms(), []
        ours = [n for i, n in self.graph.nodes.items() if i in affected and n.sources & poms]
        if not ours:
            return []
        try:
            java = self._open_java(ours[0])
        except InvalidChange:
            return []  # each package's own fix says why
        for name, old in java.outside():
            try:
                listing = self.registry.listing("maven", name)
                newer = [
                    v
                    for v in listing.versions
                    if ranges.order_key("maven", v) > ranges.order_key("maven", old)
                    and not ranges.is_prerelease("maven", v)
                    and ranges.breaking("maven", old, v) is False
                ]
                if not newer:
                    continue
                now = {(n.name, n.version) for n in ours}
                edits = java.update_outside(
                    name, old, newer[-1], lambda then, now=now: not now <= then
                )
            except (PackageNotFound, RegistryUnavailable):
                continue
            if edits:
                self._rebuild_java(java, edits)
                out.append(
                    {"package": f"{name}@{old}", "to": newer[-1], "how": "parent", "reason": None}
                )
                ours = [n for n in ours if n.ident in self.graph.nodes]
        return out

    def _family(self, node: Node) -> list[Node]:
        """Java packages released together with this one, going by group and version."""
        group = node.name.partition(":")[0]
        files = self._poms() | self._locks() if node.sources & self._locks() else self._poms()
        return [
            n
            for n in self.graph.nodes.values()
            if n.ecosystem == "maven"
            and n.version == node.version
            and n.name != node.name
            and n.name.startswith(f"{group}:")
            and not n.is_local
            and n.sources & files
        ]

    def _java_candidates(
        self, node: Node, clean: list[str], affected: Callable[..., bool]
    ) -> tuple[list[str], list[Node]]:
        """The versions worth choosing from, and the packages to move along with this one."""
        # Builds for another platform are no replacement: 33.0-android for 32.0-jre.
        variant = ranges.maven_variant(node.version)
        clean = [v for v in clean if ranges.maven_variant(v) == variant] or [
            v for v in clean if not variant and ranges.maven_variant(v) == "jre"
        ]
        family = self._family(node)
        self.registry.warm("maven", [n.name for n in family])
        shared = clean
        for other in family:
            try:
                published = set(self.registry.listing("maven", other.name).versions)
            except (PackageNotFound, RegistryUnavailable):
                published = set()
            shared = [v for v in shared if v in published and not affected(v, other.name)]
        for versions, along in ((shared, family), (clean, [])):
            if same := [v for v in versions if not ranges.breaking("maven", node.version, v)]:
                return same, along
        # A new major version is only an option where the project itself chose the old one.
        if clean and not (
            (node.sources & self._poms() and self._open_java(node).declares(node.name))
            or (node.sources & self._locks() and self._open_gradle().declares(node.name))
        ):
            raise InvalidChange(
                f"Only a new major version ({clean[0]} or later) is free of these advisories. "
                "What needs this package has to be updated first"
            )
        return (shared, family) if shared else (clean, [])

    # -- Changes -----------------------------------------------------------------------

    def remove(self, ident: Ident) -> None:
        node = self.graph.nodes[ident]
        self._fill(node.ecosystem)
        if node.ecosystem == "maven":
            needed_by = [p for p in map(self.graph.nodes.get, self._parents(ident)) if p]
            self._change_java(
                node, lambda java: java.remove(node.name), lambda gradle: gradle.remove(node.name)
            )
            left = [n for n in self._versions("maven", node.name, self._poms()) if n.sources]
            for parent in needed_by:
                if parent.first_party or (left and parent.ident not in self.graph.nodes):
                    continue
                message = (
                    f"Still installed, because {parent.label} needs it"
                    if left
                    else f"{parent.label} needs it and may stop working without it"
                )
                self._conflict(node.label, parent.label, None, message)
            return
        if node.ecosystem == "nuget":
            self._change_dotnet(
                node, lambda net: net.remove(node.name), lambda old: old.remove(node.name)
            )
            return
        own = False
        for parent_id in self._parents(ident):
            parent = self.graph.nodes[parent_id]
            kind, spec = self.graph.edges[(parent_id, ident)]
            if parent.first_party and kind not in INDIRECT_KINDS:
                own = True
                del self.graph.edges[(parent_id, ident)]
                self._edit("remove", parent, node, kind, spec)
        for parent_id in self._parents(ident):
            parent = self.graph.nodes[parent_id]
            if owner := self._container(parent_id, ident):
                message = f"Still installed, because {owner.label} contains a copy"
                self._conflict(node.label, parent.label, None, message)
                continue
            by = "an unrecorded package" if parent.first_party else parent.label
            if own:
                message = f"Still installed, because {by} needs it"
            else:
                message = f"{by[0].upper()}{by[1:]} needs it and may stop working without it"
                del self.graph.edges[(parent_id, ident)]
            self._conflict(node.label, by, self._quiet_spec(parent, node), message)
        if not self._parents(ident):
            self.graph.nodes[ident].sources.clear()
        self._note_unrecorded(node)

    def _quiet_spec(self, parent: Node, node: Node) -> str | None:
        edge = self.graph.edges.get((parent.ident, node.ident))
        return edge[1] if edge else None

    def _note_unrecorded(self, node: Node) -> None:
        """Flat lockfiles do not say what brings a package in, so nothing can be pruned."""
        unrecorded = sum(
            1
            for (p, _), (kind, _) in self.graph.edges.items()
            if kind in INDIRECT_KINDS and p[4] == node.ecosystem
        )
        if unrecorded:
            self._note(
                f"The project's files do not record what brings in {unrecorded} of its packages, "
                f"so packages that only {node.name} needs could not be identified and are kept"
            )

    def upgrade(
        self, ident: Ident, version: str, force: bool = False, strict: bool = False
    ) -> Ident:
        """`strict`: a change that the build tool would refuse is not made."""
        node = self.graph.nodes[ident]
        if version == node.version:
            raise InvalidChange(f"{node.name} is already at {version}")
        self._fill(node.ecosystem)
        self.registry.release(node.ecosystem, node.name, version)  # must exist
        if node.ecosystem == "maven":
            self._change_java(
                node,
                lambda java: java.upgrade(node.name, node.version, version),
                lambda gradle: gradle.upgrade(node.name, node.version, version),
                strict,
            )
            return (node.name, version, False, False, "maven")
        if node.ecosystem == "nuget":
            version = normal_nuget(version)
            self._change_dotnet(
                node,
                lambda net: net.upgrade(node.name, node.version, version),
                lambda old: old.upgrade(node.name, node.version, version),
            )
            return (node.name, version, False, False, "nuget")
        if not self._runs(node.ecosystem, node.name, version, node.sources):
            needs = self.registry.release(node.ecosystem, node.name, version).runtime
            message = f"{version} needs {needs}, which the project's own files rule out"
            self._conflict(node.name, "The project", None, message)
        new, created = self._node(node.ecosystem, node.name, version, node.sources)
        forced: list[str] = []
        accepted_by_others = declared = False
        copies: dict[tuple[Ident, Ident], tuple[str, str | None]] = {}
        for parent_id in self._parents(ident):
            parent = self.graph.nodes[parent_id]
            kind, spec = self.graph.edges[(parent_id, ident)]
            if owner := self._container(parent_id, ident):
                message = f"{owner.label} contains a copy of {node.label}, which stays"
                self._conflict(node.name, owner.label, None, message)
                if (parent_id, ident) not in self.loose:
                    continue
                copies[(parent_id, ident)] = (kind, spec)
            if (
                parent.first_party
                and node.ecosystem in _FILLED
                and (spec is None or ranges.satisfies(node.ecosystem, version, spec))
            ):
                self._move(parent_id, ident, new.ident, spec)
                self._edit("refresh", parent, new, kind, spec, version=version)
                if kind in INDIRECT_KINDS:
                    self._note(
                        f"It is not known what brings in {node.name}, so nothing could be "
                        f"checked about whether that accepts {version}"
                    )
                declared = True
                continue
            if parent.first_party and kind in INDIRECT_KINDS:
                self._move(parent_id, ident, new.ident, None)
                if node.ecosystem != "go":
                    self._note(
                        f"It is not recorded what brings in {node.name}, so nothing could be "
                        f"checked about whether that package accepts {version}"
                    )
                self._edit("set", parent, new, kind, spec)
                declared = True
                continue
            if parent.first_party:
                self._move(parent_id, ident, new.ident, updated_spec(node.ecosystem, spec, version))
                self._edit("set", parent, new, kind, spec)
                declared = True
                continue
            wanted = self.requirement(parent, node)
            accepted = ranges.satisfies(node.ecosystem, version, wanted)
            if accepted is None:
                self._note(f"It is unknown whether {parent.label} accepts {node.name} {version}")
            if accepted is not False:
                self._move(parent_id, ident, new.ident, spec)
                accepted_by_others = True
            elif force and self._tool(node) in OVERRIDE_TOOLS:
                self._move(parent_id, ident, new.ident, spec)
                forced.append(wanted or "")
                self._conflict(
                    node.name,
                    parent.label,
                    wanted,
                    f"Asks for {wanted}, so {version} has to be forced and is untested with it",
                )
            elif node.ecosystem in _FLAT:
                self._move(parent_id, ident, new.ident, spec)
                self._conflict(
                    node.name,
                    parent.label,
                    wanted,
                    f"Asks for {wanted}, so the package manager will refuse {version}",
                )
            else:
                self._conflict(
                    node.name,
                    parent.label,
                    wanted,
                    f"Asks for {wanted}, so {node.label} stays installed for it",
                )
        self.graph.edges |= copies
        several = (
            len(self._versions(node.ecosystem, node.name, node.sources)) > 2
        )  # besides old and new
        for wanted in sorted(set(forced)):
            self._lock_edit("override", node, version, wanted if several else None)
        if accepted_by_others and not declared and not forced:
            self._lock_edit("refresh", node, version, None)
        if created:
            self._expand(new, node)
        self._note_newest(new)
        return new.ident

    def _note_newest(self, node: Node) -> None:
        """The commands of these tools do not take a version."""
        tool, how = _NEWEST.get(node.ecosystem, ("", ""))
        if not tool or node.ident not in self.graph.nodes:
            return
        newest = self._agreed(node, None, node.sources)
        if newest and ranges.order_key(node.ecosystem, newest) > ranges.order_key(
            node.ecosystem, node.version
        ):
            how = how.format(name=node.name.rpartition("/")[2], version=node.version)
            self._note(
                f"{tool} installs the newest version that fits, for {node.name} up to {newest}. "
                f"To get {node.version}, {how}"
            )

    def replace(self, ident: Ident, name: str, version: str | None) -> Ident:
        node = self.graph.nodes[ident]
        if node.ecosystem == "packagist":
            name = name.lower()
        if name == node.name:
            raise InvalidChange("Choose a different package to replace it with")
        self._fill(node.ecosystem)
        version = version or self._best(node.ecosystem, name, None, node.sources)
        if version is None:
            raise InvalidChange(f"{name} has no published version")
        self.registry.release(node.ecosystem, name, version)
        direct = [
            p
            for p in self._parents(ident)
            if self.graph.nodes[p].first_party
            and self.graph.edges[(p, ident)][0] not in INDIRECT_KINDS
        ]
        # Those files do not mark what is direct, so the project itself has to say (or not).
        if not direct and not node.sources & (self._locks() | self._old_style()):
            raise InvalidChange(
                f"{node.name} is not a direct dependency, so the project cannot swap it itself"
            )
        if node.ecosystem == "maven":
            self._change_java(
                node,
                lambda java: java.replace(node.name, name, version),
                lambda gradle: gradle.replace(node.name, name, version),
            )
            for left in self._versions("maven", node.name, self._poms()):
                for parent in (self.graph.nodes[p] for p in self._parents(left.ident)):
                    self._conflict(
                        left.label,
                        parent.label,
                        None,
                        f"Still installed, because {parent.label} needs it",
                    )
            self._note(
                f"{name} is a different package; whether it can do what {node.name} does here "
                "was not checked"
            )
            return (name, version, False, False, "maven")
        if node.ecosystem == "nuget":
            exact = normal_nuget(version)
            self._change_dotnet(
                node,
                lambda net: net.replace(node.name, name, exact),
                lambda old: old.replace(node.name, name, exact),
            )
            self._note(
                f"{name} is a different package; whether it can do what {node.name} does here "
                "was not checked"
            )
            return (name, version, False, False, "nuget")
        new, created = self._node(node.ecosystem, name, version, node.sources)
        for parent_id in direct:
            parent = self.graph.nodes[parent_id]
            kind, spec = self.graph.edges[(parent_id, ident)]
            self._move(parent_id, ident, new.ident, updated_spec(node.ecosystem, None, version))
            self._edit("replace", parent, node, kind, spec, new_name=name, version=version)
        for parent_id in self._parents(ident):
            parent = self.graph.nodes[parent_id]
            by = "an unrecorded package" if parent.first_party else parent.label
            self._conflict(node.label, by, None, f"Still installed, because {by} needs it")
        self._note(
            f"{name} is a different package; whether it can do what {node.name} does here "
            "was not checked"
        )
        self._note_unrecorded(node)
        if created:
            self._expand(new, None)
        return new.ident

    def _root_name(self, lockfile: str) -> str:
        return next((n.name for n in self.graph.roots if n.version == lockfile), "")

    def _edit(
        self,
        action: str,
        parent: Node,
        node: Node,
        kind: str,
        spec: str | None,
        new_name: str | None = None,
        version: str | None = None,
    ) -> None:
        self.edits.append(
            ManifestEdit(
                action,
                node.ecosystem,
                parent.name,
                self._lockfile(parent),
                node.name,
                old_spec=spec,
                version=version or (node.version if action == "set" else None),
                new_name=new_name,
                kind=kind,
            )
        )

    def _lock_edit(self, action: str, node: Node, version: str, spec: str | None) -> None:
        for lockfile in sorted(node.sources):
            self.edits.append(
                ManifestEdit(
                    action,
                    node.ecosystem,
                    self._root_name(lockfile),
                    lockfile,
                    node.name,
                    old_spec=spec,
                    version=version,
                )
            )

    def fix(
        self,
        ident: Ident,
        affected: Callable[..., bool],  # (version), for Maven also (version, name)
        others_found: Callable[[list[str]], dict[str, int]] = lambda _versions: {},
    ) -> dict[str, Any]:
        """Move a package to a version that `affected` clears, with the least disruption.

        `others_found` counts all advisories of candidate versions, so that a fix does not
        swap one set of problems for another when a cleaner version exists."""
        node = self.graph.nodes[ident]
        eco = node.ecosystem
        self._fill(eco)
        out: dict[str, Any] = {"package": node.label, "to": None, "how": None, "reason": None}
        copies = {
            p: owner
            for p in self._parents(ident)
            if (p, ident) not in self.loose and (owner := self._container(p, ident))
        }
        if copies and len(copies) == len(self._parents(ident)):
            owner = min(copies.values(), key=lambda n: n.label)
            return out | {
                "reason": f"{owner.label} contains this copy, so only a newer {owner.name} "
                "can replace it"
            }
        try:
            listing = self.registry.listing(eco, node.name)
        except NotSimulated:
            return out | {"reason": "Changes to this kind of package cannot be simulated yet"}
        except (PackageNotFound, RegistryUnavailable) as exc:
            found = "is not in the public registry" if isinstance(exc, PackageNotFound) else None
            return out | {"reason": f"{node.name} {found or 'could not be looked up'}"}
        current = ranges.order_key(eco, node.version)
        clean = [
            v
            for v in listing.versions
            if ranges.order_key(eco, v) > current
            and not ranges.is_prerelease(eco, v)
            and not affected(v)
        ]
        if clean and not (
            runs := [v for v in clean if self._runs(eco, node.name, v, node.sources)]
        ):
            needs = self.registry.release(eco, node.name, clean[0]).runtime
            return out | {
                "reason": f"Only {clean[0]} or later is free of these advisories, and that needs "
                f"{needs}, which the project does not allow"
            }
        clean = runs if clean else clean
        along: list[Node] = []
        if eco == "maven":
            try:
                clean, along = self._java_candidates(node, clean, affected)
            except InvalidChange as exc:
                return out | {"reason": str(exc)}
        if not clean:
            return out | {"reason": "No later version without these advisories is published"}
        if eco == "maven" and node.sources & self._locks():
            try:
                led = [
                    v for v in self._open_gradle().allowed(node.name, node.version) if v in clean
                ]
            except (InvalidChange, PackageNotFound, RegistryUnavailable) as exc:
                return out | {"reason": str(exc)}
            clean = led[:1] or clean
        others: list[tuple[Node, str | None]] = []
        for parent_id in self._parents(ident):
            parent = self.graph.nodes[parent_id]
            if not parent.first_party and parent_id not in copies:
                others.append((parent, self.requirement(parent, node)))
        fitting = [
            v for v in clean if all(ranges.satisfies(eco, v, s) is not False for _, s in others)
        ]

        def cleanest(versions: list[str]) -> list[str]:
            if len(versions) > 2 * _CANDIDATES:
                versions = versions[:_CANDIDATES] + versions[-_CANDIDATES:]
            counts = others_found(versions)
            fewest = min(counts.get(v, 0) for v in versions)
            return [v for v in versions if counts.get(v, 0) == fewest]

        def gentlest(versions: list[str]) -> str:
            same = (v for v in versions if ranges.breaking(eco, node.version, v) is False)
            return next(same, versions[0])

        if eco == "nuget":
            try:
                modern = bool(node.sources & self._solution())
                old_style = bool(node.sources & self._old_style())
                reached, how = None, ""
                if modern:
                    reached, how = self._fix_dotnet(node, clean, cleanest)
                if old_style:
                    also, note = self._fix_configs(node, clean, cleanest)
                    if modern and (reached is None) != (also is None):
                        self._note(
                            f"{node.name} {node.version} stays in some of the projects: "
                            f"{note if also is None else how}"
                        )
                    reached, how = (reached, how) if reached else (also, note)
            except (InvalidChange, PackageNotFound, RegistryUnavailable) as exc:
                return out | {"reason": str(exc)}
            return out | ({"to": reached, "how": how} if reached else {"reason": how})
        if fitting:
            options = fitting = cleanest(fitting)
            direct = any(self.graph.nodes[p].first_party for p in self._parents(ident))
            version = fitting[-1] if eco in _TAKES_NEWEST and not direct else gentlest(fitting)
            if direct and eco == "rubygems":  # Bundler takes the newest of a "~>" range
                fitting = [v for v in fitting if not ranges.breaking(eco, version, v)]
                version = fitting[-1]
            how = "declared" if direct else "managed" if eco == "maven" else "within_ranges"
            if direct and eco in _FILLED:
                own = [
                    self.graph.edges[(p, ident)][1]
                    for p in self._parents(ident)
                    if self.graph.nodes[p].first_party
                ]
                allowed = [
                    v for v in options if all(s is None or ranges.satisfies(eco, v, s) for s in own)
                ]
                if allowed:
                    options, version, how = allowed, allowed[-1], "within_ranges"
                else:
                    version = [v for v in options if not ranges.breaking(eco, version, v)][-1]
            if eco in _LIFTED:  # nothing can be forced, so a conflict would be the end of it
                near = [v for v in options if not ranges.breaking(eco, version, v)][::-1]
                near = near[:: max(1, len(near) // (_TRIES - 2))]  # over the whole series
                first: Conflict | None = None
                for v in list(dict.fromkeys([version, *near, *options]))[:_TRIES]:
                    problem = self._attempt(node, v)
                    if problem is None:
                        return out | {"to": v, "how": how}
                    first = first or problem
                assert first is not None
                return out | {
                    "reason": f"{version} does not fit the other packages. {first.package}, "
                    f"{first.required_by}: {first.message}"
                }
        elif self._tool(node) in OVERRIDE_TOOLS:
            version, how = gentlest(cleanest(clean)), "forced"
        else:
            refusing = [o for o in others if ranges.satisfies(eco, clean[0], o[1]) is False]
            refusing.sort(key=lambda o: not o[0].is_direct)
            if eco in _LIFTED and (reached := self._lift(node, [p for p, _ in refusing])):
                # Better than nothing if that is not a clean version, and said as it is.
                how = "with_parent" if reached in clean else "partly"
                return out | {"to": reached, "how": how}
            parent, spec = (refusing or others)[0]
            return out | {
                "reason": f"{parent.label} asks for {spec}; a newer {parent.name} is needed first"
            }
        made, locked = len(self.edits), eco == "maven" and bool(node.sources & self._locks())
        try:
            self.upgrade(ident, version, force=how == "forced", strict=eco == "maven")
        except (PackageNotFound, RegistryUnavailable):
            return out | {"reason": f"{node.name} {version} could not be looked up"}
        except InvalidChange as exc:
            if eco != "maven":
                raise
            return out | {"reason": str(exc)}
        if locked:
            own = {e.action for e in self.edits[made:] if e.name == node.name}
            how = "constraint" if "override" in own else how if "set" in own else "within_ranges"
        for other in along:
            if other.ident in self.graph.nodes:
                # One that cannot follow is named in the warnings (simulation/java.py).
                with contextlib.suppress(InvalidChange, PackageNotFound, RegistryUnavailable):
                    self.upgrade(other.ident, version, strict=True)
        return out | {"to": version, "how": how}

    def _attempt(self, node: Node, version: str) -> Conflict | None:
        """Changes a version unless that leads to a conflict, which is returned instead."""
        nodes = {i: replace(n, sources=set(n.sources)) for i, n in self.graph.nodes.items()}
        graph = ScanGraph(nodes, dict(self.graph.edges))
        lists = [list(x) for x in (self.edits, self.conflicts, self._passing, self.uncertain)]
        added = set(self.added)
        problem: Conflict | None = None
        try:
            self.upgrade(node.ident, version)
            self.finish()
            problem = next((c for c in self.conflicts if c not in lists[1]), None)
        except (PackageNotFound, RegistryUnavailable, InvalidChange):
            problem = Conflict(node.name, node.label, None, f"{version} could not be looked up")
        if problem is not None:
            self.graph, self.added = graph, added
            self.edits, self.conflicts, self._passing, self.uncertain = lists
            self.graph.recompute()
        return problem

    def _lift(self, node: Node, refusing: list[Node]) -> str | None:
        """Tries the newest compatible release of a direct dependency that holds `node` back.
        Returns the version of `node` that comes with it."""
        eco = node.ecosystem
        for parent in refusing:
            if not parent.is_direct or parent.is_local:
                continue
            try:
                newer = [
                    v
                    for v in self.registry.listing(eco, parent.name).versions
                    if ranges.order_key(eco, v) > ranges.order_key(eco, parent.version)
                    and not ranges.is_prerelease(eco, v)
                    and ranges.breaking(eco, parent.version, v) is False
                    and self._runs(eco, parent.name, v, parent.sources)
                ]
            except (PackageNotFound, RegistryUnavailable):
                continue
            for version in newer[: -_TRIES - 1 : -1]:
                requires = self.registry.release(eco, parent.name, version).requires
                spec = next((r.spec for r in requires if r.name == node.name), None)
                if ranges.satisfies(eco, node.version, spec):
                    break  # still content with the version that has to go
                if self._attempt(parent, version) is None:
                    now = [n.version for n in self._versions(eco, node.name, node.sources)]
                    return now[0] if now else None
        return None

    def _runs(self, eco: str, name: str, version: str, sources: set[str]) -> bool:
        """Whether some PHP or Ruby version the project allows can run a release."""
        allowed = [self.runtimes[s] for s in sources if self.runtimes.get(s)]
        if not allowed:
            return True
        try:
            _, _, spec = (self.registry.release(eco, name, version).runtime or "").partition(" ")
        except (PackageNotFound, RegistryUnavailable):
            return True
        return not spec or all(
            any(ranges.satisfies(eco, language, spec) is not False for language in languages)
            for languages in allowed
        )

    def _agreed(self, node: Node, spec: str | None, sources: set[str]) -> str | None:
        """The newest release of `node` that a new requirement and all present ones accept."""
        eco, specs = node.ecosystem, [spec]
        for parent_id in self._parents(node.ident):
            parent = self.graph.nodes[parent_id]
            if parent.first_party or self._parents(parent_id):  # not one just replaced
                specs.append(self.requirement(parent, node))
        return next(
            (
                v
                for v in reversed(self.registry.listing(eco, node.name).versions)
                if not ranges.is_prerelease(eco, v)
                and all(s is None or ranges.satisfies(eco, v, s) for s in specs)
                and self._runs(eco, node.name, v, sources)
            ),
            None,
        )

    def _best(self, eco: str, name: str, spec: str | None, sources: set[str]) -> str | None:
        version = self.registry.best(eco, name, spec)
        if version is None or self._runs(eco, name, version, sources):
            return version
        return next(
            (
                v
                for v in reversed(self.registry.listing(eco, name).versions)
                if not ranges.is_prerelease(eco, v)
                and (spec is None or ranges.satisfies(eco, v, spec))
                and self._runs(eco, name, v, sources)
            ),
            None,
        )

    # -- Resolution --------------------------------------------------------------------

    def _expand(self, start: Node, replaces: Node | None) -> None:
        """Resolve what a new package version needs, and what that needs in turn."""
        queue: deque[tuple[Node, Node | None]] = deque([(start, replaces)])
        inside: dict[Ident, Ident] = {}  # new packages that come in another one's download
        while queue:
            node, old = queue.popleft()
            if node.ident not in self.graph.nodes:
                continue  # superseded by a later step
            release = self._release(node)
            if release is None:
                continue
            had = {self.graph.nodes[c].name for c in self._children(old.ident)} if old else set()
            wanted = [r for r in release.requires if not r.conditional or r.name in had]
            if node.ecosystem in ("go", "swift"):
                wanted = self._needed(node, wanted, old)
            if node.ecosystem == "go" and old is not None:
                self._note_unneeded(node, old, {r.name for r in release.requires})
            self.registry.warm(node.ecosystem, [r.name for r in wanted if _plain(r.spec)])
            if release.contains:
                self._note(
                    f"{node.label} contains copies of {len(release.contains)} packages. The "
                    "registry does not say in which versions. The newest that fit are shown, but "
                    "the real ones can be older and have more known vulnerabilities"
                )
            for need in wanted:
                owner = inside.get(node.ident)
                if owner is None and need.name in release.contains:
                    owner = node.ident
                before = set(self._children(node.ident)) if owner else set()
                for resolved, previous in self._resolve(node, need):
                    queue.append((resolved, previous))
                    if owner:
                        inside[resolved.ident] = owner
                for child in set(self._children(node.ident)) - before if owner else ():
                    self.contained[(node.ident, child)] = {owner}
            for name, spec in release.conflicts.items():
                for other in self._versions(node.ecosystem, name, node.sources):
                    if ranges.satisfies(node.ecosystem, other.version, spec):
                        message = f"Cannot be installed together with {other.label}"
                        self._met(
                            Conflict(name, node.label, spec, message),
                            lambda a=node.ident, b=other.ident: (
                                a in self.graph.nodes and b in self.graph.nodes
                            ),
                        )

    def _note_unneeded(self, node: Node, old: Node, needs: set[str]) -> None:
        """go.mod does not record who needs a module, so none can be dropped for certain."""
        before = self._release(old)
        gone = {r.name for r in before.requires} - needs if before else set()
        left = sorted(
            n.name
            for n in self.graph.nodes.values()
            if n.ecosystem == "go"
            and n.name in gone
            and n.sources & node.sources
            and all(
                self.graph.edges[(p, n.ident)][0] in INDIRECT_KINDS for p in self._parents(n.ident)
            )
        )
        if left:
            self._note(
                f"{node.label} no longer asks for {', '.join(left)}. They are kept here, because "
                "go.mod does not record what else needs them; go mod tidy removes those that "
                "nothing needs"
            )

    def _needed(self, node: Node, wanted: list[Requires], old: Node | None) -> list[Requires]:
        """go.mod and Package.swift also list what only tests use. One that the old version
        required as well, yet the project does not have, is evidently not needed."""
        present = {n.name for n in self.graph.nodes.values() if n.ecosystem == node.ecosystem}
        absent = {r.name for r in wanted} - present
        if absent and old is not None and (before := self._release(old)) is not None:
            absent &= {r.name for r in before.requires}
            return [r for r in wanted if r.name not in absent]
        return wanted

    def _resolve(self, parent: Node, need: Requires) -> list[tuple[Node, Node | None]]:
        """Link `parent` to a package that meets `need`; returns packages to expand."""
        eco, name, spec = parent.ecosystem, need.name, need.spec
        if eco == "npm" and spec and spec.startswith("npm:"):  # an alias
            name, _, spec = spec[4:].rpartition("@")
            if not name:
                name, spec = need.spec[4:], None  # type: ignore[index]
        if not _plain(spec):
            self._note(f"{parent.label} needs {name} from {spec}, which was not resolved")
            return []
        installed = self._versions(eco, name, parent.sources)
        for candidate in installed:
            if spec is None or ranges.satisfies(eco, candidate.version, spec):
                self._link(parent, candidate, need)
                return []
        if not installed and (other := self._stand_in(parent, need)):
            same = other.name == name
            self._link(parent, other, need if same else Requires(other.name, None, need.kind))
            return []
        if need.kind == "peer" and installed:
            self._conflict(
                name,
                parent.label,
                spec,
                f"Expects {spec} beside it, but the project has {installed[0].version}",
            )
            return []
        try:
            version = None
            if eco in _LIFTED and installed:
                version = self._agreed(installed[0], spec, parent.sources)
            version = version or self._best(eco, name, spec, parent.sources)
        except PackageNotFound:
            self._note(f"{name}, needed by {parent.label}, is not in the public registry")
            return []
        except RegistryUnavailable as exc:
            self._note(f"{name}, needed by {parent.label}, could not be resolved: {exc}")
            return []
        if version is None:
            self._note(f"No published version of {name} meets {spec}, needed by {parent.label}")
            return []

        moved = self._replaceable(eco, installed, version)
        new, created = self._node(eco, name, version, parent.sources)
        if moved is not None:
            for other_id in self._parents(moved.ident):
                other = self.graph.nodes[other_id]
                asked = self.requirement(other, moved)
                if ranges.satisfies(eco, version, asked) is False:
                    message = f"Asks for {asked}, but {parent.label} needs {spec}"
                    self._met(
                        Conflict(name, other.label, asked, message),
                        self._refused(other_id, name, asked),
                    )
                kind, old_spec = self.graph.edges[(other_id, moved.ident)]
                self._move(other_id, moved.ident, new.ident, old_spec)
                if (
                    other.first_party
                    and eco != "go"
                    and ranges.satisfies(eco, version, asked) is False
                ):
                    self._edit("set", other, new, kind, old_spec)
        self._link(parent, new, need)
        return [(new, moved)] if created else []

    def _stand_in(self, parent: Node, need: Requires) -> Node | None:
        """What is there instead of a published package: one from a private source or a
        branch, or with Composer one that replaces or provides it."""
        eco = parent.ecosystem
        here = [
            n
            for n in self.graph.nodes.values()
            if n.ecosystem == eco and n.sources & parent.sources and not n.is_root
        ]
        if own := next((n for n in here if n.is_local and n.name == need.name), None):
            return own
        if eco != "packagist":
            return None
        used = {child for _, child in self.graph.edges}
        here = [n for n in here if not n.is_local and n.ident in used]
        self.registry.warm(eco, [n.name for n in here])
        for node in here:
            with contextlib.suppress(PackageNotFound, RegistryUnavailable):
                offered = self.registry.release(eco, node.name, node.version).provides
                version = offered.get(need.name)
                if version and ranges.satisfies(eco, version, need.spec) is not False:
                    return node
        return None

    def _replaceable(self, eco: str, installed: list[Node], version: str) -> Node | None:
        """The installed version that has to give way to `version`, if any."""
        if not installed:
            return None
        if eco in _FLAT:
            return installed[0]
        if eco == "cargo":
            return next(
                (n for n in installed if ranges.breaking(eco, n.version, version) is False), None
            )
        return None

    def _link(self, parent: Node, child: Node, need: Requires) -> None:
        if parent.ident != child.ident:
            self.graph.edges[(parent.ident, child.ident)] = (need.kind, need.spec)

    # -- Result ------------------------------------------------------------------------

    def finish(self) -> ScanGraph:
        """Recompute the graph and drop packages nothing needs any more."""
        while True:
            self.graph.recompute()
            orphans = [
                i
                for i, n in self.graph.nodes.items()
                if not n.is_root and n.depth is None and (i in self._reachable or i in self.added)
            ]
            if not orphans:
                gone = [c for c, holds in self._passing if not holds()]
                self.conflicts = [c for c in self.conflicts if c not in gone]
                self._passing = [p for p in self._passing if p[0] not in gone]
                return self.graph
            for ident in orphans:
                self._drop(ident)


def _part(
    graph: ScanGraph, eco: str, files: set[str]
) -> tuple[set[Ident], set[tuple[Ident, Ident]]]:
    """The packages from the given files, and what they need."""
    part = {i for i, n in graph.nodes.items() if n.ecosystem == eco and n.sources & files}
    return part, {(parent, child) for parent, child in graph.edges if parent in part}


def _named(graph: ScanGraph, eco: str, files: set[str]) -> set[tuple[Ident, Ident]]:
    """The packages that the given files list."""
    return {(p, c) for p, c in graph.edges if p[4] == eco and p[2] and p[1] in files}


def _plain(spec: str | None) -> bool:
    """False for Git, URL, file and workspace references."""
    return spec is None or not (":" in spec or "/" in spec)


def updated_spec(ecosystem: str, old: str | None, version: str) -> str:
    """`version` written in the style of the range it replaces."""
    bare = version.removeprefix("v") if ecosystem != "go" else version
    old = (old or "").strip()
    if ":" in old:  # npm:other-name@^1.0.0 or workspace:^
        head, at, tail = old.rpartition("@")
        return f"{head}@{updated_spec(ecosystem, tail, version)}" if at else old
    if ecosystem == "go":
        return bare
    if ecosystem == "pypi":
        if old.startswith("^") or (old.startswith("~") and not old.startswith("~=")):
            return f"{old[0]}{bare}"
        return f"=={bare}" if old.startswith("==") else f">={bare}"
    if ecosystem == "rubygems":
        if old and (old[0].isdigit() or old.startswith("=")):
            return bare
        # "~> 2.2" keeps to 2.x; the second part asks for the fixed version at least.
        major_minor = ".".join(bare.split(".")[:2])
        if old.startswith(">"):
            return f">= {bare}"
        if old.startswith("~>") and old.partition(",")[0].count(".") > 1:
            return f"~> {bare}"
        return f"~> {major_minor}, >= {bare}"
    if ecosystem == "swift":
        parsed = semver.parse(bare)
        if old.startswith("=") or parsed is None:
            return f"={bare}"
        return f">={bare} <{parsed.major + 1}.0.0"
    if ecosystem == "hex":
        numbers = bare.partition("-")[0].split(".")
        if old[:2] in ("==", ">=") and " " not in old[2:].strip():
            return f"{old[:2]} {bare}"
        if old.startswith("~>") and old.count(".") > 1 or "-" in bare:
            return f"~> {bare}"
        if old[:1].isdigit():
            return bare
        # "~> 1.14" keeps to 1.x; the second part asks for the fixed version at least.
        return f"~> {'.'.join(numbers[:2])} and >= {bare}"
    if ecosystem == "packagist" and "*" in old and old != "*":
        return f"~{bare}"
    if old[:1] in ("^", "~"):
        return f"{old[0]}{bare}"
    if ecosystem == "cargo":
        return bare
    return bare if old[:1].isdigit() else f"^{bare}"
