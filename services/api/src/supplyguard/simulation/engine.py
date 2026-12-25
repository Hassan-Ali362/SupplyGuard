"""Applies proposed dependency changes to a copy of a scan's dependency graph.

New versions are resolved from registry metadata the way the ecosystem's package manager
usually would. The result is a prediction: only running the package manager gives the
real lockfile. Everything that could not be determined is recorded, never assumed away.
"""

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from supplyguard.deps.graph import INDIRECT_KINDS, Ident, Node, ScanGraph
from supplyguard.simulation import ranges
from supplyguard.simulation.registry import (
    NotSimulated,
    PackageNotFound,
    Registry,
    RegistryUnavailable,
    Release,
    Requires,
)

# One version of a package per project; npm can install several side by side, and Cargo
# can do so for incompatible versions.
_FLAT = {"pypi", "go"}
# Tools that can force a version on packages that did not ask for it.
OVERRIDE_TOOLS = {"npm", "pnpm", "yarn", "bun", "uv", "pdm"}
_MAX_NEW_PACKAGES = 400
_CANDIDATES = 40  # versions checked from each end of the list when choosing a fix


class InvalidChange(Exception):
    """The requested change makes no sense for this scan. The message is shown."""


@dataclass
class ManifestEdit:
    """A change the developer would make to one of the project's own files."""

    action: str  # set | remove | replace | override | refresh (lockfile only)
    ecosystem: str
    project: str  # name of the project or workspace member
    lockfile: str
    name: str
    old_spec: str | None = None
    version: str | None = None
    new_name: str | None = None
    kind: str = "prod"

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
    edits: list[ManifestEdit] = field(default_factory=list)
    conflicts: list[Conflict] = field(default_factory=list)
    uncertain: list[str] = field(default_factory=list)
    added: set[Ident] = field(default_factory=set)
    _reachable: set[Ident] = field(default_factory=set)

    def __post_init__(self) -> None:
        self._reachable = {i for i, n in self.graph.nodes.items() if n.depth is not None}

    # -- Graph helpers -----------------------------------------------------------------

    def _parents(self, ident: Ident) -> list[Ident]:
        return [p for p, c in self.graph.edges if c == ident]

    def _children(self, ident: Ident) -> list[Ident]:
        return [c for p, c in self.graph.edges if p == ident]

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

    # -- Changes -----------------------------------------------------------------------

    def remove(self, ident: Ident) -> None:
        node = self.graph.nodes[ident]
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

    def upgrade(self, ident: Ident, version: str, force: bool = False) -> Ident:
        node = self.graph.nodes[ident]
        if version == node.version:
            raise InvalidChange(f"{node.name} is already at {version}")
        self.registry.release(node.ecosystem, node.name, version)  # must exist
        new, created = self._node(node.ecosystem, node.name, version, node.sources)
        forced: list[str] = []
        accepted_by_others = declared = False
        for parent_id in self._parents(ident):
            parent = self.graph.nodes[parent_id]
            kind, spec = self.graph.edges[(parent_id, ident)]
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
        several = (
            len(self._versions(node.ecosystem, node.name, node.sources)) > 2
        )  # besides old and new
        for wanted in sorted(set(forced)):
            self._lock_edit("override", node, version, wanted if several else None)
        if accepted_by_others and not declared and not forced:
            self._lock_edit("refresh", node, version, None)
        if created:
            self._expand(new, node)
        return new.ident

    def replace(self, ident: Ident, name: str, version: str | None) -> Ident:
        node = self.graph.nodes[ident]
        if name == node.name:
            raise InvalidChange("Choose a different package to replace it with")
        version = version or self.registry.best(node.ecosystem, name, None)
        if version is None:
            raise InvalidChange(f"{name} has no published version")
        self.registry.release(node.ecosystem, name, version)
        direct = [
            p
            for p in self._parents(ident)
            if self.graph.nodes[p].first_party
            and self.graph.edges[(p, ident)][0] not in INDIRECT_KINDS
        ]
        if not direct:
            raise InvalidChange(
                f"{node.name} is not a direct dependency, so the project cannot swap it itself"
            )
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
        affected: Callable[[str], bool],
        others_found: Callable[[list[str]], dict[str, int]] = lambda _versions: {},
    ) -> dict[str, Any]:
        """Move a package to a version that `affected` clears, with the least disruption.

        `others_found` counts all advisories of candidate versions, so that a fix does not
        swap one set of problems for another when a cleaner version exists."""
        node = self.graph.nodes[ident]
        eco = node.ecosystem
        out: dict[str, Any] = {"package": node.label, "to": None, "how": None, "reason": None}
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
        if not clean:
            return out | {"reason": "No later version without these advisories is published"}
        others: list[tuple[Node, str | None]] = []
        for parent_id in self._parents(ident):
            parent = self.graph.nodes[parent_id]
            if not parent.first_party:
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

        if fitting:
            fitting = cleanest(fitting)
            direct = len(others) < len(self._parents(ident))
            # `npm update` takes the newest version the ranges allow.
            version = fitting[-1] if eco == "npm" and not direct else gentlest(fitting)
            how = "declared" if direct else "within_ranges"
        elif self._tool(node) in OVERRIDE_TOOLS:
            version, how = gentlest(cleanest(clean)), "forced"
        else:
            refusing = [o for o in others if ranges.satisfies(eco, clean[0], o[1]) is False]
            parent, spec = (refusing or others)[0]
            return out | {
                "reason": f"{parent.label} asks for {spec}; a newer {parent.name} is needed first"
            }
        try:
            self.upgrade(ident, version, force=how == "forced")
        except (PackageNotFound, RegistryUnavailable):
            return out | {"reason": f"{node.name} {version} could not be looked up"}
        return out | {"to": version, "how": how}

    # -- Resolution --------------------------------------------------------------------

    def _expand(self, start: Node, replaces: Node | None) -> None:
        """Resolve what a new package version needs, and what that needs in turn."""
        queue: deque[tuple[Node, Node | None]] = deque([(start, replaces)])
        while queue:
            node, old = queue.popleft()
            if node.ident not in self.graph.nodes:
                continue  # superseded by a later step
            release = self._release(node)
            if release is None:
                continue
            had = {self.graph.nodes[c].name for c in self._children(old.ident)} if old else set()
            wanted = [r for r in release.requires if not r.conditional or r.name in had]
            if node.ecosystem == "go":
                wanted = self._go_needed(node, wanted, old)
            self.registry.warm(node.ecosystem, [r.name for r in wanted if _plain(r.spec)])
            for need in wanted:
                for resolved, previous in self._resolve(node, need):
                    queue.append((resolved, previous))

    def _go_needed(self, node: Node, wanted: list[Requires], old: Node | None) -> list[Requires]:
        """go.mod files also list modules that only tests use. One that the old version
        required as well, yet the project does not have, is evidently not needed."""
        present = {n.name for n in self.graph.nodes.values() if n.ecosystem == "go"}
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
        if need.kind == "peer" and installed:
            self._conflict(
                name,
                parent.label,
                spec,
                f"Expects {spec} beside it, but the project has {installed[0].version}",
            )
            return []
        try:
            version = self.registry.best(eco, name, spec)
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
                    self._conflict(
                        name,
                        other.label,
                        asked,
                        f"Asks for {asked}, but {parent.label} needs {spec}",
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
                return self.graph
            for ident in orphans:
                self._drop(ident)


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
    if old[:1] in ("^", "~"):
        return f"{old[0]}{bare}"
    if ecosystem == "cargo":
        return bare
    return bare if old[:1].isdigit() else f"^{bare}"
