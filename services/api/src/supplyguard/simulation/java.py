"""What-if changes to a Maven project.

A pom.xml has no lockfile beside it, so the change is made to a copy of the project's own
POM files and Maven's rules are applied to the result, exactly as a scan does. The predicted
versions are therefore those of the patch shown, not of an approximation.
"""

import re
from collections.abc import Callable, Iterator

from supplyguard.deps.graph import ScanGraph, merge
from supplyguard.deps.maven import ROOT, Fetch, MavenResolver, Pom, fill
from supplyguard.deps.model import LockfileError, LockGraph
from supplyguard.simulation import ranges
from supplyguard.simulation.engine import Conflict, InvalidChange, ManifestEdit
from supplyguard.simulation.pom import CannotEdit, edit_pom
from supplyguard.simulation.registry import RegistryUnavailable

_VARIABLE = re.compile(r"\$\{([^${}]+)\}")


def _packages(graph: LockGraph) -> set[tuple[str, str]]:
    return {(p.name, p.version) for p in graph.packages.values() if not p.local}


def _direct(graph: LockGraph, name: str) -> bool:
    return any(e.parent == ROOT and graph.packages[e.child].name == name for e in graph.edges)


def _brought_in_by(graph: LockGraph, name: str) -> list[str]:
    """Direct dependencies through which a package gets in."""
    above: dict[str, set[str]] = {}
    for edge in graph.edges:
        above.setdefault(edge.child, set()).add(edge.parent)
    seen = {p.key for p in graph.packages.values() if p.name == name}
    queue, found = list(seen), set()
    while queue:
        key = queue.pop()
        for parent in above.get(key, ()):
            if parent == ROOT:
                found.add(graph.packages[key].name)
            elif parent not in seen:
                seen.add(parent)
                queue.append(parent)
    return sorted(found)


class JavaProject:
    def __init__(self, texts: dict[str, str], analysed: list[str], fetch: Fetch) -> None:
        """`texts`: all of the project's POM files; `analysed`: those the scan resolved."""
        if missing := [p for p in analysed if p not in texts]:
            raise InvalidChange(f"{missing[0]} could not be read from the stored source")
        self._texts = texts
        self.analysed = analysed
        self._resolver = MavenResolver(texts, texts.get, fetch)
        self.graphs = self._resolve_all(texts, self._resolver)
        # Already missing in the scan, so not an effect of a change.
        self.known_gaps = {x for g in self.graphs.values() for x in (*g.gaps, *g.unpinned)}

    def _resolve_all(self, texts: dict[str, str], resolver: MavenResolver) -> dict[str, LockGraph]:
        try:
            graphs = {p: resolver.resolve(texts[p], p) for p in self.analysed}
        except LockfileError as exc:
            raise InvalidChange(exc.message) from exc
        if resolver.unavailable:
            raise RegistryUnavailable("Maven Central did not answer")
        return graphs

    def merged(self) -> ScanGraph:
        return merge(list(self.graphs.values()))

    # -- Trying edits ------------------------------------------------------------------

    def _try(
        self, texts: dict[str, str], resolver: MavenResolver, edits: list[ManifestEdit]
    ) -> tuple[dict[str, str], MavenResolver] | None:
        changed: dict[str, str] = {}
        try:
            for edit in edits:
                path = edit.lockfile
                changed[path] = edit_pom(changed.get(path, texts[path]), edit.as_dict())
            return texts | changed, resolver.with_files(changed)
        except (CannotEdit, LockfileError):
            return None

    def _change(
        self,
        concerns: Callable[[LockGraph], bool],
        options: Callable[[MavenResolver, str, LockGraph], Iterator[list[ManifestEdit]]],
        done: Callable[[LockGraph], bool],
        failure: str,
    ) -> list[ManifestEdit]:
        """For each POM the change concerns, the first edit that has the wanted effect and
        does not leave something else without a version that exists."""
        texts, resolver = self._texts, self._resolver
        made: list[ManifestEdit] = []
        for path in self.analysed:
            now = resolver.resolve(texts[path], path)
            if not concerns(now):  # or an edit to a shared parent already took care of it
                continue
            known = {*now.gaps, *now.unpinned}
            for edits in options(resolver, path, now):
                tried = self._try(texts, resolver, edits)
                if tried is None:
                    continue
                then = tried[1].resolve(tried[0][path], path)
                if tried[1].unavailable:
                    raise RegistryUnavailable("Maven Central did not answer")
                if done(then) and {*then.gaps, *then.unpinned} <= known:
                    (texts, resolver), made = tried, made + edits
                    break
            else:
                raise InvalidChange(failure.format(path=path))
        if not made:
            raise InvalidChange(failure.format(path="the project"))
        self.graphs = self._resolve_all(texts, resolver)
        self._texts, self._resolver = texts, resolver
        return made

    def _entries(
        self, resolver: MavenResolver, path: str, name: str, place: str
    ) -> Iterator[tuple[str, str, str | None]]:
        """Where the project itself names a package: file, name as written, version."""
        own, variables = resolver.own_lineage(path)
        for pom, where in own:
            for dep in pom.managed if place == "managed" else pom.dependencies:
                written = f"{fill(dep.group, variables)}:{fill(dep.artifact, variables)}"
                if written == name:
                    yield where, dep.name, dep.version

    def declares(self, name: str) -> bool:
        """Whether the project's own files give the version of a package."""
        return any(
            version is not None
            for path in self.analysed
            for place in ("dependencies", "managed")
            for _, _, version in self._entries(self._resolver, path, name, place)
        )

    def outside(self) -> list[tuple[str, str]]:
        """Parents and version lists from outside the project, with their version."""
        found: dict[tuple[str, str], None] = {}
        for path, _, ref in self._resolver.outside():
            _, variables = self._resolver.own_lineage(path)
            if version := fill(ref.version, variables):
                found[(fill(ref.name, variables) or ref.name, version)] = None
        return list(found)

    # -- The changes -------------------------------------------------------------------

    def update_outside(
        self, name: str, old: str, new: str, helps: Callable[[set[tuple[str, str]]], bool]
    ) -> list[ManifestEdit] | None:
        """Move a parent or imported version list, which moves all versions it sets. None if
        that is not possible or `helps`, given the resulting packages, says it is no use."""
        edits: dict[tuple[str, str], ManifestEdit] = {}
        for path, _, ref in self._resolver.outside():
            own, variables = self._resolver.own_lineage(path)
            if fill(ref.name, variables) != name or fill(ref.version, variables) != old:
                continue
            where, place = path, "parent" if ref.scope == "parent" else "managed"
            if place == "managed" and (at := _definition(ref.version or "", own)):
                where, place = at[0], f"property:{at[1]}"
            edits[(where, place)] = ManifestEdit(
                "set", "maven", "", where, name, ref.version, new, place=place, entry=ref.name
            )
        tried = self._try(self._texts, self._resolver, list(edits.values()))
        if tried is None:
            return None
        graphs = self._resolve_all(*tried)
        gaps = {gap for g in graphs.values() for gap in (*g.gaps, *g.unpinned)}
        if not gaps <= self.known_gaps or not helps(set().union(*map(_packages, graphs.values()))):
            return None
        self.graphs, (self._texts, self._resolver) = graphs, tried
        return list(edits.values())

    def upgrade(self, name: str, old: str, new: str) -> list[ManifestEdit]:
        def edit(action: str, where: str, **more: str | None) -> list[ManifestEdit]:
            return [ManifestEdit(action, "maven", "", where, name, version=new, **more)]

        def options(
            resolver: MavenResolver, path: str, _now: LockGraph
        ) -> Iterator[list[ManifestEdit]]:
            own, _ = resolver.own_lineage(path)
            for place in ("dependencies", "managed"):
                for where, entry, version in self._entries(resolver, path, name, place):
                    if version is None:
                        continue
                    if at := _definition(version, own):
                        yield edit(
                            "set", at[0], place=f"property:{at[1]}", entry=entry, old_spec=version
                        )
                    yield edit("set", where, place=place, entry=entry, old_spec=version)
            # A rule in the project's topmost own POM covers all of its modules.
            for where in dict.fromkeys((own[-1][1], path)):
                yield edit("override", where, place="managed")

        return self._change(
            lambda g: (name, old) in _packages(g),
            options,
            lambda g: (name, new) in _packages(g) and (name, old) not in _packages(g),
            f"No edit to {{path}} was found that changes {name} to {new} and leaves the other "
            "packages with versions that exist",
        )

    def remove(self, name: str) -> list[ManifestEdit]:
        """A direct dependency is deleted; any other is excluded from what brings it in."""
        if any(_direct(g, name) for g in self.graphs.values()):
            return self._drop("remove", name)

        def options(
            resolver: MavenResolver, path: str, now: LockGraph
        ) -> Iterator[list[ManifestEdit]]:
            edits = []
            for holder in _brought_in_by(now, name):
                entries = {
                    (where, entry): None
                    for where, entry, _ in self._entries(resolver, path, holder, "dependencies")
                }
                if not entries:
                    return  # it comes from a parent outside the project
                edits += [
                    ManifestEdit(
                        "exclude", "maven", "", where, name, place="dependencies", entry=entry
                    )
                    for where, entry in entries
                ]
            yield edits

        return self._change(
            lambda g: name in {n for n, _ in _packages(g)},
            options,
            lambda g: name not in {n for n, _ in _packages(g)},
            f"{name} could not be excluded with an edit to {{path}}",
        )

    def replace(self, name: str, new_name: str, version: str) -> list[ManifestEdit]:
        return self._drop("replace", name, new_name=new_name, version=version)

    def _drop(self, action: str, name: str, **more: str) -> list[ManifestEdit]:
        def options(
            resolver: MavenResolver, path: str, _now: LockGraph
        ) -> Iterator[list[ManifestEdit]]:
            entries = {
                (where, entry): None
                for where, entry, _ in self._entries(resolver, path, name, "dependencies")
            }
            yield [
                ManifestEdit(
                    action, "maven", "", where, name, place="dependencies", entry=entry, **more
                )
                for where, entry in entries
            ]

        return self._change(
            lambda g: _direct(g, name),
            options,
            lambda g: (
                not _direct(g, name)
                and (action == "remove" or (more["new_name"], more["version"]) in _packages(g))
            ),
            f"{name} is not declared in {{path}} in a way that can be edited; a parent from "
            "outside the project may add it",
        )


def _definition(version: str, own: list[tuple[Pom, str]]) -> tuple[str, str] | None:
    """The file and variable that hold a version written as ${variable}."""
    for _ in range(10):
        m = _VARIABLE.fullmatch(version)
        if m is None:
            return None
        name = m.group(1).strip()
        found = next(((p, where) for p, where in own if name in p.properties), None)
        if found is None:
            return None
        version = found[0].properties[name]
        if "${" not in version:
            return found[1], name
    return None


def review(before: ScanGraph, after: ScanGraph) -> list[Conflict]:
    """Maven never refuses a version, so what a library was built with is worth a warning."""
    out = []
    fresh = {i for i, n in after.nodes.items() if n.ecosystem == "maven" and i not in before.nodes}
    for (parent_id, child_id), (_, spec) in sorted(after.edges.items(), key=lambda e: e[0]):
        parent, child = after.nodes[parent_id], after.nodes[child_id]
        if child_id not in fresh or child.is_local or parent.first_party or not spec:
            continue
        if ranges.satisfies("maven", child.version, spec) is False:
            message = f"Asks for {spec}, which rules out {child.version}"
        elif spec[:1] in ("[", "("):
            continue
        elif ranges.order_key("maven", spec) > ranges.order_key("maven", child.version):
            message = f"Was built with the newer {spec}, so {child.version} may not be enough"
        elif ranges.breaking("maven", spec, child.version):
            message = f"Was built with {spec}, so {child.version} may not work with it"
        else:
            continue
        out.append(Conflict(child.name, parent.label, spec, message))

    versions = {n.name: n.version for n in before.nodes.values() if n.ecosystem == "maven"}
    told = set()
    for ident in sorted(fresh):
        name, old = ident[0], versions.get(ident[0])
        group = name.partition(":")[0]
        if old is None or (group, old) in told:
            continue
        told.add((group, old))
        behind = sorted(
            n.name.partition(":")[2]
            for i, n in after.nodes.items()
            if i in before.nodes
            and not n.is_local
            and n.version == old
            and n.name.startswith(f"{group}:")
        )
        if behind:
            listed = ", ".join(behind[:5]) + (
                f" and {len(behind) - 5} more" if len(behind) > 5 else ""
            )
            out.append(
                Conflict(
                    name,
                    group,
                    None,
                    f"{listed} would stay at {old}. Libraries of one group often have to have "
                    "the same version",
                )
            )
    return out
