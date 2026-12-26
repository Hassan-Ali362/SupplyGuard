"""What-if changes to .NET projects.

NuGet's own rules are applied to each project and target framework: a version that the
project names wins, and any other package gets the lowest version that everything asking
for it accepts. What unchanged packages need is taken from packages.lock.json, the rest from
the registry. Without that lockfile only the packages named in the project file are known.
"""

import json
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from supplyguard.deps.graph import ScanGraph, merge
from supplyguard.deps.model import LockfileError, LockGraph, Package
from supplyguard.deps.nuget import (
    ProjectFile,
    exact_version,
    parse_packages_lock,
    parse_project,
    read_project,
)
from supplyguard.simulation import frameworks, ranges
from supplyguard.simulation.engine import Conflict, InvalidChange, ManifestEdit
from supplyguard.simulation.msbuild import project_file
from supplyguard.simulation.registry import (
    PackageNotFound,
    Registry,
    RegistryUnavailable,
    Release,
    Requires,
)

LOCKFILE = "packages.lock.json"
_ROUNDS = 60

Needs = dict[str, list[tuple[str, str]]]  # package -> (what asks for it, range)


def _key(version: str) -> Any:
    return ranges.order_key("nuget", version)


def _floor(specs: Iterable[str]) -> str:
    floors = [f for s in specs if (f := ranges.nuget_floor(s))]
    return max(floors, key=_key, default="0.0.0")


@dataclass
class _Framework:
    """The packages of one target framework, as NuGet installs them."""

    name: str
    names: dict[str, str]  # as written, by lower-case name
    direct: dict[str, tuple[str, str, str | None]]  # version, dev or prod, range
    projects: dict[str, dict[str, str]]  # other projects of the solution, what they need
    locked: dict[str, tuple[str, dict[str, str]]]  # version, what it needs
    asked: dict[str, str] = field(default_factory=dict)  # lowest version asked for, then
    problems: set[tuple[str, str, str]] = field(default_factory=set)  # already in the lockfile
    versions: dict[str, str] = field(default_factory=dict)
    needs: Needs = field(default_factory=dict)
    stale: bool = False  # changed since its versions were last worked out

    def copy(self) -> "_Framework":
        return _Framework(
            self.name, dict(self.names), dict(self.direct),
            {k: dict(v) for k, v in self.projects.items()}, self.locked, self.asked,
            self.problems, dict(self.versions), self.needs, self.stale,
        )  # fmt: skip


@dataclass
class _Project:
    path: str  # its lockfile, or the project file if it has none
    file: ProjectFile | None
    graph: LockGraph
    raw: dict[str, Any]  # the lockfile's content
    parts: list[_Framework]

    @property
    def locked(self) -> bool:
        return bool(self.raw)

    def copy(self) -> "_Project":
        return _Project(self.path, self.file, self.graph, self.raw, [p.copy() for p in self.parts])


@dataclass
class _Plan:
    projects: list[_Project]
    edits: list[ManifestEdit] = field(default_factory=list)
    conflicts: list[Conflict] = field(default_factory=list)
    refused: bool = False  # NuGet would stop with an error


class DotnetProject:
    def __init__(self, texts: dict[str, str], analysed: list[str], registry: Registry) -> None:
        """`texts`: project files, shared files and lockfiles; `analysed`: those with a result."""
        self._registry = registry
        self.uncertain: dict[str, None] = {}
        self.conflicts: list[Conflict] = []
        self.projects: list[_Project] = []
        for path in analysed:
            if path not in texts:
                raise InvalidChange(f"{path} could not be read from the stored source")
            try:
                self.projects.append(self._open(texts, path))
            except LockfileError as exc:
                raise InvalidChange(exc.message) from exc
        self._order()

    def _open(self, texts: dict[str, str], path: str) -> _Project:
        own = project_file(path, texts)
        try:
            file = read_project(texts[own], own, texts.get) if own else None
        except LockfileError:
            file = None
        if not path.endswith(LOCKFILE):
            graph = parse_project(texts[path], path, texts.get)
            assert file is not None
            direct = {
                n.lower(): (v, "dev" if dev else "prod", spec)
                for n, spec, dev in file.items
                if (v := exact_version(spec))
            }
            names = {n.lower(): n for n, _, _ in file.items}
            return _Project(path, file, graph, {}, [
                _Framework(f, names, dict(direct), {}, {}) for f in file.frameworks or [""]
            ])  # fmt: skip
        graph = parse_packages_lock(texts[path], path)
        raw = json.loads(texts[path])
        parts = [
            _read_part(name, entries)
            for name, entries in raw["dependencies"].items()
            if "/" not in name and isinstance(entries, dict)
        ]
        return _Project(path, file, graph, raw, parts)

    def _order(self) -> None:
        """Projects before those that use them, so that a change reaches those by itself."""
        placed: list[_Project] = []
        waiting = list(self.projects)
        while waiting:
            open_names = {n for p in waiting for n in self._called(p)}
            ready = [
                p
                for p in waiting
                if not (self._uses(p) - self._called(p)) & open_names
            ] or waiting[:1]  # fmt: skip
            placed += ready
            waiting = [p for p in waiting if p not in ready]
        self.projects = placed

    @staticmethod
    def _called(project: _Project) -> set[str]:
        return project.file.names if project.file else set()

    def _uses(self, project: _Project) -> set[str]:
        if project.locked:
            return {name for part in project.parts for name in part.projects}
        paths = project.file.references if project.file else []
        return {n for p in self.projects if p.file and p.file.path in paths for n in p.file.names}

    # -- What the packages need --------------------------------------------------------

    def note(self, text: str) -> None:
        self.uncertain[text] = None

    def _published(self, name: str) -> dict[str, Release]:
        try:
            return self._registry.nuget(name)
        except PackageNotFound:
            self.note(f"{name} is not in the public registry")
        except RegistryUnavailable as exc:
            self.note(f"{name} could not be looked up: {exc}")
        return {}

    def _group(self, release: Release, framework: str) -> tuple[bool, list[Requires]]:
        """Whether a release supports the framework, and what it needs there."""
        if release.groups is None:
            return True, []
        target = frameworks.parse(framework)
        if target is None:
            self.note(
                f"The target framework {framework or 'of a project'} is not known here, so what "
                f"{release.name}@{release.version} needs could not be worked out"
            )
            return True, []
        group = frameworks.nearest(target, release.groups)
        return (group is not None or not release.groups), release.groups.get(group or "", [])

    def _needed_by(self, part: _Framework, name: str, version: str) -> dict[str, str]:
        if (known := part.locked.get(name)) and known[0] == version:
            return known[1]
        release = self._published(name).get(version.lower())
        if release is None:
            self.note(f"What {part.names.get(name, name)}@{version} needs could not be looked up")
            return {}
        needs = self._group(release, part.name)[1]
        for need in needs:
            part.names.setdefault(need.name.lower(), need.name)
        return {n.name.lower(): n.spec or "0.0.0" for n in needs}

    def _pick(self, part: _Framework, name: str, specs: list[str]) -> str | None:
        """The lowest version that is enough for everyone, as NuGet does."""
        floor, was = _floor(specs), part.locked.get(name)
        if was and (_key(floor) == _key(part.asked.get(name, "")) or _key(floor) == _key(was[0])):
            return was[0]
        published = self._published(name)
        if published:  # so that the name is written as its authors do
            part.names[name] = part.names.get(name) or next(iter(published.values())).name
        early = ranges.is_prerelease("nuget", floor)
        enough = [
            r.version
            for r in published.values()
            if _key(r.version) == _key(floor)
            or (
                r.listed
                and _key(r.version) > _key(floor)
                and (early or not ranges.is_prerelease("nuget", r.version))
            )
        ]
        fitting = [v for v in enough if all(ranges.satisfies("nuget", v, s) for s in specs)]
        return next(iter(fitting or enough), None)

    def _resolve(self, part: _Framework) -> None:
        self._registry.warm("nuget", [part.names[n] for n in part.direct if n not in part.locked])
        chosen: dict[str, str] = dict(part.versions)
        for _ in range(_ROUNDS):
            needs: Needs = {}
            queue = deque([*part.direct, *part.projects])
            seen = set(queue)
            while queue:
                name = queue.popleft()
                if name in part.projects:
                    wanted, by = part.projects[name], name
                else:
                    version = part.direct[name][0] if name in part.direct else chosen.get(name)
                    if version is None:
                        continue
                    wanted = self._needed_by(part, name, version)
                    by = f"{part.names.get(name, name)}@{version}"
                for child, spec in wanted.items():
                    needs.setdefault(child, []).append((by, spec))
                    if child not in seen:
                        seen.add(child)
                        queue.append(child)
                        new = child not in chosen and child not in part.direct
                        if new and (version := self._pick(part, child, [spec])):
                            chosen[child] = version
            now = {
                name: version
                for name, asked in needs.items()
                if name not in part.direct
                and name not in part.projects
                and (version := self._pick(part, name, [s for _, s in asked]))
            }
            if now == {n: v for n, v in chosen.items() if n in now} and len(now) == len(chosen):
                break
            chosen = now
        else:
            self.note(f"The versions for {part.name} did not settle, so some may differ")
        part.versions, part.needs = chosen, needs

    def _plain_needs(self, plan: _Plan, project: _Project, changed: dict[str, str]) -> None:
        """Without a lockfile: what the changed packages need of those named in the file. Those
        of other projects that this one uses count too."""
        near, queue = [project], [project]
        while queue:
            used = self._uses(queue.pop())
            new = [p for p in plan.projects if p not in near and self._called(p) & used]
            near, queue = near + new, queue + new
        for part in project.parts:
            part.needs = {}
            for other in near:
                for name in changed:
                    for theirs in other.parts[:1]:
                        if name not in theirs.direct or theirs.direct[name][0] != changed[name]:
                            continue
                        by = f"{theirs.names[name]}@{changed[name]}"
                        for child, spec in self._needed_by(part, name, changed[name]).items():
                            if child in part.direct:
                                part.needs.setdefault(child, []).append((by, spec))

    # -- Settling a change -------------------------------------------------------------

    def _settle(self, plan: _Plan, changed: dict[str, str], asked_for: str) -> None:
        """Works out all projects again. Where a package that a project names would now be
        older than something needs, NuGet stops, so its version is raised as well."""
        for _ in range(_ROUNDS):
            raises: dict[tuple[str, str], str] = {}
            for project in plan.projects:
                if project.locked:
                    for part in project.parts:
                        if part.stale:
                            self._resolve(part)
                            part.stale = False
                else:
                    self._plain_needs(plan, project, changed)
                for part in project.parts:
                    for name, (version, _, _) in part.direct.items():
                        specs = [s for _, s in part.needs.get(name, ())]
                        floor = _floor(specs)
                        if name == asked_for or _key(floor) <= _key(version):
                            continue
                        if part.locked.get(name, ("",))[0] == version and _key(floor) <= _key(
                            part.asked.get(name, "")
                        ):
                            continue  # the lockfile was already like this
                        if better := self._pick(part, name, specs):
                            best = raises.get((name, version), better)
                            raises[(name, version)] = max(best, better, key=_key)
            if not raises:
                break
            for (name, old), new in raises.items():
                if _key(new) <= _key(old):
                    continue
                self._set_direct(plan, name, old, new)
                changed[name] = new
        self._review(plan, changed)

    def _set_direct(self, plan: _Plan, name: str, old: str, new: str) -> None:
        for project in plan.projects:
            specs = {}
            for part in project.parts:
                if name in part.direct and _key(part.direct[name][0]) == _key(old):
                    _, kind, spec = part.direct[name]
                    specs[spec or old] = kind
                    part.direct[name] = (new, kind, f"[{new}, )" if project.locked else new)
                    shown, part.stale = part.names[name], True
            for spec, kind in specs.items():
                plan.edits.append(
                    ManifestEdit("set", "nuget", "", project.path, shown, spec, new, kind=kind)
                )
            if specs:
                self._tell(plan, project, name, new)

    def _tell(self, plan: _Plan, project: _Project, name: str, new: str | None) -> None:
        """What a project names itself, the projects that use it need as well."""
        for other in plan.projects:
            for part in other.parts:
                for called in self._called(project) & part.projects.keys():
                    part.stale = True
                    if new is None:
                        part.projects[called].pop(name, None)
                    else:
                        part.projects[called][name] = f"[{new}, )"
                        for own in project.parts:
                            part.names.setdefault(name, own.names[name])

    def _review(self, plan: _Plan, changed: dict[str, str]) -> None:
        found: set[tuple[str, str, str]] = set()
        listed: list[Conflict] = []

        def tell(package: str, by: str, spec: str | None, message: str, refused: bool) -> None:
            if (package, by, message) not in found:
                found.add((package, by, message))
                listed.append(Conflict(package, by, spec, message))
                plan.refused |= refused

        for project in plan.projects:
            for part in project.parts:
                versions = part.versions | {n: d[0] for n, d in part.direct.items()}
                for name, version in versions.items():
                    shown = part.names.get(name, name)
                    if part.locked.get(name, ("",))[0] != version and (
                        project.locked or changed.get(name) == version
                    ):
                        release = self._published(shown).get(version.lower())
                        if release and not self._group(release, part.name)[0]:
                            needs = frameworks.describe(release.groups or ())
                            message = f"{version} needs {needs}, so NuGet will refuse it"
                            tell(shown, f"{project.path} ({part.name})", None, message, True)
                    for by, spec in part.needs.get(name, ()):
                        if ranges.satisfies("nuget", version, spec) is not False:
                            continue
                        if (name, by, spec) in part.problems:
                            continue
                        if _key(version) < _key(ranges.nuget_floor(spec) or ""):
                            message = f"Asks for {spec}, so NuGet will refuse the older {version}"
                            tell(shown, by, spec, message, True)
                        elif name in part.direct:
                            message = (
                                f"Asks for {spec}, so NuGet will warn about {version}, "
                                "which is untested with it"
                            )
                            tell(shown, by, spec, message, False)
                        else:
                            message = f"Asks for {spec}, so NuGet will refuse {version}"
                            tell(shown, by, spec, message, True)
        plan.conflicts += listed
        if any(not p.locked for p in plan.projects if self._touched(plan, p)):
            self.note(
                "Projects without a packages.lock.json name only their direct packages, so what "
                "the changed ones bring in was not checked, neither before nor after"
            )

    def _touched(self, plan: _Plan, project: _Project) -> bool:
        return any(e.lockfile == project.path for e in plan.edits)

    # -- The changes -------------------------------------------------------------------

    def _new_plan(self) -> _Plan:
        return _Plan([p.copy() for p in self.projects])

    def commit(self, plan: _Plan) -> list[ManifestEdit]:
        self.projects = plan.projects
        self.conflicts += [c for c in plan.conflicts if c not in self.conflicts]
        return plan.edits

    def runs(self, name: str, old: str, new: str) -> str | None:
        """What a version needs, if a project that has the package does not target that."""
        release = self._registry.release("nuget", name, new)
        for project in self.projects:
            for part in project.parts:
                has = {n: d[0] for n, d in part.direct.items()} | part.versions
                has |= {n: v for n, (v, _) in part.locked.items() if n not in has}
                if has.get(name.lower()) == old and not self._group(release, part.name)[0]:
                    return frameworks.describe(release.groups or ())
        return None

    def declares(self, name: str) -> bool:
        return any(name.lower() in part.direct for p in self.projects for part in p.parts)

    def upgrade(self, name: str, old: str, new: str) -> _Plan:
        """Sets the version where projects name the package. Others that have it name it from
        now on, unless it already reaches them in the new version."""
        plan, key = self._new_plan(), name.lower()
        self._set_direct(plan, key, old, new)
        self._settle(plan, {key: new}, key)
        for index in range(len(plan.projects)):
            project = plan.projects[index]
            having = [p for p in project.parts if p.versions.get(key) == old]
            if not having or not project.locked:
                continue
            for part in having:
                kind = "dev" if _tests(part) else "prod"
                part.direct[key], part.stale = (new, kind, f"[{new}, )"), True
            plan.edits.append(ManifestEdit("override", "nuget", "", project.path, name, None, new))
            self._tell(plan, project, key, new)
            plan.conflicts, plan.refused = [], False
            self._settle(plan, {key: new}, key)
        if not plan.edits:
            raise InvalidChange(f"No project that names {name} {old} was found")
        return plan

    def remove(self, name: str) -> _Plan:
        plan, key = self._new_plan(), name.lower()
        if not self.declares(name):
            raise InvalidChange(
                f"No project names {name} itself, and NuGet cannot leave out a package that "
                "another one needs. Update or remove what needs it"
            )
        self._drop(plan, key, "remove", name)
        self._settle(plan, {}, "")
        for project in plan.projects:
            for part in project.parts:
                if key in part.versions:
                    for by, spec in part.needs.get(key, ()):
                        text = f"Still installed, because {by} needs it"
                        conflict = Conflict(f"{name}@{part.versions[key]}", by, spec, text)
                        if conflict not in plan.conflicts:
                            plan.conflicts.append(conflict)
        return plan

    def replace(self, name: str, new_name: str, version: str) -> _Plan:
        plan, key = self._new_plan(), new_name.lower()
        if self.declares(new_name):
            raise InvalidChange(f"{new_name} is already used by the project")
        self._drop(plan, name.lower(), "replace", name, new_name=new_name, version=version)
        self._settle(plan, {key: version}, key)
        return plan

    def _drop(self, plan: _Plan, key: str, action: str, name: str, **more: str) -> None:
        for project in plan.projects:
            gone = [(part, part.direct.pop(key)) for part in project.parts if key in part.direct]
            if not gone:
                continue
            for part, (_, kind, _) in gone:
                part.stale = True
                if action == "replace":
                    new, version = more["new_name"], more["version"]
                    spec = f"[{version}, )" if project.locked else version
                    part.names[new.lower()] = new
                    part.direct[new.lower()] = (version, kind, spec)
            plan.edits.append(
                ManifestEdit(action, "nuget", "", project.path, name, gone[0][1][2], **more)
            )
            self._tell(plan, project, key, None)
            if action == "replace":
                self._tell(plan, project, more["new_name"].lower(), more["version"])

    # -- Result ------------------------------------------------------------------------

    def merged(self) -> ScanGraph:
        return merge([_graph(p) for p in self.projects])


def _tests(part: _Framework) -> bool:
    return "microsoft.net.test.sdk" in part.direct


def _read_part(name: str, entries: dict[str, Any]) -> _Framework:
    part = _Framework(name, {}, {}, {}, {})
    known = {str(k).lower() for k in entries}
    for written, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        key = written.lower()
        part.names[key] = written
        needs = entry.get("dependencies")
        # What the framework itself brings is asked for but not listed, so it is left out.
        wanted = {
            str(n).lower(): str(s)
            for n, s in (needs if isinstance(needs, dict) else {}).items()
            if str(n).lower() in known
        }
        if entry.get("type") == "Project":
            part.projects[key] = wanted
            continue
        version = str(entry.get("resolved"))
        part.locked[key] = (version, wanted)
        if entry.get("type") == "Direct":
            part.direct[key] = (version, "prod", str(entry.get("requested")))
        else:
            part.versions[key] = version
    if _tests(part):
        part.direct = {n: (v, "dev", spec) for n, (v, _, spec) in part.direct.items()}
    asking = [(f"{part.names[n]}@{v}", w) for n, (v, w) in part.locked.items()]
    for by, wanted in [*asking, *part.projects.items()]:
        for child, spec in wanted.items():
            part.needs.setdefault(child, []).append((by, spec))
    part.asked = {n: _floor(s for _, s in asked) for n, asked in part.needs.items()}
    part.problems = {
        (n, by, spec)
        for n, asked in part.needs.items()
        for by, spec in asked
        if n in part.locked and ranges.satisfies("nuget", part.locked[n][0], spec) is False
    }
    return part


def _graph(project: _Project) -> LockGraph:
    """The project's packages in the form a scan would find them."""
    if not project.locked:
        old, part = project.graph, project.parts[0]
        graph = LockGraph(old.lockfile, old.tool, old.ecosystem)
        root = old.roots[0]
        graph.add(root)
        for name, (version, kind, spec) in part.direct.items():
            before = old.packages.get(f"{name}@{version}")
            graph.add(before or Package(f"{name}@{version}", part.names[name], version))
            graph.link(root.key, f"{name}@{version}", kind, spec)
        return graph
    sections: dict[str, Any] = {}
    parts = {part.name: part for part in project.parts}
    for title, entries in project.raw["dependencies"].items():
        if part := parts.get(title):
            sections[title] = _section(part, entries)
    for title, entries in project.raw["dependencies"].items():
        base = title.partition("/")[0]
        if title in sections or not isinstance(entries, dict):
            continue
        now, then = sections.get(base, {}), project.raw["dependencies"].get(base) or {}
        by_name = {n.lower(): e for n, e in now.items()}
        gone = {n.lower() for n in then} - by_name.keys()
        # Parts for one platform only repeat what differs there.
        sections[title] = {
            n: by_name[n.lower()] if _moved(n, then, by_name) else e
            for n, e in entries.items()
            if n.lower() not in gone
        }
    return parse_packages_lock(json.dumps({"dependencies": sections}), project.path)


def _moved(name: str, then: dict[str, Any], now: dict[str, Any]) -> bool:
    before = next((e for n, e in then.items() if n.lower() == name.lower()), None)
    after = now.get(name.lower())
    return bool(before and after and before.get("resolved") != after.get("resolved"))


def _section(part: _Framework, entries: dict[str, Any]) -> dict[str, Any]:
    before = {str(n).lower(): e for n, e in entries.items() if isinstance(e, dict)}
    out: dict[str, Any] = {}
    for key, wanted in part.projects.items():
        out[part.names[key]] = before[key] | {"dependencies": _written(part, wanted)}
    installed = {n: d[0] for n, d in part.direct.items()} | part.versions
    for key, version in installed.items():
        kind = "Direct" if key in part.direct else "Transitive"
        old = before.get(key, {})
        if old.get("resolved") == version:
            entry = {k: v for k, v in old.items() if k != "requested"} | {"type": kind}
        else:
            entry = {"type": kind, "resolved": version}
            wanted = {n: s for n, asked in part.needs.items() for by, s in asked
                      if by.lower() == f"{key}@{version}".lower()}  # fmt: skip
            entry["dependencies"] = _written(part, wanted)
        if key in part.direct:
            entry["requested"] = part.direct[key][2]
        out[part.names.get(key, key)] = entry
    return out


def _written(part: _Framework, wanted: dict[str, str]) -> dict[str, str]:
    return {part.names.get(n, n): s for n, s in wanted.items()}
