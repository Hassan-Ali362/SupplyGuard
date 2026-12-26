"""What-if changes to older .NET projects with a packages.config.

That file lists every installed package, but not what needs what; the registry says so. As
NuGet does there, a package that is too old for a changed one is raised to the lowest version
that is enough, missing ones are added, and nothing is removed on its own. The project file
repeats each version in its references, so NuGet has to make the change: no patch is offered.
"""

from dataclasses import dataclass, field, replace
from xml.sax.saxutils import quoteattr

from supplyguard.deps.graph import ScanGraph, merge
from supplyguard.deps.maven import parse_xml
from supplyguard.deps.model import LockfileError, LockGraph
from supplyguard.deps.nuget import parse_packages_config
from supplyguard.simulation import frameworks, ranges
from supplyguard.simulation.engine import Conflict, InvalidChange, ManifestEdit
from supplyguard.simulation.registry import (
    PackageNotFound,
    Registry,
    RegistryUnavailable,
    Release,
    Requires,
    normal_nuget,
)

CONFIG = "packages.config"
_ROUNDS = 1000


@dataclass(frozen=True)
class _Entry:
    name: str
    version: str
    framework: str
    allowed: str | None = None  # a range that the project sets for updates
    dev: bool = False


Files = dict[str, dict[str, _Entry]]  # path -> lower-case name -> package


@dataclass
class ConfigPlan:
    files: Files
    edits: list[ManifestEdit] = field(default_factory=list)
    conflicts: list[Conflict] = field(default_factory=list)
    refused: bool = False  # NuGet would stop with an error


class ConfigProjects:
    def __init__(self, texts: dict[str, str], analysed: list[str], registry: Registry) -> None:
        self._registry = registry
        self.uncertain: dict[str, None] = {}
        self.conflicts: list[Conflict] = []
        self.files: Files = {}
        for path in analysed:
            if path not in texts:
                raise InvalidChange(f"{path} could not be read from the stored source")
            try:
                graph = parse_packages_config(texts[path], path)
                root = parse_xml(texts[path], path)
            except LockfileError as exc:
                raise InvalidChange(exc.message) from exc
            versions = {p.name.lower(): p.version for p in graph.packages.values() if not p.root}
            self.files[path] = {
                e.get("id", "").lower(): _Entry(
                    e.get("id", ""),
                    versions[e.get("id", "").lower()],
                    e.get("targetFramework", ""),
                    e.get("allowedVersions"),
                    e.get("developmentDependency", "").lower() == "true",
                )
                for e in root.findall("package")
            }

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

    def _needs(self, entry: _Entry) -> tuple[bool, list[Requires]]:
        """Whether a package can be used with the project's framework, and what it needs."""
        release = self._published(entry.name).get(normal_nuget(entry.version).lower())
        if release is None:
            self.note(f"What {entry.name}@{entry.version} needs could not be looked up")
            return True, []
        if not release.groups:
            return True, []
        target = frameworks.parse(entry.framework)
        if target is None:
            self.note(
                f"The target framework of {entry.name} is not given, so what it needs could not "
                "be worked out"
            )
            return True, []
        group = frameworks.nearest(target, release.groups)
        return group is not None, release.groups.get(group or "", [])

    def _lowest(self, name: str, spec: str | None, above: str | None) -> Release | None:
        found = [
            r
            for r in self._published(name).values()
            if r.listed
            and ranges.satisfies("nuget", r.version, spec or "0.0.0") is not False
            and (above is None or _key(r.version) > _key(above))
        ]
        stable = [r for r in found if not ranges.is_prerelease("nuget", r.version)]
        return min(stable or found, key=lambda r: _key(r.version), default=None)

    # -- Settling a change -------------------------------------------------------------

    def _settle(self, plan: ConfigPlan, path: str, changed: list[str]) -> None:
        packages = plan.files[path]
        fixed, queue = set(changed), list(changed)
        for _ in range(_ROUNDS):
            if not queue:
                break
            entry = packages[queue.pop(0)]
            by = f"{entry.name}@{entry.version}"
            fits, needs = self._needs(entry)
            if not fits:
                release = self._published(entry.name)[normal_nuget(entry.version).lower()]
                wanted = frameworks.describe(release.groups or ())
                text = f"{entry.version} needs {wanted}, so NuGet will refuse it"
                self._tell(plan, entry.name, path, None, text, True)
            for need in needs:
                key = need.name.lower()
                now = packages.get(key)
                if (
                    now
                    and ranges.satisfies("nuget", now.version, need.spec or "0.0.0") is not False
                ):
                    continue
                better = self._lowest(need.name, need.spec, now.version if now else None)
                if better is None or (now and key in fixed):
                    has = f"the project has {now.version}" if now else "no such version was found"
                    text = f"Asks for {need.spec}, but {has}, so NuGet will refuse it"
                    self._tell(plan, need.name, by, need.spec, text, True)
                    continue
                packages[key] = (
                    replace(now, version=better.version)
                    if now
                    else _Entry(better.name, better.version, entry.framework, dev=entry.dev)
                )
                queue.append(key)
                changed = [*changed, key]
        self._review(plan, path, set(changed))

    def _review(self, plan: ConfigPlan, path: str, changed: set[str]) -> None:
        """What the other packages and the project say about the new versions."""
        packages = plan.files[path]
        for key in changed:
            entry = packages[key]
            if entry.allowed and not ranges.satisfies("nuget", entry.version, entry.allowed):
                text = f"Only allows {entry.allowed}, so NuGet will refuse {entry.version}"
                self._tell(plan, entry.name, path, entry.allowed, text, True)
        self._registry.warm("nuget", [e.name for e in packages.values()])
        for other in packages.values():
            for need in self._needs(other)[1]:
                key = need.name.lower()
                if key not in changed or key not in packages:
                    continue
                version = packages[key].version
                if ranges.satisfies("nuget", version, need.spec or "0.0.0") is False:
                    text = f"Asks for {need.spec}, so NuGet will refuse {version}"
                    by = f"{other.name}@{other.version}"
                    self._tell(plan, packages[key].name, by, need.spec, text, True)

    @staticmethod
    def _tell(
        plan: ConfigPlan, package: str, by: str, spec: str | None, text: str, refused: bool
    ) -> None:
        conflict = Conflict(package, by, spec, text)
        if not any((c.package, c.required_by) == (package, by) for c in plan.conflicts):
            plan.conflicts.append(conflict)
        plan.refused |= refused

    # -- The changes -------------------------------------------------------------------

    def _new_plan(self) -> ConfigPlan:
        return ConfigPlan({path: dict(packages) for path, packages in self.files.items()})

    def commit(self, plan: ConfigPlan) -> list[ManifestEdit]:
        self.files = plan.files
        self.conflicts += [c for c in plan.conflicts if c not in self.conflicts]
        return plan.edits

    def runs(self, name: str, old: str, new: str) -> bool:
        """Whether a version can be used with the frameworks of the projects that have it."""
        having = [e for p in self.files.values() for k, e in p.items() if k == name.lower()]
        return all(self._needs(replace(e, version=new))[0] for e in having if e.version == old)

    def upgrade(self, name: str, old: str, new: str) -> ConfigPlan:
        plan, key = self._new_plan(), name.lower()
        for path, packages in plan.files.items():
            if key not in packages or packages[key].version != old:
                continue
            packages[key] = replace(packages[key], version=new)
            plan.edits.append(ManifestEdit("set", "nuget", "", path, name, old, new))
            self._settle(plan, path, [key])
        if not plan.edits:
            raise InvalidChange(f"No packages.config with {name} {old} was found")
        return plan

    def remove(self, name: str) -> ConfigPlan:
        plan = self._new_plan()
        self._drop(plan, name, "remove")
        self.note(
            f"A packages.config keeps what {name} brought in; NuGet offers to remove that as well"
        )
        return plan

    def replace(self, name: str, new_name: str, version: str) -> ConfigPlan:
        plan, key = self._new_plan(), new_name.lower()
        for path, gone in self._drop(plan, name, "replace", new_name, version).items():
            if key in plan.files[path]:
                raise InvalidChange(f"{new_name} is already used by the project")
            plan.files[path][key] = _Entry(new_name, version, gone.framework, dev=gone.dev)
            self._settle(plan, path, [key])
        return plan

    def _drop(
        self,
        plan: ConfigPlan,
        name: str,
        action: str,
        new_name: str | None = None,
        version: str | None = None,
    ) -> dict[str, _Entry]:
        out = {}
        for path, packages in plan.files.items():
            gone = packages.pop(name.lower(), None)
            if gone is None:
                continue
            out[path] = gone
            plan.edits.append(
                ManifestEdit(action, "nuget", "", path, name, gone.version, version, new_name)
            )
            self._registry.warm("nuget", [e.name for e in packages.values()])
            for other in packages.values():
                for need in self._needs(other)[1]:
                    if need.name.lower() == name.lower():
                        by = f"{other.name}@{other.version}"
                        text = f"{by} needs it, so NuGet will refuse to remove it"
                        self._tell(plan, name, by, need.spec, text, True)
        return out

    # -- Result ------------------------------------------------------------------------

    def merged(self) -> ScanGraph:
        return merge([_graph(path, packages) for path, packages in self.files.items()])


def _key(version: str):  # noqa: ANN202
    return ranges.order_key("nuget", version)


def _graph(path: str, packages: dict[str, _Entry]) -> LockGraph:
    """The packages in the form a scan would find them."""
    lines = "".join(
        f"<package id={quoteattr(e.name)} version={quoteattr(e.version)}"
        f"{' developmentDependency="true"' if e.dev else ''} />"
        for e in packages.values()
    )
    return parse_packages_config(f"<packages>{lines}</packages>", path)
