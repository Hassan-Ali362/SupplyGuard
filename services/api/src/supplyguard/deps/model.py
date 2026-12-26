"""Lockfile-agnostic dependency graph produced by every parser."""

from dataclasses import dataclass, field

from supplyguard.intel.semver import parse as parse_semver


class LockfileError(Exception):
    """The lockfile could not be analysed. `message` is safe to show to the user."""

    def __init__(self, message: str, *, unsupported: bool = False) -> None:
        super().__init__(message)
        self.message = message
        # True when the format is recognised but SupplyGuard cannot analyse it yet.
        self.unsupported = unsupported


@dataclass
class Package:
    key: str  # unique within its lockfile graph
    name: str
    version: str
    # True for first-party code (project roots, workspace members, link:/file: targets)
    # and for packages not resolved from the public registry (git, tarball URLs). These are
    # part of the graph but are never looked up in advisory databases.
    local: bool = False
    root: bool = False
    # The project's own code: roots, workspace members and link:/file: targets. Their
    # dependencies are the project's direct dependencies.
    first_party: bool = False
    optional: bool = False
    license: str | None = None
    integrity: str | None = None
    # npm: key of the package whose download contains this one, so that only a newer version
    # of that package can change it.
    inside: str | None = None


@dataclass(frozen=True)
class Edge:
    parent: str
    child: str
    # prod | dev | optional | peer, or indirect | indirect-dev when the lockfile lists the
    # package without saying what brings it in.
    kind: str
    spec: str | None = None


@dataclass
class LockGraph:
    lockfile: str  # path relative to the source root
    tool: str  # the package manager, e.g. npm, poetry, maven
    ecosystem: str = "npm"
    packages: dict[str, Package] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)  # "parent -> name@spec"
    notes: list[str] = field(default_factory=list)
    unpinned: list[str] = field(default_factory=list)  # requirements without a version
    gaps: list[str] = field(default_factory=list)  # files needed to resolve it, not found
    incomplete: str | None = None  # why the file cannot list every package, if it cannot

    def add(self, pkg: Package) -> Package:
        return self.packages.setdefault(pkg.key, pkg)

    def link(self, parent: str, child: str, kind: str, spec: str | None) -> None:
        self.edges.append(Edge(parent, child, kind, spec))

    @property
    def roots(self) -> list[Package]:
        return [p for p in self.packages.values() if p.root]


def is_registry_version(version: str) -> bool:
    return parse_semver(version) is not None


def split_name_version(key: str) -> tuple[str, str]:
    """'@scope/name@1.2.3' -> ('@scope/name', '1.2.3'); scope-aware."""
    at = key.rfind("@")
    if at <= 0:
        raise ValueError(f"not a name@version key: {key!r}")
    return key[:at], key[at + 1 :]
