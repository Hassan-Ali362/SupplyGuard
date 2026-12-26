"""Merge per-lockfile graphs into one deduplicated graph for a scan, and answer path
questions about it ("how does this package get into the project?")."""

from collections import deque
from dataclasses import dataclass, field
from urllib.parse import quote

from supplyguard.deps.model import LockGraph

# Identity of a node within a scan: (name, version, is_root, is_local, ecosystem). Roots use the
# lockfile path as their version so each lockfile keeps its own root.
Ident = tuple[str, str, bool, bool, str]

# When one parent→child pair appears with several kinds (in different lockfiles), keep
# the one that says the most about production exposure.
_KIND_RANK = {"prod": 0, "peer": 1, "optional": 2, "indirect": 3, "dev": 4, "indirect-dev": 5}
DEV_KINDS = {"dev", "indirect-dev"}
INDIRECT_KINDS = {"indirect", "indirect-dev"}
# Where it differs from our ecosystem id.
_PURL_TYPES = {"go": "golang", "packagist": "composer", "rubygems": "gem"}

MAX_PATHS_LISTED = 50
MAX_PATHS_COUNTED = 1000
_PATH_SEARCH_BUDGET = 200_000


@dataclass
class Node:
    ident: Ident
    name: str
    version: str
    is_root: bool
    is_local: bool
    first_party: bool
    optional: bool
    license: str | None
    integrity: str | None
    sources: set[str] = field(default_factory=set)
    depth: int | None = None
    is_direct: bool = False
    dev_only: bool = False

    @property
    def label(self) -> str:
        return self.name if self.is_root else f"{self.name}@{self.version}"

    @property
    def ecosystem(self) -> str:
        return self.ident[4]

    @property
    def purl(self) -> str | None:
        if self.is_local:
            return None
        kind = _PURL_TYPES.get(self.ecosystem, self.ecosystem)
        name = self.name.replace(":", "/") if kind == "maven" else self.name
        return f"pkg:{kind}/{quote(name, safe='/')}@{quote(self.version, safe='')}"


@dataclass
class PathInfo:
    shortest: list[Ident]
    paths: list[list[Ident]]  # up to MAX_PATHS_LISTED, shortest first
    count: int  # distinct simple paths found, up to MAX_PATHS_COUNTED
    truncated: bool  # the search stopped before seeing every path


@dataclass
class ScanGraph:
    nodes: dict[Ident, Node] = field(default_factory=dict)
    edges: dict[tuple[Ident, Ident], tuple[str, str | None]] = field(default_factory=dict)
    parents: dict[Ident, list[Ident]] = field(default_factory=dict)
    _bfs_parent: dict[Ident, Ident | None] = field(default_factory=dict)

    @property
    def roots(self) -> list[Node]:
        return [n for n in self.nodes.values() if n.is_root]

    def registry_packages(self) -> list[Node]:
        return [n for n in self.nodes.values() if not n.is_local]

    def recompute(self) -> None:
        """Derive parents, depth, direct and dev-only status from nodes and edges."""
        self.parents = {}
        self._bfs_parent = {}
        for node in self.nodes.values():
            node.depth, node.is_direct, node.dev_only = None, False, False
        children: dict[Ident, list[Ident]] = {}
        for parent, child in self.edges:
            children.setdefault(parent, []).append(child)
            self.parents.setdefault(child, []).append(parent)
        for lst in (*children.values(), *self.parents.values()):
            lst.sort()

        # Depth and one shortest path, by BFS from every root at once.
        queue: deque[Ident] = deque()
        for root in sorted(n.ident for n in self.roots):
            self.nodes[root].depth = 0
            self._bfs_parent[root] = None
            queue.append(root)
        while queue:
            current = queue.popleft()
            for child in children.get(current, ()):
                if child not in self._bfs_parent:
                    self._bfs_parent[child] = current
                    self.nodes[child].depth = (self.nodes[current].depth or 0) + 1
                    queue.append(child)

        # Packages reachable from a root without passing through a dev dependency edge.
        prod_reachable = {n.ident for n in self.roots}
        queue.extend(prod_reachable)
        while queue:
            current = queue.popleft()
            for child in children.get(current, ()):
                if child not in prod_reachable and self.edges[(current, child)][0] not in DEV_KINDS:
                    prod_reachable.add(child)
                    queue.append(child)

        for node in self.nodes.values():
            if node.is_root or node.first_party:
                continue
            node.is_direct = any(
                self.nodes[p].first_party and self.edges[(p, node.ident)][0] not in INDIRECT_KINDS
                for p in self.parents.get(node.ident, ())
            )
            node.dev_only = node.depth is not None and node.ident not in prod_reachable

    def path_info(self, target: Ident) -> PathInfo:
        shortest = self._shortest(target)
        paths, count, truncated = self._enumerate(target)
        paths.sort(key=len)
        if shortest and shortest not in paths:
            paths = [shortest, *paths[: MAX_PATHS_LISTED - 1]]
        return PathInfo(shortest=shortest, paths=paths, count=count, truncated=truncated)

    def _shortest(self, target: Ident) -> list[Ident]:
        if target not in self._bfs_parent:
            return []
        path: list[Ident] = []
        node: Ident | None = target
        while node is not None:
            path.append(node)
            node = self._bfs_parent[node]
        return path[::-1]

    def _enumerate(self, target: Ident) -> tuple[list[list[Ident]], int, bool]:
        """Simple paths from any root to `target`, searched upwards from the target.

        Path counts grow exponentially in large trees, so the search is capped by both
        a path count and a work budget; `truncated` reports when either cap was hit.
        """
        if self.nodes[target].is_root:
            return [[target]], 1, False
        found: list[list[Ident]] = []
        count = steps = 0
        upward = [target]
        on_path = {target}
        stack = [iter(self.parents.get(target, ()))]
        while stack:
            steps += 1
            if count >= MAX_PATHS_COUNTED or steps > _PATH_SEARCH_BUDGET:
                return found, count, True
            parent = next(stack[-1], None)
            if parent is None:
                stack.pop()
                on_path.discard(upward.pop())
                continue
            if parent in on_path:
                continue
            if self.nodes[parent].is_root:
                count += 1
                if len(found) < MAX_PATHS_LISTED:
                    found.append([parent, *reversed(upward)])
                continue
            upward.append(parent)
            on_path.add(parent)
            stack.append(iter(self.parents.get(parent, ())))
        return found, count, False


def _ident(graph: LockGraph, key: str) -> Ident:
    pkg = graph.packages[key]
    if pkg.root:
        return (pkg.name, graph.lockfile, True, True, graph.ecosystem)
    return (pkg.name, pkg.version, False, pkg.local, graph.ecosystem)


def contained(
    graph: LockGraph,
) -> tuple[dict[tuple[Ident, Ident], set[Ident]], set[tuple[Ident, Ident]]]:
    """npm: for a parent and child, the packages whose download contains that child, and the
    pairs where the child is (also) installed on its own."""
    out: dict[tuple[Ident, Ident], set[Ident]] = {}
    loose: set[tuple[Ident, Ident]] = set()
    for edge in graph.edges:
        pair = (_ident(graph, edge.parent), _ident(graph, edge.child))
        owner = graph.packages[edge.child].inside
        if owner is None or owner not in graph.packages:
            loose.add(pair)
        else:
            out.setdefault(pair, set()).add(_ident(graph, owner))
    return out, loose


def _root_name(graph: LockGraph, name: str) -> str:
    if name and name not in (".", "(root)"):
        return name
    directory = graph.lockfile.rpartition("/")[0]
    return directory or "(repository root)"


def merge(graphs: list[LockGraph]) -> ScanGraph:
    sg = ScanGraph()
    for lock in graphs:
        for pkg in lock.packages.values():
            if pkg.root:
                pkg.name = _root_name(lock, pkg.name)
        for key, pkg in lock.packages.items():
            ident = _ident(lock, key)
            node = sg.nodes.get(ident)
            if node is None:
                node = sg.nodes[ident] = Node(
                    ident=ident,
                    name=ident[0],
                    version=ident[1],
                    is_root=pkg.root,
                    is_local=pkg.local,
                    first_party=pkg.first_party,
                    optional=pkg.optional,
                    license=pkg.license,
                    integrity=pkg.integrity,
                )
            else:
                node.first_party = node.first_party or pkg.first_party
                node.optional = node.optional and pkg.optional
                node.license = node.license or pkg.license
                node.integrity = node.integrity or pkg.integrity
            node.sources.add(lock.lockfile)
        for edge in lock.edges:
            if edge.parent not in lock.packages or edge.child not in lock.packages:
                continue
            pair = (_ident(lock, edge.parent), _ident(lock, edge.child))
            if pair[0] == pair[1]:
                continue
            current = sg.edges.get(pair)
            if current is None or _KIND_RANK.get(edge.kind, 9) < _KIND_RANK.get(current[0], 9):
                sg.edges[pair] = (edge.kind, edge.spec)

    sg.recompute()
    return sg
