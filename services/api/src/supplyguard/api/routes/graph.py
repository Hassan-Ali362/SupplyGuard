"""Attack graph: how vulnerable packages are reached from the project's roots.

The graph is the union of all dependency paths from a root to a package with findings,
taken from the stored dependency graph (not recomputed from lockfiles). Large graphs
are reduced to each vulnerable package's shortest path, worst first, and flagged.
"""

import uuid
from collections import deque
from typing import Any

from fastapi import APIRouter, Query
from pydantic import BaseModel
from sqlalchemy import select

from supplyguard.api.deps import DB, Viewer
from supplyguard.api.errors import not_found
from supplyguard.intel.advisories import SEVERITIES, SEVERITY_RANK
from supplyguard.models import Dependency, DependencyEdge, Finding, Scan

router = APIRouter(tags=["graph"])


class GraphNode(BaseModel):
    id: uuid.UUID
    name: str
    version: str
    kind: str  # root | package
    is_direct: bool
    is_local: bool
    dev_only: bool
    layer: int
    reachable: bool  # reachable from a project root
    findings: int
    worst: str | None  # malicious | critical … unknown
    advisories: list[str]


class GraphEdge(BaseModel):
    source: uuid.UUID
    target: uuid.UUID
    kind: str


class AttackGraph(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    vulnerable_total: int
    vulnerable_shown: int
    truncated: bool
    coverage: dict[str, Any]


def _worst_key(worst: str | None) -> int:
    if worst == "malicious":
        return -1
    return SEVERITY_RANK.get(worst or "", 99)


@router.get("/orgs/{org_id}/scans/{scan_id}/graph", response_model=AttackGraph)
def attack_graph(
    scan_id: uuid.UUID,
    membership: Viewer,
    db: DB,
    include_dev: bool = True,
    max_nodes: int = Query(250, ge=20, le=1000),
) -> AttackGraph:
    scan = db.scalar(
        select(Scan).where(Scan.id == scan_id, Scan.organization_id == membership.organization_id)
    )
    if scan is None:
        raise not_found("Scan")

    deps = {
        d.id: d for d in db.scalars(select(Dependency).where(Dependency.scan_id == scan.id)).all()
    }
    parents: dict[uuid.UUID, list[tuple[uuid.UUID, str]]] = {}
    for parent_id, child_id, kind in db.execute(
        select(DependencyEdge.parent_id, DependencyEdge.child_id, DependencyEdge.kind).where(
            DependencyEdge.scan_id == scan.id
        )
    ):
        parents.setdefault(child_id, []).append((parent_id, kind))

    stats: dict[uuid.UUID, dict[str, Any]] = {}
    for dep_id, severity, kind, advisory_id in db.execute(
        select(Finding.dependency_id, Finding.severity, Finding.kind, Finding.advisory_id)
        .where(Finding.scan_id == scan.id)
        .order_by(Finding.dependency_id, Finding.advisory_id)
    ):
        s = stats.setdefault(dep_id, {"n": 0, "worst": None, "advisories": []})
        s["n"] += 1
        label = "malicious" if kind == "malicious" else severity
        if _worst_key(label) < _worst_key(s["worst"]):
            s["worst"] = label
        if len(s["advisories"]) < 5:
            s["advisories"].append(advisory_id)

    targets = [d for d in stats if d in deps and (include_dev or not deps[d].dev_only)]
    targets.sort(key=lambda d: (_worst_key(stats[d]["worst"]), deps[d].name, deps[d].version))

    def ancestors(start: uuid.UUID) -> set[uuid.UUID]:
        seen = {start}
        queue = deque([start])
        while queue:
            for parent, _kind in parents.get(queue.popleft(), ()):
                if parent not in seen:
                    seen.add(parent)
                    queue.append(parent)
        return seen

    def shortest(start: uuid.UUID) -> set[uuid.UUID]:
        """Walk up through parents one layer closer to a root each step."""
        path = {start}
        node = start
        while deps[node].depth not in (None, 0):
            closer = [
                p for p, _ in parents.get(node, ()) if deps[p].depth == (deps[node].depth or 0) - 1
            ]
            if not closer:
                break
            node = min(closer, key=lambda p: (deps[p].name, deps[p].version))
            path.add(node)
        return path

    keep: set[uuid.UUID] = set()
    for target in targets:
        keep |= ancestors(target)
    truncated = len(keep) > max_nodes
    shown = len(targets)
    if truncated:
        keep = set()
        shown = 0
        for target in targets:
            path = shortest(target)
            if len(keep | path) > max_nodes:
                break
            keep |= path
            shown += 1

    max_depth = max((deps[n].depth or 0 for n in keep), default=0)
    nodes = []
    for node_id in keep:
        d = deps[node_id]
        s = stats.get(node_id, {})
        nodes.append(
            GraphNode(
                id=d.id,
                name=d.name,
                version=d.version,
                kind="root" if d.is_root else "package",
                is_direct=d.is_direct,
                is_local=d.is_local,
                dev_only=d.dev_only,
                layer=d.depth if d.depth is not None else max_depth + 1,
                reachable=d.depth is not None,
                findings=s.get("n", 0),
                worst=s.get("worst"),
                advisories=s.get("advisories", []),
            )
        )
    nodes.sort(key=lambda n: (n.layer, _worst_key(n.worst), n.name, n.version))
    edges = [
        GraphEdge(source=p, target=child, kind=kind)
        for child in keep
        for p, kind in parents.get(child, ())
        if p in keep
    ]
    edges.sort(key=lambda e: (str(e.source), str(e.target)))
    summary = scan.summary or {}
    return AttackGraph(
        nodes=nodes,
        edges=edges,
        vulnerable_total=len(targets),
        vulnerable_shown=shown,
        truncated=truncated,
        coverage={
            "scan_status": str(scan.status),
            "vulnerabilities": (summary.get("vulnerabilities") or {}).get("status", "not_run"),
            "severities": list(SEVERITIES),
        },
    )
