"use client";

import "@xyflow/react/dist/style.css";

import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { X } from "lucide-react";
import { useTheme } from "next-themes";
import Link from "next/link";
import { useMemo, useState } from "react";

import { Panel } from "@/components/page";
import { SeverityBadge } from "@/components/severity";
import { Skeleton } from "@/components/ui/skeleton";
import { errorMessage } from "@/lib/api";
import { qs, useAttackGraph, useOrgId, useScanFindings } from "@/lib/queries";
import type { ChangeState, GraphEdge, GraphNode } from "@/lib/types";
import { cn } from "@/lib/utils";

const COL = 250;
const ROW = 58;
const NODE = { width: 210, height: 40 };

const WORST_COLOR: Record<string, string> = {
  malicious: "var(--sev-critical)",
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  unknown: "var(--unknown)",
};

const STATE_COLOR: Partial<Record<ChangeState, string>> = {
  added: "var(--signal)",
  removed: "var(--muted-foreground)",
};

type PkgNode = Node<{ pkg: GraphNode; selected: boolean }, "pkg">;

function PackageNode({ data }: NodeProps<PkgNode>) {
  const { pkg, selected } = data;
  const color = pkg.worst ? WORST_COLOR[pkg.worst] : undefined;
  return (
    <div
      className={cn(
        "w-[210px] rounded-md border bg-surface px-2.5 py-1.5 text-left shadow-sm",
        pkg.kind === "root" && "border-signal/60",
        pkg.state === "added" && "border-signal/70 bg-signal/10",
        pkg.state === "removed" && "border-dashed opacity-60",
        selected && "ring-2 ring-signal",
      )}
      style={color ? { borderLeft: `3px solid ${color}` } : undefined}
    >
      <Handle type="target" position={Position.Left} className="!size-1.5 !border-0 !bg-border" />
      <p
        className={cn(
          "truncate font-mono text-[11px] leading-tight text-foreground",
          pkg.state === "removed" && "line-through",
        )}
        title={`${pkg.name}@${pkg.version}`}
      >
        {pkg.name}
      </p>
      <p className="truncate text-[10px] leading-tight text-muted-foreground">
        {pkg.kind === "root"
          ? `project · ${pkg.version}`
          : `${pkg.state && pkg.state !== "same" ? `${pkg.state} · ` : ""}${pkg.version}${pkg.dev_only ? " · dev" : ""}${pkg.findings ? ` · ${pkg.findings} advisor${pkg.findings === 1 ? "y" : "ies"}` : ""}`}
      </p>
      <Handle type="source" position={Position.Right} className="!size-1.5 !border-0 !bg-border" />
    </div>
  );
}

const nodeTypes = { pkg: PackageNode };

/** Deterministic layered layout: one column per dependency depth, worst first. */
function layout(graph: { nodes: GraphNode[]; edges: GraphEdge[] }, selectedId: string | null) {
  const byLayer = new Map<number, GraphNode[]>();
  for (const n of graph.nodes) byLayer.set(n.layer, [...(byLayer.get(n.layer) ?? []), n]);
  const tallest = Math.max(...Array.from(byLayer.values(), (l) => l.length), 1);
  const nodes: PkgNode[] = [];
  for (const [layer, items] of byLayer) {
    const offset = ((tallest - items.length) * ROW) / 2;
    items.forEach((pkg, i) =>
      nodes.push({
        id: pkg.id,
        type: "pkg",
        position: { x: layer * COL, y: offset + i * ROW },
        data: { pkg, selected: pkg.id === selectedId },
        // Nodes are never measured into state here, and the overview map skips nodes of unknown size.
        initialWidth: NODE.width,
        initialHeight: NODE.height,
        draggable: false,
      }),
    );
  }
  const vulnerable = new Set(graph.nodes.filter((n) => n.findings).map((n) => n.id));
  const edges: Edge[] = graph.edges.map((e) => ({
    id: `${e.source}-${e.target}`,
    source: e.source,
    target: e.target,
    style: {
      stroke: (e.state && STATE_COLOR[e.state]) ?? (vulnerable.has(e.target) ? "var(--muted-foreground)" : "var(--border)"),
      strokeDasharray: e.state === "removed" ? "2 4" : e.kind === "dev" || e.kind === "indirect-dev" ? "4 3" : undefined,
      strokeWidth: 1.2,
    },
  }));
  return { nodes, edges };
}

/** The drawing itself, shared by the attack graph and the what-if comparison. */
export function GraphCanvas({
  graph,
  selected,
  onSelect,
}: {
  graph: { nodes: GraphNode[]; edges: GraphEdge[] };
  selected: string | null;
  onSelect: (id: string | null) => void;
}) {
  const { resolvedTheme } = useTheme();
  const flow = useMemo(() => layout(graph, selected), [graph, selected]);
  return (
    <ReactFlow
      nodes={flow.nodes}
      edges={flow.edges}
      nodeTypes={nodeTypes}
      colorMode={resolvedTheme === "light" ? "light" : "dark"}
      fitView
      fitViewOptions={{ padding: 0.15 }}
      minZoom={0.1}
      maxZoom={1.75}
      nodesConnectable={false}
      elementsSelectable={false}
      onNodeClick={(_, node) => onSelect(node.id === selected ? null : node.id)}
      onPaneClick={() => onSelect(null)}
      proOptions={{ hideAttribution: true }}
    >
      <Background gap={24} size={1} color="var(--border)" />
      <Controls showInteractive={false} />
      <MiniMap
        pannable
        zoomable
        nodeColor={(n) => {
          const pkg = (n.data as PkgNode["data"]).pkg;
          return pkg.worst ? WORST_COLOR[pkg.worst] : pkg.kind === "root" ? "var(--signal)" : "var(--subtle)";
        }}
        maskColor="color-mix(in oklab, var(--background) 70%, transparent)"
        style={{ background: "var(--surface)" }}
      />
    </ReactFlow>
  );
}

export function AttackGraphView({ scanId }: { scanId: string }) {
  const orgId = useOrgId();
  const [includeDev, setIncludeDev] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const graph = useAttackGraph(orgId, scanId, includeDev);
  const selectedNode = graph.data?.nodes.find((n) => n.id === selected) ?? null;

  if (graph.isError) return <p className="px-4 py-6 text-sm text-sev-critical">{errorMessage(graph.error)}</p>;
  if (!graph.data) return <Skeleton className="h-[520px] w-full" />;

  return (
    <div className="space-y-2 pt-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
        <span>
          {graph.data.vulnerable_total === 0
            ? "No vulnerable packages to trace."
            : graph.data.truncated
              ? `Showing the shortest path to ${graph.data.vulnerable_shown} of ${graph.data.vulnerable_total} vulnerable packages (worst first); the full graph is too large to draw.`
              : `Every path from the project to ${graph.data.vulnerable_total} vulnerable package${graph.data.vulnerable_total === 1 ? "" : "s"}. Columns are dependency depth; dashed edges are dev dependencies.`}
        </span>
        <label className="flex items-center gap-1.5">
          <input
            type="checkbox"
            checked={includeDev}
            onChange={(e) => {
              setIncludeDev(e.target.checked);
              setSelected(null);
            }}
            className="accent-[var(--signal)]"
          />
          Include dev-only packages
        </label>
      </div>
      <div className="relative h-[560px] overflow-hidden rounded-lg border bg-background">
        {graph.data.nodes.length === 0 ? (
          <p className="flex h-full items-center justify-center text-sm text-muted-foreground">
            {includeDev ? "Nothing to show." : "No vulnerable production packages. Include dev-only packages to see the rest."}
          </p>
        ) : (
          <GraphCanvas graph={graph.data} selected={selected} onSelect={setSelected} />
        )}
        {selectedNode ? (
          <NodeDetail scanId={scanId} node={selectedNode} onClose={() => setSelected(null)} />
        ) : null}
      </div>
    </div>
  );
}

function NodeDetail({ scanId, node, onClose }: { scanId: string; node: GraphNode; onClose: () => void }) {
  const orgId = useOrgId();
  const findings = useScanFindings(orgId, scanId, qs({ dependency_id: node.id, limit: 50 }), node.findings > 0);
  return (
    <Panel className="absolute top-3 right-3 z-10 max-h-[calc(100%-1.5rem)] w-80 overflow-auto shadow-lg">
      <div className="flex items-start justify-between gap-2 border-b px-3 py-2">
        <div className="min-w-0">
          <p className="truncate font-mono text-xs">{node.name}</p>
          <p className="text-[11px] text-muted-foreground">
            {node.kind === "root"
              ? `Project root · ${node.version}`
              : `${node.version} · ${node.is_direct ? "direct" : `depth ${node.layer}`}${node.dev_only ? " · dev only" : ""}`}
          </p>
        </div>
        <button type="button" onClick={onClose} aria-label="Close" className="text-muted-foreground hover:text-foreground">
          <X className="size-4" />
        </button>
      </div>
      {node.kind === "package" && !node.is_local ? (
        <Link
          href={`/scans/${scanId}/what-if?package=${node.id}`}
          className="block border-b px-3 py-2 text-xs text-signal hover:underline"
        >
          What if I change this package?
        </Link>
      ) : null}
      {node.findings === 0 ? (
        <p className="px-3 py-3 text-xs text-muted-foreground">
          {node.kind === "root"
            ? "The project itself."
            : "No advisories on this package; it is on a path to one that has them."}
        </p>
      ) : (
        <ul className="divide-y">
          {(findings.data?.items ?? []).map((f) => (
            <li key={f.id}>
              <Link href={`/findings/${f.id}`} className="block space-y-1 px-3 py-2 hover:bg-surface-raised">
                <span className="flex items-center gap-2">
                  <SeverityBadge severity={f.severity} malicious={f.kind === "malicious"} />
                  <span className="truncate font-mono text-[11px] text-muted-foreground">{f.advisory.id}</span>
                </span>
                <span className="line-clamp-2 block text-xs">{f.advisory.summary ?? "No summary"}</span>
              </Link>
            </li>
          ))}
          {findings.isPending ? (
            <li className="px-3 py-2">
              <Skeleton className="h-4 w-2/3" />
            </li>
          ) : null}
        </ul>
      )}
    </Panel>
  );
}
