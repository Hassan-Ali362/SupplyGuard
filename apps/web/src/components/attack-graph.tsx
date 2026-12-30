"use client";

import "@xyflow/react/dist/style.css";

import {
  Background,
  BaseEdge,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { useTheme } from "next-themes";
import Link from "next/link";
import { useMemo, useState, useSyncExternalStore } from "react";

import { Panel } from "@/components/page";
import { SeverityBadge } from "@/components/severity";
import { Skeleton } from "@/components/ui/skeleton";
import { errorMessage } from "@/lib/api";
import {
  ancestors,
  edgePath,
  layoutGraph,
  NODE_HEIGHT,
  NODE_WIDTH,
  shortestRoutes,
  type Point,
} from "@/lib/graph-layout";
import { qs, useAttackGraph, useOrgId, useScanFindings } from "@/lib/queries";
import type { GraphEdge, GraphNode } from "@/lib/types";
import { cn } from "@/lib/utils";

/** Routes drawn for one package before the rest is asked for. */
const ROUTES = 4;
/** The same on a phone, where four side by side would be too small to read. */
const ROUTES_NARROW = 2;

const NARROW = "(max-width: 639px)";
const onNarrowChange = (notify: () => void) => {
  const query = window.matchMedia(NARROW);
  query.addEventListener("change", notify);
  return () => query.removeEventListener("change", notify);
};
const useNarrow = () =>
  useSyncExternalStore(
    onNarrowChange,
    () => window.matchMedia(NARROW).matches,
    () => false,
  );

const WORST_COLOR: Record<string, string> = {
  malicious: "var(--sev-critical)",
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  unknown: "var(--unknown)",
};
const WORST_ORDER = Object.keys(WORST_COLOR);

type Graph = { nodes: GraphNode[]; edges: GraphEdge[] };
type Emphasis = "selected" | "lit" | "faded" | "plain";
type PkgNode = Node<{ pkg: GraphNode; emphasis: Emphasis; down: boolean }, "pkg">;
type RouteEdge = Edge<{ via: Point[]; down: boolean }, "route">;

const advisories = (n: number) => `${n} advisor${n === 1 ? "y" : "ies"}`;

function PackageNode({ data }: NodeProps<PkgNode>) {
  const { pkg, emphasis, down } = data;
  const color = pkg.worst ? WORST_COLOR[pkg.worst] : undefined;
  const root = pkg.kind === "root";
  const change = pkg.state && pkg.state !== "same" ? `${pkg.state} · ` : "";
  const detail = root ? `project · ${pkg.version}` : `${change}${pkg.version}${pkg.dev_only ? " · dev" : ""}`;
  return (
    <button
      type="button"
      aria-pressed={emphasis === "selected"}
      aria-label={`${pkg.name} ${pkg.version}${pkg.worst ? `, ${pkg.worst}, ${advisories(pkg.findings)}` : ""}`}
      title={`${pkg.name}@${pkg.version}`}
      className={cn(
        "flex items-center gap-2 rounded-lg border bg-surface px-3 text-left transition-[opacity,border-color] duration-200 hover:border-foreground/40",
        "focus-visible:ring-2 focus-visible:ring-signal focus-visible:outline-none",
        root && "border-signal/60 bg-[color-mix(in_oklab,var(--signal)_16%,var(--surface))]",
        pkg.state === "added" && "border-signal/70 bg-[color-mix(in_oklab,var(--signal)_12%,var(--surface))]",
        pkg.state === "removed" && "border-dashed",
        emphasis === "plain" && !root && !pkg.state && "border-foreground/25",
        emphasis === "lit" && "border-signal/80",
        emphasis === "faded" && "opacity-35 hover:opacity-100 focus-visible:opacity-100",
        emphasis === "selected" && "ring-2 ring-[var(--tone)]",
        emphasis === "selected" && color && "bg-[color-mix(in_oklab,var(--tone)_18%,var(--surface))]",
      )}
      style={{ width: NODE_WIDTH, height: NODE_HEIGHT, "--tone": color ?? "var(--signal)" } as React.CSSProperties}
    >
      <Handle type="target" position={down ? Position.Top : Position.Left} className="!opacity-0" />
      <span className="min-w-0 flex-1">
        <span
          className={cn(
            "block truncate text-[13px] leading-tight font-medium text-foreground",
            pkg.state === "removed" && "text-muted-foreground line-through",
          )}
        >
          {pkg.name}
        </span>
        <span className="block truncate text-[11px] leading-tight text-muted-foreground">{detail}</span>
      </span>
      {color ? <span className="size-2.5 shrink-0 rounded-full" style={{ background: color }} /> : null}
      <Handle type="source" position={down ? Position.Bottom : Position.Right} className="!opacity-0" />
    </button>
  );
}

function RouteLine({ sourceX, sourceY, targetX, targetY, data, style }: EdgeProps<RouteEdge>) {
  const path = edgePath({ x: sourceX, y: sourceY }, { x: targetX, y: targetY }, data?.via ?? [], data?.down);
  return <BaseEdge path={path} style={style} />;
}

const nodeTypes = { pkg: PackageNode };
const edgeTypes = { route: RouteLine };

function edgeStyle(edge: GraphEdge, emphasis: "lit" | "faded" | "plain"): React.CSSProperties {
  const dev = edge.kind === "dev" || edge.kind === "indirect-dev";
  const lit = emphasis === "lit" || edge.state === "added";
  return {
    stroke: lit ? "var(--signal)" : "var(--subtle)",
    strokeWidth: lit ? 2 : 1.25,
    strokeDasharray: edge.state === "removed" ? "2 4" : dev ? "5 4" : undefined,
    opacity: emphasis === "faded" ? 0.15 : lit ? 1 : 0.55,
  };
}

/** The drawing itself, shared by the attack graph and the what-if comparison. */
export function GraphCanvas({
  graph,
  selected,
  onSelect,
  focused = false,
  down = false,
}: {
  graph: Graph;
  selected: string | null;
  onSelect: (id: string | null) => void;
  /** A few routes to one package: lines get their own lanes and no overview map is needed. */
  focused?: boolean;
  /** Draw from top to bottom, which suits a few long routes. */
  down?: boolean;
}) {
  const { resolvedTheme } = useTheme();
  const placed = useMemo(
    () =>
      layoutGraph(
        graph.nodes.map((n) => n.id),
        graph.edges,
        { lanes: focused, down },
      ),
    [graph, focused, down],
  );
  const flow = useMemo(() => {
    const lit = selected ? ancestors(graph.edges, selected) : null;
    const nodes = graph.nodes.map(
      (pkg): PkgNode => ({
        id: pkg.id,
        type: "pkg",
        position: placed.nodes.get(pkg.id) ?? { x: 0, y: 0 },
        data: { pkg, down, emphasis: !lit ? "plain" : pkg.id === selected ? "selected" : lit.has(pkg.id) ? "lit" : "faded" },
        // Nodes are never measured into state here, and the overview map skips nodes of unknown size.
        initialWidth: NODE_WIDTH,
        initialHeight: NODE_HEIGHT,
        draggable: false,
      }),
    );
    const edges = graph.edges.map((e): RouteEdge => {
      const id = `${e.source}-${e.target}`;
      const emphasis = !lit ? "plain" : lit.has(e.source) && lit.has(e.target) ? "lit" : "faded";
      return {
        id,
        type: "route",
        source: e.source,
        target: e.target,
        data: { via: placed.waypoints.get(id) ?? [], down },
        style: edgeStyle(e, emphasis),
        zIndex: emphasis === "lit" ? 1 : 0,
        focusable: false,
      };
    });
    return { nodes, edges };
  }, [graph, placed, selected, down]);

  return (
    <ReactFlow
      nodes={flow.nodes}
      edges={flow.edges}
      nodeTypes={nodeTypes}
      edgeTypes={edgeTypes}
      colorMode={resolvedTheme === "light" ? "light" : "dark"}
      fitView
      fitViewOptions={{ padding: 0.12, maxZoom: 1.15 }}
      minZoom={0.1}
      maxZoom={1.75}
      nodesConnectable={false}
      nodesFocusable={false}
      elementsSelectable={false}
      preventScrolling={!focused}
      onNodeClick={(_, node) => onSelect(node.id === selected ? null : node.id)}
      onPaneClick={() => onSelect(null)}
      proOptions={{ hideAttribution: true }}
      style={{ background: "transparent" }}
    >
      <Background gap={24} size={1} color="var(--border)" bgColor="transparent" />
      <Controls showInteractive={false} />
      {focused ? null : (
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
      )}
    </ReactFlow>
  );
}

/** Only what lies between the project and one package: its shortest routes, or all of them. */
function routesTo(graph: Graph, target: string, all: boolean, limit: number) {
  const reach = ancestors(graph.edges, target);
  const every: Graph = {
    nodes: graph.nodes.filter((n) => reach.has(n.id)),
    edges: graph.edges.filter((e) => reach.has(e.source) && reach.has(e.target)),
  };
  const routes = shortestRoutes(graph.edges, target, limit);
  const ids = new Set(routes.flat());
  const steps = new Set(routes.flatMap((route) => route.slice(1).map((id, i) => `${route[i]}-${id}`)));
  const short: Graph = {
    nodes: every.nodes.filter((n) => ids.has(n.id)),
    edges: every.edges.filter((e) => steps.has(`${e.source}-${e.target}`)),
  };
  const more = short.edges.length < every.edges.length;
  return { graph: all || !more ? every : short, more, count: routes.length };
}

export function AttackGraphView({ scanId }: { scanId: string }) {
  const orgId = useOrgId();
  const [includeDev, setIncludeDev] = useState(false);
  const [mode, setMode] = useState<"one" | "all">("one");
  const [target, setTarget] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [allRoutes, setAllRoutes] = useState(false);
  const narrow = useNarrow();
  const query = useAttackGraph(orgId, scanId, includeDev);
  const graph = query.data;

  const vulnerable = useMemo(
    () =>
      (graph?.nodes ?? [])
        .filter((n) => n.worst && (includeDev || !n.dev_only))
        .sort(
          (a, b) =>
            WORST_ORDER.indexOf(a.worst ?? "") - WORST_ORDER.indexOf(b.worst ?? "") ||
            b.findings - a.findings ||
            a.name.localeCompare(b.name) ||
            a.version.localeCompare(b.version),
        ),
    [graph, includeDev],
  );
  const current = vulnerable.find((n) => n.id === target) ?? vulnerable[0];
  const focus = useMemo(
    () => (graph && current ? routesTo(graph, current.id, allRoutes, narrow ? ROUTES_NARROW : ROUTES) : null),
    [graph, current, allRoutes, narrow],
  );

  if (query.isError) return <p className="px-4 py-6 text-sm text-sev-critical">{errorMessage(query.error)}</p>;
  if (!graph) return <Skeleton className="h-[520px] w-full" />;

  const drawn = mode === "one" && focus ? focus.graph : graph;
  const active = drawn.nodes.find((n) => n.id === selected) ?? (mode === "one" ? current : undefined);
  const choose = (id: string) => {
    setTarget(id);
    setSelected(null);
    setAllRoutes(false);
  };

  return (
    <div className="space-y-3 pt-2">
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-muted-foreground">
        <p className="max-w-prose">
          {graph.vulnerable_total === 0
            ? "No vulnerable packages to trace."
            : graph.truncated
              ? `The full graph is too large to draw, so this has the shortest path to ${graph.vulnerable_shown} of ${graph.vulnerable_total} vulnerable packages, worst first.`
              : mode === "one"
                ? "Pick a package to see how it gets into the project."
                : "Every path from the project to a vulnerable package. Pick one to light up its way in."}
          {" "}Dashed lines are dev dependencies.
        </p>
        <div className="flex flex-wrap items-center gap-4">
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
          <div className="flex rounded-md border bg-surface p-0.5" role="group" aria-label="What to draw">
            {(["one", "all"] as const).map((m) => (
              <button
                key={m}
                type="button"
                aria-pressed={mode === m}
                onClick={() => {
                  setMode(m);
                  setSelected(null);
                }}
                className={cn("rounded px-2.5 py-1 active:text-signal", mode === m ? "bg-signal/12 text-signal" : "hover:text-foreground")}
              >
                {m === "one" ? "One package" : "Everything"}
              </button>
            ))}
          </div>
        </div>
      </div>

      {vulnerable.length === 0 ? (
        <Panel className="flex h-40 items-center justify-center px-4 text-center text-sm text-muted-foreground">
          {includeDev ? "Nothing to show." : "No vulnerable production packages. Include dev-only packages to see the rest."}
        </Panel>
      ) : (
        <div className={cn("grid grid-cols-1 gap-3", mode === "one" && "lg:grid-cols-[232px_minmax(0,1fr)]")}>
          {mode === "one" ? (
            <Panel className="max-h-44 overflow-y-auto p-1 lg:max-h-[560px]">
              <ul aria-label="Vulnerable packages, worst first">
                {vulnerable.map((n) => (
                  <li key={n.id}>
                    <button
                      type="button"
                      aria-current={n.id === current?.id}
                      onClick={() => choose(n.id)}
                      className={cn(
                        "flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left hover:bg-surface-raised",
                        n.id === current?.id && "bg-signal/12 text-signal hover:bg-signal/12",
                      )}
                    >
                      <span className="size-2.5 shrink-0 rounded-full" style={{ background: WORST_COLOR[n.worst ?? "unknown"] }} />
                      <span className="min-w-0">
                        <span className="block truncate text-[13px] leading-tight font-medium">
                          {n.name} <span className="font-normal text-muted-foreground">{n.version}</span>
                        </span>
                        <span className="block truncate text-[11px] text-muted-foreground">
                          <span className="capitalize">{n.worst}</span>, {advisories(n.findings)}
                        </span>
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            </Panel>
          ) : null}
          <div
            className={cn(
              "relative overflow-hidden rounded-lg border bg-background",
              mode === "one" ? "h-[440px] sm:h-[560px]" : "h-[440px] sm:h-[620px]",
            )}
          >
            <GraphCanvas
              // A new drawing starts fitted to the view.
              key={`${mode}-${includeDev}-${narrow}-${mode === "one" ? `${current?.id}-${allRoutes}` : ""}`}
              graph={drawn}
              focused={mode === "one"}
              down={mode === "one" && !(allRoutes && focus?.more)}
              selected={active?.id ?? null}
              onSelect={setSelected}
            />
            {mode === "one" && focus?.more ? (
              <button
                type="button"
                onClick={() => setAllRoutes((v) => !v)}
                className="absolute top-3 left-3 z-10 rounded-md border bg-surface px-2.5 py-1.5 text-xs hover:bg-surface-raised"
              >
                {allRoutes ? "Show the shortest paths" : `${focus.count === 1 ? "Shortest path" : `${focus.count} shortest paths`} shown. Show all`}
              </button>
            ) : null}
          </div>
        </div>
      )}
      {active ? <NodeDetail scanId={scanId} node={active} /> : null}
    </div>
  );
}

function NodeDetail({ scanId, node }: { scanId: string; node: GraphNode }) {
  const orgId = useOrgId();
  const findings = useScanFindings(orgId, scanId, qs({ dependency_id: node.id, limit: 50 }), node.findings > 0);
  return (
    <Panel>
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 border-b px-4 py-3">
        <h3 className="min-w-0 text-sm font-medium [overflow-wrap:anywhere]">
          {node.name}{" "}
          <span className="font-normal text-muted-foreground">
            {node.kind === "root"
              ? `${node.version}, the project itself`
              : `${node.version}, ${node.is_direct ? "a direct dependency" : `${node.layer} levels deep`}${node.dev_only ? ", dev only" : ""}`}
          </span>
        </h3>
        {node.kind === "package" && !node.is_local ? (
          <Link href={`/scans/${scanId}/what-if?package=${node.id}`} className="text-xs text-signal hover:underline">
            What if I change this package?
          </Link>
        ) : null}
      </div>
      {node.findings === 0 ? (
        <p className="px-4 py-3 text-xs text-muted-foreground">
          {node.kind === "root"
            ? "Every path starts here."
            : "No advisories on this package; it is on a path to one that has them."}
        </p>
      ) : (
        <ul className="grid max-h-72 overflow-y-auto sm:grid-cols-2">
          {(findings.data?.items ?? []).map((f) => (
            <li key={f.id}>
              <Link href={`/findings/${f.id}`} className="block h-full space-y-1 px-4 py-2.5 hover:bg-surface-raised">
                <span className="flex items-center gap-2">
                  <SeverityBadge severity={f.severity} malicious={f.kind === "malicious"} />
                  <span className="truncate font-mono text-[11px] text-muted-foreground">{f.advisory.id}</span>
                </span>
                <span className="line-clamp-2 block text-xs">{f.advisory.summary ?? "No summary"}</span>
              </Link>
            </li>
          ))}
          {findings.isPending ? (
            <li className="px-4 py-3">
              <Skeleton className="h-4 w-2/3" />
            </li>
          ) : null}
        </ul>
      )}
    </Panel>
  );
}
