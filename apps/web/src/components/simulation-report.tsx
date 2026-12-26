"use client";

import { ArrowRight, Download } from "lucide-react";
import { useState } from "react";

import { GraphCanvas } from "@/components/attack-graph";
import { Panel, Section } from "@/components/page";
import { SeverityBadge, SeverityCounts } from "@/components/severity";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { errorMessage } from "@/lib/api";
import { useOrgId, useSimulationPatch } from "@/lib/queries";
import type {
  PackageChange,
  SimulatedFinding,
  SimulationResult,
  SimulationSide,
} from "@/lib/types";

const HOW: Record<string, string> = {
  declared: "changed in the project’s own files",
  within_ranges: "allowed by the current ranges; a lockfile update is enough",
  forced: "needs an override",
  pinned: "named directly in the project file, which decides its version",
  managed: "set under dependencyManagement in the project’s pom.xml",
  installed: "updated by NuGet, which also changes the project file",
  constraint: "set by a new constraint in the project’s build file",
  parent: "sets the versions of other packages; updated in the project’s pom.xml",
  with_parent: "comes with a newer release of the package that needs it",
  partly: "newest compatible release of what needs it; the rest needs a new major version of that",
  gone: "no longer installed after another fix",
};

function plural(n: number, word: string) {
  return `${n.toLocaleString()} ${word}${n === 1 ? "" : "s"}`;
}

export function SimulationReport({
  id,
  result,
  title,
}: {
  id: string;
  result: SimulationResult;
  title: string;
}) {
  const { before, after, findings, packages } = result;
  const unresolved = result.fixes.filter((f) => !f.how);
  return (
    <Section title="Predicted result" description={title}>
      <div className="grid gap-4 sm:grid-cols-[1fr_auto_1fr] sm:items-center">
        <Side label="Now, from the scan" side={before} />
        <ArrowRight className="mx-auto hidden size-5 text-muted-foreground sm:block" aria-hidden />
        <Side label="After the change, predicted" side={after} />
      </div>
      <Reliability result={result} />

      <Tabs defaultValue="findings" className="pt-2">
        <TabsList>
          <TabsTrigger value="findings">Findings</TabsTrigger>
          <TabsTrigger value="packages">Packages</TabsTrigger>
          <TabsTrigger value="risks">
            Risks ({result.conflicts.length + result.breaking.length + unresolved.length})
          </TabsTrigger>
          <TabsTrigger value="graph">Graph</TabsTrigger>
          <TabsTrigger value="patch">Patch</TabsTrigger>
        </TabsList>
        <TabsContent value="findings" className="space-y-4 pt-3">
          <FindingList title="Fixed" list={findings.fixed} empty="No finding would be fixed." />
          <FindingList title="Introduced" list={findings.introduced} empty="No new finding is known." />
          <FindingList title="Remaining" list={findings.remaining} empty="No finding would remain." />
        </TabsContent>
        <TabsContent value="packages" className="space-y-4 pt-3">
          <p className="text-xs text-muted-foreground">
            {plural(result.edges.added, "dependency link")} added, {result.edges.removed.toLocaleString()}{" "}
            removed.
          </p>
          <PackageList title="Changed" list={packages.changed} />
          <PackageList title="Added" list={packages.added} />
          <PackageList title="Removed" list={packages.removed} />
          <Licences licenses={result.licenses} />
        </TabsContent>
        <TabsContent value="risks" className="space-y-4 pt-3">
          <Risks result={result} />
        </TabsContent>
        <TabsContent value="graph" className="pt-3">
          <DiffGraph result={result} />
        </TabsContent>
        <TabsContent value="patch" className="pt-3">
          <Patch id={id} />
        </TabsContent>
      </Tabs>
    </Section>
  );
}

function Side({ label, side }: { label: string; side: SimulationSide }) {
  return (
    <Panel className="space-y-1.5 px-4 py-3">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="tnum text-2xl font-semibold">
        {side.score === null ? "—" : `${side.coverage === "lower_bound" ? "≥ " : ""}${side.score}`}
        <span className="ml-1 text-sm font-normal text-muted-foreground">/ 100 risk</span>
      </p>
      <p className="tnum text-xs text-muted-foreground">
        {plural(side.findings, "finding")} in {plural(side.vulnerable_packages, "package")} of{" "}
        {side.packages.toLocaleString()} · {side.raw_points} points
      </p>
      <SeverityCounts counts={side.by_severity} />
      {side.floors_applied.map((f) => (
        <p key={f.rule} className="text-xs text-muted-foreground">
          Held at {f.minimum} or more: {f.rule}.
        </p>
      ))}
    </Panel>
  );
}

function Reliability({ result }: { result: SimulationResult }) {
  return (
    <Panel className="space-y-1.5 px-4 py-3 text-xs text-muted-foreground">
      <p>
        <span className="font-medium text-foreground">Verified:</span> known advisories for{" "}
        {plural(result.checked_with_osv, "new package version")}, looked up in OSV.dev, and both scores,
        computed by the same rules.
      </p>
      <p>
        <span className="font-medium text-foreground">Predicted:</span> which versions would be installed.
        They are worked out from registry data; your package manager may choose differently. Whether
        your code still works was not tested.
      </p>
      {result.incomplete.length ? (
        <div>
          <span className="font-medium text-sev-medium">Incomplete:</span>
          <ul className="list-disc pl-4">
            {result.incomplete.slice(0, 12).map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
          {result.incomplete.length > 12 ? <p>and {result.incomplete.length - 12} more.</p> : null}
        </div>
      ) : null}
    </Panel>
  );
}

function FindingList({
  title,
  list,
  empty,
}: {
  title: string;
  list: { total: number; items: SimulatedFinding[] };
  empty: string;
}) {
  const [all, setAll] = useState(false);
  const rows = all ? list.items : list.items.slice(0, 10);
  return (
    <div className="space-y-1.5">
      <h3 className="text-xs font-medium">
        {title} ({list.total.toLocaleString()})
      </h3>
      <Panel className="divide-y">
        {rows.length === 0 ? <p className="px-4 py-2 text-xs text-muted-foreground">{empty}</p> : null}
        {rows.map((f) => (
          <div key={`${f.ecosystem}-${f.name}-${f.advisory_id}`} className="flex items-center gap-3 px-4 py-2">
            <SeverityBadge severity={f.severity} malicious={f.malicious} />
            <span className="shrink-0 font-mono text-xs">
              {f.name}@{f.versions.join(", ")}
            </span>
            <span className="min-w-0 truncate text-xs text-muted-foreground" title={f.advisory_id}>
              {f.summary ?? f.advisory_id}
              {f.dev_only ? " · dev only" : ""}
            </span>
          </div>
        ))}
        <More shown={rows.length} list={list} onAll={() => setAll(true)} />
      </Panel>
    </div>
  );
}

function More({
  shown,
  list,
  onAll,
}: {
  shown: number;
  list: { total: number; items: unknown[] };
  onAll: () => void;
}) {
  if (shown < list.items.length)
    return (
      <button type="button" onClick={onAll} className="px-4 py-2 text-xs text-signal hover:underline">
        Show {list.items.length - shown} more
      </button>
    );
  if (list.total > list.items.length)
    return (
      <p className="px-4 py-2 text-xs text-muted-foreground">
        {(list.total - list.items.length).toLocaleString()} more are not listed.
      </p>
    );
  return null;
}

function PackageList({ title, list }: { title: string; list: { total: number; items: PackageChange[] } }) {
  const [all, setAll] = useState(false);
  if (!list.total) return null;
  const rows = all ? list.items : list.items.slice(0, 10);
  return (
    <div className="space-y-1.5">
      <h3 className="text-xs font-medium">
        {title} ({list.total.toLocaleString()})
      </h3>
      <Panel className="divide-y">
        {rows.map((p) => (
          <div key={`${p.ecosystem}-${p.name}`} className="flex items-center justify-between gap-3 px-4 py-1.5 text-xs">
            <span className="min-w-0 truncate font-mono">{p.name}</span>
            <span className="tnum shrink-0 font-mono text-muted-foreground">
              {[p.from.join(", "), p.to.join(", ")].filter(Boolean).join(" → ")}
              {p.kept.length ? ` (${p.kept.join(", ")} stays)` : ""}
            </span>
          </div>
        ))}
        <More shown={rows.length} list={list} onAll={() => setAll(true)} />
      </Panel>
    </div>
  );
}

const ACTION: Record<string, string> = {
  allow: "allowed by your policy",
  review: "to review under your policy",
  deny: "not allowed by your policy",
};

function Licences({ licenses }: { licenses: SimulationResult["licenses"] }) {
  const { items, unknown, not_checked } = licenses;
  return (
    <div className="space-y-1.5">
      <h3 className="text-xs font-medium">Licences</h3>
      <Panel className="divide-y">
        {items.length === 0 ? (
          <p className="px-4 py-2 text-xs text-muted-foreground">No licence change was found.</p>
        ) : null}
        {items.map((l) => (
          <div key={l.package} className="flex items-center justify-between gap-3 px-4 py-1.5 text-xs">
            <span className="min-w-0 truncate font-mono">{l.package}</span>
            <span className={l.action === "deny" ? "text-sev-critical" : "text-muted-foreground"}>
              {l.new_package ? `new, ${l.to}` : `${l.from ?? "unknown"} → ${l.to}`}
              {l.action ? ` · ${ACTION[l.action]}` : ""}
            </span>
          </div>
        ))}
        {unknown || not_checked ? (
          <p className="px-4 py-2 text-xs text-muted-foreground">
            {unknown ? `${plural(unknown, "package")} gave no licence. ` : ""}
            {not_checked ? `${plural(not_checked, "further package")} not checked.` : ""}
          </p>
        ) : null}
      </Panel>
    </div>
  );
}

function Risks({ result }: { result: SimulationResult }) {
  const groups: { title: string; rows: { key: string; name: string; text: string }[] }[] = [
    {
      title: "Not fixed",
      rows: result.fixes
        .filter((f) => !f.how)
        .map((f) => ({ key: f.package, name: f.package, text: f.reason ?? "" })),
    },
    {
      title: "Version conflicts",
      rows: result.conflicts.map((c, i) => ({
        key: `${i}`,
        name: c.package,
        text: `${c.required_by}: ${c.message}`,
      })),
    },
    {
      title: "Possible breaking changes",
      rows: result.breaking.map((b) => ({ key: b.package, name: b.package, text: b.reasons.join("; ") })),
    },
    {
      title: "How each package is fixed",
      rows: result.fixes
        .filter((f) => f.how)
        .map((f) => ({
          key: f.package,
          name: f.package,
          text: `${f.to ? `→ ${f.to}, ` : ""}${HOW[f.how ?? ""]}`,
        })),
    },
  ];
  const present = groups.filter((g) => g.rows.length);
  if (!present.length)
    return (
      <p className="text-xs text-muted-foreground">
        Version numbers and registry data show no sign of trouble. Test the project all the same.
      </p>
    );
  return present.map((g) => (
    <div key={g.title} className="space-y-1.5">
      <h3 className="text-xs font-medium">
        {g.title} ({g.rows.length})
      </h3>
      <Panel className="max-h-80 divide-y overflow-auto">
        {g.rows.map((r) => (
          <div key={r.key} className="grid gap-x-3 px-4 py-1.5 text-xs sm:grid-cols-[14rem_1fr]">
            <span className="truncate font-mono" title={r.name}>
              {r.name}
            </span>
            <span className="text-muted-foreground">{r.text}</span>
          </div>
        ))}
      </Panel>
    </div>
  ));
}

function DiffGraph({ result }: { result: SimulationResult }) {
  const [selected, setSelected] = useState<string | null>(null);
  if (!result.graph.nodes.length)
    return <p className="text-xs text-muted-foreground">No package would change.</p>;
  return (
    <div className="space-y-2">
      <p className="text-xs text-muted-foreground">
        Highlighted packages are new; faded, struck-through ones would go.
        {result.graph.truncated ? " Only the changes nearest the project are drawn." : ""}
      </p>
      <div className="h-[520px] overflow-hidden rounded-lg border bg-background">
        <GraphCanvas graph={result.graph} selected={selected} onSelect={setSelected} />
      </div>
    </div>
  );
}

function Patch({ id }: { id: string }) {
  const orgId = useOrgId();
  const patch = useSimulationPatch(orgId, id);
  if (patch.isError) return <p className="text-sm text-sev-critical">{errorMessage(patch.error)}</p>;
  if (!patch.data) return <Skeleton className="h-40 w-full" />;
  const { diff, commands, manual } = patch.data;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-xs text-muted-foreground">
          SupplyGuard does not change your repository. Review the patch, apply it with{" "}
          <span className="font-mono">git apply</span>, then run the commands and your tests.
        </p>
        {diff ? (
          <Button asChild variant="outline" size="sm">
            <a href={`/api/v1/orgs/${orgId}/simulations/${id}/patch.diff`} download>
              <Download aria-hidden /> Download
            </a>
          </Button>
        ) : null}
      </div>
      {diff ? (
        <Panel className="max-h-[480px] overflow-auto">
          <pre className="px-4 py-3 font-mono text-xs leading-relaxed">
            {diff.split("\n").map((line, i) => (
              <span
                key={i}
                className={
                  line.startsWith("+")
                    ? "block text-ok"
                    : line.startsWith("-")
                      ? "block text-sev-critical"
                      : "block text-muted-foreground"
                }
              >
                {line || " "}
              </span>
            ))}
          </pre>
        </Panel>
      ) : (
        <p className="text-xs text-muted-foreground">No manifest file needs to change.</p>
      )}
      {commands.length ? (
        <div className="space-y-1.5">
          <h3 className="text-xs font-medium">Then update the lockfile</h3>
          <Panel className="overflow-auto px-4 py-3">
            <pre className="font-mono text-xs">{commands.join("\n")}</pre>
          </Panel>
        </div>
      ) : null}
      {manual.length ? (
        <div className="space-y-1.5">
          <h3 className="text-xs font-medium">To do by hand</h3>
          <Panel className="px-4 py-3">
            <ul className="list-disc space-y-0.5 pl-4 text-xs text-muted-foreground">
              {manual.map((m) => (
                <li key={m}>{m}</li>
              ))}
            </ul>
          </Panel>
        </div>
      ) : null}
    </div>
  );
}
