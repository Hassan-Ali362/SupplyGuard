"use client";

import { Check, CircleAlert, FileSearch, LoaderCircle, TriangleAlert, X } from "lucide-react";
import Link from "next/link";
import { useDeferredValue, useMemo, useState } from "react";

import {
  DEFAULT_FILTERS,
  FindingFilterBar,
  FindingsTable,
  Pager,
  PAGE_SIZE,
  filterParams,
} from "@/components/findings-table";
import { AttackGraphView } from "@/components/attack-graph";
import { CodeSection, ContainersSection, SbomSection, SecretsSection } from "@/components/scanner-results";
import { ComparisonSection, LicenceSection } from "@/components/sbom-insights";
import { ChangesSection } from "@/components/scan-changes";
import { PoliciesSection } from "@/components/scan-policies";
import { PackageIntelSection } from "@/components/package-intel";
import { RiskPanel } from "@/components/risk";
import { SeverityBadge, SeverityCounts, coverageText } from "@/components/severity";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

import { EmptyState, ErrorState, PageHeader, Panel, Section } from "@/components/page";
import { ScanStatusBadge } from "@/components/scan-status";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ApiError, errorMessage } from "@/lib/api";
import { ECOSYSTEM_LABELS, bytes, dateTime, duration, shortSha } from "@/lib/format";
import {
  qs,
  useEcosystems,
  useOrgId,
  useScan,
  useScanDependencies,
  useScanFindings,
} from "@/lib/queries";
import type { ScanDetail, ScanEvent } from "@/lib/types";
import { cn } from "@/lib/utils";

const STAGES = [
  { id: "fetch", label: "Fetch", detail: "Obtain the source archive" },
  { id: "extract", label: "Extract", detail: "Unpack defensively" },
  { id: "detect", label: "Detect", detail: "Find manifests and languages" },
  { id: "secrets", label: "Secrets", detail: "Search files with Gitleaks" },
  { id: "code", label: "Code", detail: "Check source with Semgrep" },
  { id: "containers", label: "Containers", detail: "Check container settings" },
  { id: "sbom", label: "SBOM", detail: "List components with Syft" },
  { id: "dependencies", label: "Dependencies", detail: "Parse lockfiles into a graph" },
  { id: "vulnerabilities", label: "Advisories", detail: "Match against OSV.dev" },
  { id: "packages", label: "Packages", detail: "Look for signs of malice" },
  { id: "score", label: "Score", detail: "Deterministic risk score" },
] as const;

const IMAGE_STAGES = ["fetch", "sbom", "containers", "vulnerabilities"];
const isImage = (scan: ScanDetail) => scan.repository.source_type === "image";

const finished = (status: string) => status === "completed" || status === "partial";

type StageState = "pending" | "running" | "done" | "failed";

function stageStates(scan: ScanDetail): Record<string, { state: StageState; ms?: number }> {
  const out: Record<string, { state: StageState; ms?: number }> = {};
  for (const { id } of STAGES) {
    const events = scan.events.filter((e) => e.stage === id);
    const completed = events.find((e) => e.message.endsWith("completed"));
    const failed = events.find((e) => e.level === "error");
    if (completed) out[id] = { state: "done", ms: completed.data.duration_ms as number };
    else if (failed) out[id] = { state: "failed" };
    else if (events.length && scan.status === "running") out[id] = { state: "running" };
    else out[id] = { state: "pending" };
  }
  return out;
}

export function ScanView({ scanId }: { scanId: string }) {
  const orgId = useOrgId();
  const scan = useScan(orgId, scanId);

  if (scan.error instanceof ApiError && scan.error.status === 404) {
    return (
      <EmptyState
        icon={FileSearch}
        title="Scan not found"
        description="It may have been deleted, or it belongs to another workspace."
      />
    );
  }
  if (scan.isError) {
    return <ErrorState message={errorMessage(scan.error)} onRetry={() => scan.refetch()} />;
  }
  if (!scan.data) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-7 w-72" />
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }

  const data = scan.data;
  return (
    <div className="space-y-8">
      <PageHeader
        eyebrow={
          <span className="flex items-center gap-1.5">
            <Link href="/repositories" className="hover:text-foreground">
              Repositories
            </Link>
            <span>/</span>
            <Link href={`/repositories/${data.repository.id}`} className="hover:text-foreground">
              {data.repository.name}
            </Link>
          </span>
        }
        title={
          <span className="flex items-center gap-3">
            Scan <span className="font-mono text-base text-muted-foreground">{data.id.slice(0, 8)}</span>
          </span>
        }
        actions={
          <>
            <ScanStatusBadge status={data.status} stage={data.current_stage} className="text-sm" />
            {finished(data.status) && data.summary.dependencies?.total && !isImage(data) ? (
              <Button asChild variant="outline" size="sm">
                <Link href={`/scans/${data.id}/what-if`}>What if…</Link>
              </Button>
            ) : null}
            {finished(data.status) ? (
              <Button asChild variant="outline" size="sm">
                <Link href={`/scans/${data.id}/analyst`}>Explain and report</Link>
              </Button>
            ) : null}
          </>
        }
      />

      <StageTrack scan={data} />

      {data.status === "failed" ? (
        <Panel className="flex gap-3 border-sev-critical/30 px-4 py-3">
          <CircleAlert className="mt-0.5 size-4 shrink-0 text-sev-critical" aria-hidden />
          <div className="space-y-0.5">
            <p className="text-sm font-medium">{data.error_message ?? "The scan failed"}</p>
            <p className="font-mono text-xs text-muted-foreground">{data.error_code}</p>
          </div>
        </Panel>
      ) : null}

      {finished(data.status) ? (
        <>
          <PoliciesSection scan={data} />
          <ChangesSection scan={data} />
        </>
      ) : null}

      <div className="grid grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Section title="Snapshot">
          <Snapshot scan={data} />
        </Section>
        {isImage(data) ? (
          <Section title="Image" description="As recorded in the exported image.">
            <ImageFacts scan={data} />
          </Section>
        ) : (
          <Section title="Languages" description="By bytes of source, excluding vendored code.">
            <Languages scan={data} />
          </Section>
        )}
      </div>

      {data.status === "partial" ? <PartialNotice scan={data} /> : null}

      {finished(data.status) && data.summary.dependencies && !isImage(data) ? (
        <Section title="Risk score" description="Dependency risk from known advisories, by fixed and documented rules.">
          <RiskPanel risk={data.summary.risk} />
        </Section>
      ) : null}

      {finished(data.status) ? <Analysis scan={data} /> : null}
      {finished(data.status) && data.summary.packages ? (
        <PackageIntelSection scan={data} />
      ) : null}
      {finished(data.status) && data.summary.secrets ? <SecretsSection scan={data} /> : null}
      {finished(data.status) && data.summary.code ? <CodeSection scan={data} /> : null}
      {finished(data.status) && data.summary.containers ? <ContainersSection scan={data} /> : null}
      {finished(data.status) && data.summary.sbom ? (
        <>
          <SbomSection scan={data} />
          <LicenceSection scan={data} />
          <ComparisonSection scan={data} />
        </>
      ) : null}

      {finished(data.status) && !isImage(data) ? (
        <>
          <Ecosystems scan={data} />
          <Warnings scan={data} />
          <Manifests scan={data} />
        </>
      ) : null}

      <Section title="Activity" description="What this scan actually did, as recorded by the worker.">
        <EventLog events={data.events} />
      </Section>
    </div>
  );
}

function StageTrack({ scan }: { scan: ScanDetail }) {
  const states = stageStates(scan);
  // Scans from before a stage was added never ran it.
  const stages = STAGES.filter(
    ({ id }) => (!finished(scan.status) && (!isImage(scan) || IMAGE_STAGES.includes(id))) || scan.events.some((e) => e.stage === id),
  );
  // The last stage fills what is left of its row, in the two-column and the four-column layout.
  const lastSpan = cn(
    stages.length % 2 === 1 && "col-span-2",
    ["", "md:col-span-4", "md:col-span-3", "md:col-span-2"][stages.length % 4],
  );
  return (
    <ol className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border bg-border md:grid-cols-4">
      {stages.map(({ id, label, detail }, i) => {
        const { state, ms } = states[id];
        return (
          <li
            key={id}
            className={cn("flex items-start gap-3 bg-surface px-4 py-3.5", i === stages.length - 1 && lastSpan)}
          >
            <StageIcon state={state} index={i + 1} />
            <div className="min-w-0">
              <p className={cn("text-sm font-medium", state === "pending" && "text-muted-foreground")}>
                {label}
              </p>
              <p className="truncate text-xs text-muted-foreground">
                {state === "done" && ms !== undefined
                  ? `${detail} · ${ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`}`
                  : state === "failed"
                    ? "Failed"
                    : detail}
              </p>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

function StageIcon({ state, index }: { state: StageState; index: number }) {
  const base = "flex size-6 shrink-0 items-center justify-center rounded-full border text-xs";
  if (state === "done")
    return (
      <span className={cn(base, "border-ok/40 bg-ok/10 text-ok")}>
        <Check className="size-3.5" aria-label="Done" />
      </span>
    );
  if (state === "failed")
    return (
      <span className={cn(base, "border-sev-critical/40 bg-sev-critical/10 text-sev-critical")}>
        <X className="size-3.5" aria-label="Failed" />
      </span>
    );
  if (state === "running")
    return (
      <span className={cn(base, "border-signal/40 text-signal")}>
        <LoaderCircle className="size-3.5 animate-spin" aria-label="Running" />
      </span>
    );
  return <span className={cn(base, "tnum text-muted-foreground")}>{index}</span>;
}

function Snapshot({ scan }: { scan: ScanDetail }) {
  const rows: [string, React.ReactNode][] = [
    ["Source", scan.repository.source_type === "github" ? "GitHub (public)" : isImage(scan) ? "Container image" : "ZIP upload"],
    ...(scan.repository.source_type === "github"
      ? ([
          ["Ref", scan.source_ref ?? "default branch"],
          ["Commit", <Mono key="c" value={scan.commit_sha} full />],
        ] as [string, React.ReactNode][])
      : []),
    ["Archive SHA-256", <Mono key="a" value={scan.archive_sha256} />],
    ["Archive size", bytes(scan.archive_bytes)],
    ...(isImage(scan)
      ? []
      : ([
          ["Files extracted", scan.file_count?.toLocaleString() ?? "—"],
          ["Extracted size", bytes(scan.extracted_bytes)],
        ] as [string, React.ReactNode][])),
    ["Started", dateTime(scan.started_at)],
    ["Duration", duration(scan.started_at, scan.finished_at)],
  ];
  return (
    <Panel>
      <dl className="divide-y text-sm">
        {rows.map(([k, v]) => (
          <div key={k} className="flex items-center justify-between gap-4 px-4 py-2">
            <dt className="text-muted-foreground">{k}</dt>
            <dd className="tnum min-w-0 truncate text-right">{v}</dd>
          </div>
        ))}
      </dl>
    </Panel>
  );
}

function ImageFacts({ scan }: { scan: ScanDetail }) {
  const image = scan.summary.containers?.image;
  if (!image)
    return (
      <Panel className="px-4 py-6 text-center text-sm text-muted-foreground">
        Available when the scan completes.
      </Panel>
    );
  const rows = [
    ["Name", image.tag ?? "not recorded"],
    ["System", image.system ?? "not recognised"],
    ["Platform", image.platform || "—"],
    ["Runs as", image.runs_as],
    ["Built", image.created ? dateTime(image.created) : "—"],
  ];
  return (
    <Panel>
      <dl className="divide-y text-sm">
        {rows.map(([k, v]) => (
          <div key={k} className="flex items-center justify-between gap-4 px-4 py-2">
            <dt className="text-muted-foreground">{k}</dt>
            <dd className="min-w-0 truncate text-right" title={v}>
              {v}
            </dd>
          </div>
        ))}
      </dl>
    </Panel>
  );
}

function Mono({ value, full }: { value: string | null; full?: boolean }) {
  if (!value) return <span>—</span>;
  return (
    <span className="font-mono text-xs" title={value}>
      {full ? shortSha(value, 40) : `${value.slice(0, 16)}…`}
    </span>
  );
}

const LANG_COLORS = ["bg-chart-1", "bg-chart-2", "bg-chart-3", "bg-chart-4", "bg-chart-5"];

function Languages({ scan }: { scan: ScanDetail }) {
  const langs = scan.summary.languages ?? [];
  if (!finished(scan.status)) {
    return (
      <Panel className="px-4 py-6 text-center text-sm text-muted-foreground">
        Available when the scan completes.
      </Panel>
    );
  }
  if (!langs.length) {
    return (
      <Panel className="px-4 py-6 text-center text-sm text-muted-foreground">
        No recognised source files.
      </Panel>
    );
  }
  const top = langs.slice(0, 5);
  const rest = langs.slice(5).reduce((sum, l) => sum + l.share, 0);
  return (
    <Panel className="space-y-4 p-4">
      <div className="flex h-2 overflow-hidden rounded-full bg-muted" role="img" aria-label="Language breakdown">
        {top.map((l, i) => (
          <div key={l.name} className={LANG_COLORS[i]} style={{ width: `${l.share * 100}%` }} />
        ))}
        {rest > 0 ? <div className="bg-unknown" style={{ width: `${rest * 100}%` }} /> : null}
      </div>
      <ul className="space-y-1.5 text-sm">
        {top.map((l, i) => (
          <li key={l.name} className="flex items-center justify-between gap-3">
            <span className="flex items-center gap-2">
              <span className={cn("size-2 rounded-full", LANG_COLORS[i])} />
              {l.name}
            </span>
            <span className="tnum text-xs text-muted-foreground">
              {l.files.toLocaleString()} files · {(l.share * 100).toFixed(1)}%
            </span>
          </li>
        ))}
        {rest > 0 ? (
          <li className="flex items-center justify-between gap-3 text-muted-foreground">
            <span className="flex items-center gap-2">
              <span className="size-2 rounded-full bg-unknown" /> Other ({langs.length - 5})
            </span>
            <span className="tnum text-xs">{(rest * 100).toFixed(1)}%</span>
          </li>
        ) : null}
      </ul>
    </Panel>
  );
}

function Ecosystems({ scan }: { scan: ScanDetail }) {
  const registry = useEcosystems();
  const ecosystems = scan.summary.ecosystems ?? [];
  return (
    <Section
      title="Ecosystems"
      description="Ecosystems marked “Analysed” have their lockfiles (pinned requirements files for Python, go.mod for Go) checked for known advisories; the rest are detected only."
    >
      <Panel>
        {ecosystems.length === 0 ? (
          <p className="px-4 py-6 text-center text-sm text-muted-foreground">
            No dependency manifests found in this snapshot.
          </p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="pl-4">Ecosystem</TableHead>
                <TableHead>Tools</TableHead>
                <TableHead className="text-right">Manifests</TableHead>
                <TableHead className="text-right">Lockfiles</TableHead>
                <TableHead className="pr-4 text-right">Analysis</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {ecosystems.map((e) => {
                const supported = registry.data?.find((r) => r.id === e.ecosystem)?.analysis_supported;
                return (
                  <TableRow key={e.ecosystem}>
                    <TableCell className="pl-4 font-medium">
                      {ECOSYSTEM_LABELS[e.ecosystem] ?? e.ecosystem}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {e.tools.join(", ")}
                    </TableCell>
                    <TableCell className="tnum text-right">
                      {e.ecosystem === "container" ? e.containers : e.manifests}
                    </TableCell>
                    <TableCell className="tnum text-right">
                      {e.ecosystem === "container" ? "—" : e.lockfiles}
                    </TableCell>
                    <TableCell className="pr-4 text-right text-xs">
                      {supported ? (
                        <span className="text-ok">Analysed</span>
                      ) : (
                        <span className="text-muted-foreground">Not yet supported</span>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </Panel>
    </Section>
  );
}

function Warnings({ scan }: { scan: ScanDetail }) {
  const unlocked = scan.summary.manifests_without_lockfile ?? [];
  const skippedEvent = scan.events.find((e) => e.level === "warn" && e.stage === "extract");
  const items: { title: string; body: React.ReactNode }[] = [];
  if (unlocked.length) {
    items.push({
      title: `${unlocked.length} manifest${unlocked.length === 1 ? "" : "s"} without a lockfile or exact versions`,
      body: (
        <>
          Without these the installed versions can’t be determined, so these were not checked
          for vulnerabilities (SupplyGuard does not guess versions from ranges):{" "}
          <span className="font-mono text-xs">{unlocked.slice(0, 6).join(", ")}</span>
          {unlocked.length > 6 ? ` and ${unlocked.length - 6} more` : ""}.
        </>
      ),
    });
  }
  if (skippedEvent) items.push({ title: skippedEvent.message, body: "Symlinks and special files are never extracted, so their targets aren’t scanned." });
  if (scan.summary.manifests_truncated)
    items.push({ title: "Manifest list truncated", body: "This snapshot has more manifest files than the per-scan limit; only the first 5,000 are recorded." });
  if (!items.length) return null;

  return (
    <Section title="Notes">
      <Panel className="divide-y">
        {items.map((w) => (
          <div key={w.title} className="flex gap-3 px-4 py-3">
            <TriangleAlert className="mt-0.5 size-4 shrink-0 text-sev-medium" aria-hidden />
            <div className="space-y-0.5 text-sm">
              <p className="font-medium">{w.title}</p>
              <p className="text-muted-foreground">{w.body}</p>
            </div>
          </div>
        ))}
      </Panel>
    </Section>
  );
}

function Manifests({ scan }: { scan: ScanDetail }) {
  const [filter, setFilter] = useState<string>("all");
  const ecosystems = useMemo(
    () => Array.from(new Set(scan.manifests.map((m) => m.ecosystem))).sort(),
    [scan.manifests],
  );
  const rows = scan.manifests.filter((m) => filter === "all" || m.ecosystem === filter);

  return (
    <Section
      title={`Detected files (${scan.manifests.length})`}
      actions={
        ecosystems.length > 1 ? (
          <div className="flex flex-wrap gap-1" role="group" aria-label="Filter by ecosystem">
            {["all", ...ecosystems].map((e) => (
              <button
                key={e}
                onClick={() => setFilter(e)}
                aria-pressed={filter === e}
                className={cn(
                  "rounded-md border px-2 py-0.5 text-xs transition-colors",
                  filter === e
                    ? "border-signal/40 bg-signal/10 text-foreground"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                {e === "all" ? "All" : (ECOSYSTEM_LABELS[e] ?? e)}
              </button>
            ))}
          </div>
        ) : null
      }
    >
      <Panel className="max-h-[420px] overflow-auto">
        {rows.length === 0 ? (
          <p className="px-4 py-6 text-center text-sm text-muted-foreground">No files.</p>
        ) : (
          <Table>
            <TableHeader className="sticky top-0 bg-surface">
              <TableRow className="hover:bg-transparent">
                <TableHead className="pl-4">Path</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Tool</TableHead>
                <TableHead className="pr-4 text-right">Size</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((m) => (
                <TableRow key={m.path}>
                  <TableCell className="max-w-[420px] truncate pl-4 font-mono text-xs" title={m.path}>
                    {m.path}
                  </TableCell>
                  <TableCell className="text-xs capitalize text-muted-foreground">{m.kind}</TableCell>
                  <TableCell className="font-mono text-xs text-muted-foreground">{m.tool}</TableCell>
                  <TableCell className="tnum pr-4 text-right text-xs text-muted-foreground">
                    {bytes(m.size_bytes)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Panel>
    </Section>
  );
}

function EventLog({ events }: { events: ScanEvent[] }) {
  return (
    <Panel className="divide-y font-mono text-xs">
      {events.map((e) => (
        <div key={e.id} className="flex gap-4 px-4 py-2">
          <time className="tnum shrink-0 text-subtle" dateTime={e.created_at}>
            {new Date(e.created_at).toLocaleTimeString("en", { hour12: false })}
          </time>
          <span className="w-24 shrink-0 truncate text-muted-foreground">{e.stage}</span>
          <span
            className={cn(
              "min-w-0 break-words",
              e.level === "error" && "text-sev-critical",
              e.level === "warn" && "text-sev-medium",
            )}
          >
            {e.message}
          </span>
        </div>
      ))}
    </Panel>
  );
}

function PartialNotice({ scan }: { scan: ScanDetail }) {
  const vulns = scan.summary.vulnerabilities;
  const deps = scan.summary.dependencies;
  const reasons: string[] = [];
  if (vulns?.status === "unavailable")
    reasons.push("The vulnerability database (OSV.dev) could not be reached, so no packages were checked.");
  if (vulns?.status === "incomplete")
    reasons.push("Some matching advisories could not be retrieved.");
  if (deps && !deps.complete)
    reasons.push("One or more lockfiles could not be parsed; their packages were not checked.");
  const packages = scan.summary.packages;
  if (packages && packages.status !== "complete")
    reasons.push("A package registry did not answer for every package, so some were not checked for signs of malice.");
  const skipped = Object.entries(deps?.not_checked ?? {});
  if (skipped.length)
    reasons.push(
      `Some packages have a type, release or version that is not supported and were not checked: ${skipped.map(([t, n]) => `${n} ${t}`).join(", ")}.`,
    );
  if (scan.summary.containers?.status === "incomplete")
    reasons.push(
      `Some container files could not be read: ${scan.summary.containers.unreadable?.slice(0, 5).join(", ")}.`,
    );
  const secrets = scan.summary.secrets;
  const sbom = scan.summary.sbom;
  if (secrets?.status === "failed" || secrets?.status === "unavailable")
    reasons.push("The secret scanner did not produce results, so secrets were not checked.");
  if (secrets?.status === "incomplete")
    reasons.push("There were more possible secrets than the per-scan limit; only some are listed.");
  const code = scan.summary.code;
  if (code?.status === "failed" || code?.status === "unavailable")
    reasons.push("The code scanner did not produce results, so source code was not checked.");
  if (code?.status === "incomplete")
    reasons.push("Some source files could not be analysed, or there were too many matches to list.");
  if (sbom?.status === "failed" || sbom?.status === "unavailable")
    reasons.push("The SBOM could not be generated.");
  if (sbom?.status === "incomplete")
    reasons.push("The SBOM has more components than can be listed here; the exported files are complete.");
  return (
    <Panel className="flex gap-3 border-sev-medium/30 px-4 py-3">
      <TriangleAlert className="mt-0.5 size-4 shrink-0 text-sev-medium" aria-hidden />
      <div className="space-y-1 text-sm">
        <p className="font-medium">Partial results — absence of findings does not mean absence of risk</p>
        {reasons.map((r) => (
          <p key={r} className="text-muted-foreground">
            {r}
          </p>
        ))}
        {skipped.length ? null : (
          <p className="text-muted-foreground">Rescan the repository to try again.</p>
        )}
      </div>
    </Panel>
  );
}

function Analysis({ scan }: { scan: ScanDetail }) {
  const deps = scan.summary.dependencies;
  const vulns = scan.summary.vulnerabilities;
  if (!deps) return null; // scans from before dependency analysis existed
  const image = isImage(scan);
  const unchecked = Object.values(deps.not_checked ?? {}).reduce((sum, n) => sum + n, 0);
  const stats: [string, React.ReactNode][] = [
    ["Packages", deps.total.toLocaleString()],
    ...(image
      ? ([["Not checked", unchecked.toLocaleString()]] as [string, React.ReactNode][])
      : ([
          ["Direct", deps.direct.toLocaleString()],
          ["Transitive", deps.transitive.toLocaleString()],
          ["Dev only", deps.dev_only.toLocaleString()],
        ] as [string, React.ReactNode][])),
    [
      "Vulnerable",
      vulns?.status === "unavailable" ? (
        <span className="text-unknown">Unknown</span>
      ) : (
        (vulns?.vulnerable_packages ?? 0).toLocaleString()
      ),
    ],
    [
      "Malicious",
      vulns?.status === "unavailable" ? (
        <span className="text-unknown">Unknown</span>
      ) : (
        <span className={cn((vulns?.malicious ?? 0) > 0 && "text-sev-critical")}>
          {(vulns?.malicious ?? 0).toLocaleString()}
        </span>
      ),
    ],
  ];
  return (
    <Section
      title={image ? "Packages in the image" : "Dependency risk"}
      description={
        <>
          {coverageText(vulns?.status, vulns?.findings)}
          {vulns?.checked_at ? ` · checked ${dateTime(vulns.checked_at)} against ${vulns.source}` : ""}
          . A listed advisory means the package version is present, not that its vulnerable code is
          reachable{image ? "" : " from this project"}.
          {image
            ? " Distribution packages are listed by source package, which can stand for several installed ones."
            : ""}
        </>
      }
      actions={vulns?.by_severity ? <SeverityCounts counts={vulns.by_severity} /> : null}
    >
      <div
        className={cn(
          "grid grid-cols-2 gap-px overflow-hidden rounded-lg border bg-border",
          image ? "md:grid-cols-4" : "md:grid-cols-6",
        )}>
        {stats.map(([k, v]) => (
          <div key={k} className="bg-surface px-4 py-3">
            <p className="text-xs text-muted-foreground">{k}</p>
            <p className="tnum mt-1 text-lg font-semibold">{v}</p>
          </div>
        ))}
      </div>
      {image ? null : <Lockfiles scan={scan} />}
      <Notices scan={scan} />
      <Tabs defaultValue="findings">
        <TabsList>
          <TabsTrigger value="findings">Findings</TabsTrigger>
          {image ? null : <TabsTrigger value="graph">Attack graph</TabsTrigger>}
          <TabsTrigger value="dependencies">{image ? "Packages" : "Dependencies"}</TabsTrigger>
        </TabsList>
        <TabsContent value="graph">
          <AttackGraphView scanId={scan.id} />
        </TabsContent>
        <TabsContent value="findings">
          <ScanFindings scan={scan} />
        </TabsContent>
        <TabsContent value="dependencies">
          <ScanDependencies scan={scan} />
        </TabsContent>
      </Tabs>
    </Section>
  );
}

const LOCK_STATUS: Record<string, string> = {
  parsed: "text-ok",
  error: "text-sev-critical",
  unsupported: "text-sev-medium",
  ignored: "text-muted-foreground",
};

/** RustSec notices such as "unmaintained": worth knowing, but not vulnerabilities. */
function Notices({ scan }: { scan: ScanDetail }) {
  const notices = scan.summary.vulnerabilities?.notices ?? [];
  if (!notices.length) return null;
  return (
    <details className="rounded-lg border bg-surface px-4 py-3 text-sm">
      <summary className="cursor-pointer">
        {notices.length} {notices.length === 1 ? "notice" : "notices"}
        <span className="text-muted-foreground"> · not vulnerabilities, not part of the score</span>
      </summary>
      <ul className="mt-2 space-y-1 text-xs">
        {notices.map((n) => (
          <li key={`${n.id}-${n.version}`} className="flex flex-wrap gap-x-3">
            <span className="font-mono">
              {n.package}@{n.version}
            </span>
            <span>{n.kind}</span>
            <span className="min-w-0 text-muted-foreground">
              {n.summary} ({n.id})
            </span>
          </li>
        ))}
      </ul>
    </details>
  );
}

function Lockfiles({ scan }: { scan: ScanDetail }) {
  const lockfiles = scan.summary.dependencies?.lockfiles ?? [];
  if (!lockfiles.length) {
    return (
      <Panel className="px-4 py-3 text-sm text-muted-foreground">
        No supported lockfile or pinned requirements file found, so no dependencies were analysed.
      </Panel>
    );
  }
  return (
    <Panel className="divide-y">
      {lockfiles.map((l) => (
        <div key={l.path} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-2 text-sm">
          <span className="min-w-0 truncate font-mono text-xs" title={l.path}>
            {l.path}
          </span>
          <span className="flex items-center gap-3 text-xs">
            {l.status === "parsed" ? (
              <span className="tnum text-muted-foreground">
                {l.packages?.toLocaleString()} packages
                {l.unresolved ? ` · ${l.unresolved} missing from lockfile` : ""}
                {l.unpinned ? ` · ${l.unpinned} without an exact version, not checked` : ""}
                {l.message ? " · some modules not listed, not checked" : ""}
              </span>
            ) : (
              <span className="text-muted-foreground">{l.message}</span>
            )}
            <span className={cn("capitalize", LOCK_STATUS[l.status])}>{l.status}</span>
          </span>
        </div>
      ))}
    </Panel>
  );
}

function ScanFindings({ scan }: { scan: ScanDetail }) {
  const orgId = useOrgId();
  const [filters, setFilters] = useState(DEFAULT_FILTERS);
  const deferred = useDeferredValue(filters);
  const findings = useScanFindings(orgId, scan.id, qs(filterParams(deferred)));
  const unavailable = scan.summary.vulnerabilities?.status === "unavailable";
  return (
    <div className="space-y-3 pt-2">
      <FindingFilterBar value={filters} onChange={setFilters} />
      <Panel>
        {findings.isError ? (
          <p className="px-4 py-6 text-sm text-sev-critical">{errorMessage(findings.error)}</p>
        ) : (
          <FindingsTable
            image={isImage(scan)}
            items={findings.data?.items}
            loading={findings.isFetching}
            empty={
              unavailable
                ? "No vulnerability data: the advisory source was unreachable during this scan."
                : filters.severity.length || filters.q || !filters.includeDev
                  ? "No findings match these filters."
                  : "No known advisories matched the packages in this scan."
            }
          />
        )}
        <Pager
          page={filters.page}
          total={findings.data?.total ?? 0}
          onPage={(page) => setFilters({ ...filters, page })}
        />
      </Panel>
    </div>
  );
}

function ScanDependencies({ scan }: { scan: ScanDetail }) {
  const orgId = useOrgId();
  const [q, setQ] = useState("");
  const [scope, setScope] = useState<"all" | "direct" | "vulnerable" | "dev">("all");
  const [page, setPage] = useState(0);
  const deferredQ = useDeferredValue(q);
  const query = qs({
    q: deferredQ.trim() || undefined,
    direct: scope === "direct" ? true : undefined,
    vulnerable: scope === "vulnerable" ? true : undefined,
    dev_only: scope === "dev" ? true : undefined,
    limit: PAGE_SIZE,
    offset: page * PAGE_SIZE,
  });
  const deps = useScanDependencies(orgId, scan.id, query);
  return (
    <div className="space-y-3 pt-2">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setPage(0);
          }}
          placeholder="Filter packages"
          aria-label="Filter packages"
          maxLength={100}
          className="h-8 w-56 text-sm"
        />
        <div className="flex gap-1" role="group" aria-label="Scope">
          {(isImage(scan) ? (["all", "vulnerable"] as const) : (["all", "direct", "vulnerable", "dev"] as const)).map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => {
                setScope(s);
                setPage(0);
              }}
              aria-pressed={scope === s}
              className={cn(
                "rounded-md border px-2 py-1 text-xs capitalize transition-colors",
                scope === s
                  ? "border-signal/40 bg-signal/10 text-foreground"
                  : "text-muted-foreground hover:text-foreground",
              )}
            >
              {s === "dev" ? "Dev only" : s}
            </button>
          ))}
        </div>
      </div>
      <Panel className={cn(deps.isFetching && "opacity-70")}>
        {deps.isError ? (
          <p className="px-4 py-6 text-sm text-sev-critical">{errorMessage(deps.error)}</p>
        ) : !deps.data ? (
          <div className="px-4 py-3">
            <Skeleton className="h-4 w-1/2" />
          </div>
        ) : deps.data.items.length === 0 ? (
          <p className="px-4 py-8 text-center text-sm text-muted-foreground">No packages match.</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="pl-4">Package</TableHead>
                <TableHead>{isImage(scan) ? "Source" : "Relation"}</TableHead>
                <TableHead className="text-right">Depth</TableHead>
                <TableHead>License</TableHead>
                <TableHead className="pr-4 text-right">Advisories</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {deps.data.items.map((d) => (
                <TableRow key={d.id}>
                  <TableCell className="max-w-[360px] truncate pl-4 font-mono text-xs" title={d.purl ?? d.name}>
                    {d.name}
                    <span className="text-muted-foreground">@{d.version}</span>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    {isImage(scan) ? (ECOSYSTEM_LABELS[d.ecosystem] ?? d.ecosystem) : d.is_local ? "Local / non-registry" : d.is_direct ? "Direct" : "Transitive"}
                    {d.dev_only ? " · dev" : ""}
                    {d.optional ? " · optional" : ""}
                  </TableCell>
                  <TableCell className="tnum text-right text-xs text-muted-foreground">
                    {d.depth ?? "—"}
                  </TableCell>
                  <TableCell className="max-w-[140px] truncate text-xs text-muted-foreground">
                    {d.license ?? "—"}
                  </TableCell>
                  <TableCell className="pr-4 text-right">
                    {d.is_local ? (
                      <span className="text-xs text-muted-foreground" title="Not published to the registry, so not looked up">
                        Not checked
                      </span>
                    ) : d.max_severity ? (
                      <span className="inline-flex items-center gap-2">
                        <span className="tnum text-xs">{d.finding_count}</span>
                        <SeverityBadge severity={d.max_severity} />
                      </span>
                    ) : (
                      <span className="text-xs text-muted-foreground">—</span>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
        <Pager page={page} total={deps.data?.total ?? 0} onPage={setPage} />
      </Panel>
    </div>
  );
}
