"use client";

import { ArrowRight, ExternalLink, FileSearch, Info, Skull } from "lucide-react";
import Link from "next/link";

import { EmptyState, ErrorState, PageHeader, Panel, Section } from "@/components/page";
import { SeverityBadge } from "@/components/severity";
import { Skeleton } from "@/components/ui/skeleton";
import { ApiError, errorMessage } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useEcosystems, useFinding, useOrgId } from "@/lib/queries";
import type { FindingDetail } from "@/lib/types";

const SEVERITY_SOURCE: Record<string, string> = {
  "advisory-database": "the advisory database’s own rating",
  "cvss-v3": "the CVSS v3 base score",
  ubuntu: "Ubuntu’s own rating",
  "malicious-package": "listed as a malicious package",
};

const RANGE_CHECK: Record<string, string> = {
  confirmed: "Confirmed: the installed version is inside the advisory’s affected range.",
  not_confirmed:
    "OSV.dev matched this version, but SupplyGuard’s own range check did not. Treat with care and verify manually.",
  not_evaluable: "The affected range could not be evaluated locally; the match comes from OSV.dev.",
};

export function FindingView({ findingId }: { findingId: string }) {
  const orgId = useOrgId();
  const finding = useFinding(orgId, findingId);

  if (finding.error instanceof ApiError && finding.error.status === 404) {
    return (
      <EmptyState
        icon={FileSearch}
        title="Finding not found"
        description="It may belong to a deleted scan, or to another workspace."
      />
    );
  }
  if (finding.isError) {
    return <ErrorState message={errorMessage(finding.error)} onRetry={() => finding.refetch()} />;
  }
  if (!finding.data) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-7 w-96" />
        <Skeleton className="h-40 w-full" />
      </div>
    );
  }
  const f = finding.data;
  const malicious = f.kind === "malicious";

  return (
    <div className="space-y-8">
      <PageHeader
        eyebrow={
          <span className="flex items-center gap-1.5">
            <Link href="/findings" className="hover:text-foreground">
              Findings
            </Link>
            {f.repository ? (
              <>
                <span>/</span>
                <Link href={`/repositories/${f.repository.id}`} className="hover:text-foreground">
                  {f.repository.name}
                </Link>
              </>
            ) : null}
            <span>/</span>
            <Link href={`/scans/${f.scan_id}`} className="font-mono hover:text-foreground">
              scan {f.scan_id.slice(0, 8)}
            </Link>
          </span>
        }
        title={
          <span className="flex items-center gap-3">
            <SeverityBadge severity={f.severity} malicious={malicious} className="text-xs" />
            <span className="truncate">{f.advisory.summary ?? f.advisory.id}</span>
          </span>
        }
        description={
          <span className="font-mono text-xs">
            {f.package.name}@{f.package.version} · {[f.advisory.id, ...f.advisory.aliases].join(" · ")}
          </span>
        }
      />

      {malicious ? (
        <Panel className="flex gap-3 border-sev-critical/40 px-4 py-3">
          <Skull className="mt-0.5 size-4 shrink-0 text-sev-critical" aria-hidden />
          <p className="text-sm">
            This package version is listed in the OpenSSF malicious-packages database. Malicious
            packages typically run code at install time, so any machine that installed it should
            be treated as potentially compromised.
          </p>
        </Panel>
      ) : null}

      <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_340px]">
        <div className="space-y-8">
          <Remediation f={f} />
          <Paths f={f} />
          <Advisory f={f} />
        </div>
        <Facts f={f} />
      </div>
    </div>
  );
}

function Remediation({ f }: { f: FindingDetail }) {
  const r = f.remediation;
  const ecosystem = useEcosystems().data?.find((e) => e.id === f.package.ecosystem);
  // Gradle lockfiles and packages.config do not say what needs what, so no simulation.
  const files = f.evidence.lockfiles;
  const flat =
    (f.package.ecosystem === "maven" && !files.some((path) => path.endsWith("pom.xml"))) ||
    (f.package.ecosystem === "nuget" && files.every((path) => path.endsWith("packages.config")));
  const canSimulate = ecosystem?.simulation_supported && !f.evidence.installed && !flat;
  return (
    <Section
      title="Remediation"
      description="Suggested by fixed rules from the advisory data. Nothing is changed automatically."
      actions={
        <span className="flex shrink-0 gap-4 text-xs">
          <Link
            href={`/scans/${f.scan_id}/analyst?finding=${f.id}`}
            className="text-signal hover:underline"
          >
            Ask the AI analyst
          </Link>
          {canSimulate ? (
            <Link
              href={`/scans/${f.scan_id}/what-if?package=${f.dependency_id}`}
              className="text-signal hover:underline"
            >
              Simulate a fix
            </Link>
          ) : null}
        </span>
      }
    >
      <Panel className="space-y-3 p-4">
        <p className="text-sm font-medium">{r.summary}</p>
        <ol className="list-decimal space-y-1.5 pl-5 text-sm text-muted-foreground">
          {r.steps.map((s) => (
            <li key={s} className="break-words">
              {s}
            </li>
          ))}
        </ol>
        {r.notes.map((n) => (
          <p key={n} className="flex gap-2 border-t pt-3 text-xs text-muted-foreground">
            <Info className="mt-px size-3.5 shrink-0" aria-hidden />
            {n}
          </p>
        ))}
      </Panel>
    </Section>
  );
}

function Paths({ f }: { f: FindingDetail }) {
  const paths = f.evidence.paths.length ? f.evidence.paths : [f.example_path];
  if (f.evidence.installed) {
    return (
      <Section title="Where it is" description="Packages in the image that this advisory applies to.">
        <Panel className="space-y-2 px-4 py-3 font-mono text-xs">
          <p>{f.evidence.installed.join(", ")}</p>
          {f.evidence.locations?.map((l) => (
            <p key={l} className="break-all text-muted-foreground">
              {l}
            </p>
          ))}
        </Panel>
      </Section>
    );
  }
  return (
    <Section
      title="How it gets in"
      description={
        f.evidence.paths_truncated
          ? `At least ${f.path_count.toLocaleString()} dependency paths (search stopped at its limit). Showing ${paths.length}.`
          : `${f.path_count.toLocaleString()} dependency path${f.path_count === 1 ? "" : "s"} from a project root. Showing ${paths.length}.`
      }
    >
      <Panel className="max-h-[360px] divide-y overflow-auto">
        {paths.map((path) => (
          <div key={path.join(">")} className="flex flex-wrap items-center gap-1.5 px-4 py-2.5 font-mono text-xs">
            {path.map((step, i) => (
              <span key={`${step}-${i}`} className="flex items-center gap-1.5">
                {i > 0 ? <ArrowRight className="size-3 text-subtle" aria-hidden /> : null}
                <span className={i === path.length - 1 ? "text-foreground" : "text-muted-foreground"}>
                  {step}
                </span>
              </span>
            ))}
          </div>
        ))}
      </Panel>
    </Section>
  );
}

function Advisory({ f }: { f: FindingDetail }) {
  const a = f.advisory;
  return (
    <Section title="Advisory" description={`Published text from ${a.source === "osv" ? "OSV.dev" : a.source}, shown as plain text.`}>
      <Panel className="space-y-4 p-4">
        {a.details ? (
          // Advisory text is third-party input: rendered as text, never as HTML/Markdown.
          <p className="max-h-[420px] overflow-auto text-sm leading-relaxed whitespace-pre-wrap text-muted-foreground">
            {a.details}
          </p>
        ) : (
          <p className="text-sm text-muted-foreground">No details published.</p>
        )}
        {a.references.length ? (
          <div className="space-y-1.5 border-t pt-3">
            <p className="text-xs font-medium">References</p>
            <ul className="space-y-1">
              {a.references.slice(0, 20).map((r) => (
                <li key={r.url} className="min-w-0">
                  <a
                    href={r.url}
                    target="_blank"
                    rel="noopener noreferrer nofollow"
                    className="inline-flex max-w-full items-center gap-1.5 text-xs text-signal hover:underline"
                  >
                    <ExternalLink className="size-3 shrink-0" aria-hidden />
                    <span className="truncate">{r.url}</span>
                  </a>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </Panel>
    </Section>
  );
}

function Facts({ f }: { f: FindingDetail }) {
  const a = f.advisory;
  const rows: [string, React.ReactNode][] = [
    ["Package", <span key="p" className="font-mono text-xs">{f.package.name}</span>],
    ["Installed", <span key="v" className="font-mono text-xs">{f.package.version}</span>],
    [
      "Fixed in",
      f.fixed_versions.length ? (
        <span key="fx" className="font-mono text-xs">{f.fixed_versions.join(", ")}</span>
      ) : (
        "No fix published"
      ),
    ],
    ["Relation", f.evidence.installed ? "In a container image" : f.package.is_direct ? "Direct dependency" : f.example_path.length > 2 ? `Transitive (depth ${f.evidence.depth ?? "?"})` : "Not direct; parent not recorded in the lockfile"],
...(f.evidence.installed ? [] : ([["Scope", f.package.dev_only ? "Development only" : "Production"]] as [string, React.ReactNode][])),
    ["Severity basis", a.severity_source ? SEVERITY_SOURCE[a.severity_source] ?? a.severity_source : "Not rated"],
    ["CVSS score", a.cvss_score != null ? a.cvss_score.toFixed(1) : "—"],
    ["CWE", a.cwe_ids.length ? a.cwe_ids.join(", ") : "—"],
    ...(f.evidence.also_reported_as?.length
      ? ([["Also published as", f.evidence.also_reported_as.join(", ")]] as [string, React.ReactNode][])
      : []),
    ["Published", dateTime(a.published)],
    ["Modified", dateTime(a.modified)],
...(f.evidence.installed ? [] : ([["Lockfiles", <span key="l" className="font-mono text-xs">{f.evidence.lockfiles.join(", ")}</span>]] as [string, React.ReactNode][])),
  ];
  return (
    <div className="space-y-4">
      <Panel>
        <dl className="divide-y text-sm">
          {rows.map(([k, v]) => (
            <div key={k} className="flex items-start justify-between gap-4 px-4 py-2">
              <dt className="shrink-0 text-muted-foreground">{k}</dt>
              <dd className="tnum min-w-0 text-right break-words">{v}</dd>
            </div>
          ))}
        </dl>
      </Panel>
      {a.cvss_vector ? (
        <p className="font-mono text-[11px] break-all text-subtle">{a.cvss_vector}</p>
      ) : null}
      {f.affected_ranges.length ? (
        <div className="space-y-1">
          <p className="text-xs text-muted-foreground">Affected range</p>
          {f.affected_ranges.map((r) => (
            <p key={r} className="font-mono text-xs">
              {r}
            </p>
          ))}
        </div>
      ) : null}
      <p className="text-xs leading-relaxed text-muted-foreground">{RANGE_CHECK[f.evidence.range_check]}</p>
    </div>
  );
}
