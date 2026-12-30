"use client";

import { ArrowUpRight, FolderGit2, Plus } from "lucide-react";
import Link from "next/link";

import { EmptyState, ErrorState, PageHeader, Panel, Section } from "@/components/page";
import { ScanStatusBadge } from "@/components/scan-status";
import { RiskScore } from "@/components/risk";
import { SeverityDot } from "@/components/severity";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { errorMessage } from "@/lib/api";
import { ECOSYSTEM_LABELS, timeAgo } from "@/lib/format";
import { useEcosystems, useOrgId, useOverview } from "@/lib/queries";
import type { Overview } from "@/lib/types";

export default function OverviewPage() {
  const orgId = useOrgId();
  const overview = useOverview(orgId);
  const ecosystems = useEcosystems();
  const data = overview.data;

  const inProgress = (data?.scans_by_status.queued ?? 0) + (data?.scans_by_status.running ?? 0);
  const metrics = [
    { label: "Repositories", value: data?.repositories, href: "/repositories" },
    { label: "Scans run", value: data?.scans_total, href: "/repositories" },
    { label: "In progress", value: inProgress, href: "/repositories?status=active" },
    {
      label: "Failed scans",
      value: data?.scans_by_status.failed ?? 0,
      href: "/repositories?status=failed",
      tone: (data?.scans_by_status.failed ?? 0) > 0 ? "text-sev-critical" : undefined,
    },
  ];

  return (
    <div className="space-y-8">
      <PageHeader
        title="Overview"
        description="Repositories and scan activity in this workspace."
        actions={
          <Button asChild size="sm">
            <Link href="/repositories/new">
              <Plus aria-hidden /> Add repository
            </Link>
          </Button>
        }
      />

      {overview.isError ? (
        <ErrorState message={errorMessage(overview.error)} onRetry={() => overview.refetch()} />
      ) : null}

      <RiskSummary data={data} />

      <div className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border bg-border md:grid-cols-4">
        {metrics.map((m) => (
          <Link
            key={m.label}
            href={m.href}
            className="group bg-surface px-5 py-4 transition-colors hover:bg-surface-raised"
          >
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              {m.label}
              <ArrowUpRight
                className="size-3.5 opacity-0 transition-opacity group-hover:opacity-100"
                aria-hidden
              />
            </div>
            {data ? (
              <div className={`tnum mt-2 text-2xl font-semibold ${m.tone ?? ""}`}>{m.value}</div>
            ) : (
              <Skeleton className="mt-3 h-6 w-10" />
            )}
          </Link>
        ))}
      </div>

      {data && data.repositories === 0 ? (
        <Panel>
          <EmptyState
            icon={FolderGit2}
            title="No repositories yet"
            description="Upload a project as a ZIP archive or import a public GitHub repository to run the first scan."
            action={
              <Button asChild size="sm">
                <Link href="/repositories/new">Add repository</Link>
              </Button>
            }
          />
        </Panel>
      ) : (
        <div className="grid grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1fr)_320px]">
          <Section title="Recent scans">
            <Panel className="divide-y">
              {!data
                ? Array.from({ length: 3 }, (_, i) => (
                    <div key={i} className="px-4 py-3">
                      <Skeleton className="h-4 w-1/2" />
                    </div>
                  ))
                : data.recent_scans.map((s) => (
                    <Link
                      key={s.id}
                      href={`/scans/${s.id}`}
                      className="flex items-center justify-between gap-4 px-4 py-3 text-sm transition-colors hover:bg-surface-raised"
                    >
                      <span className="min-w-0 truncate font-medium">{s.repository_name}</span>
                      <span className="flex shrink-0 items-center gap-5">
                        <ScanStatusBadge status={s.status} />
                        <span className="w-24 text-right text-xs text-muted-foreground">
                          {timeAgo(s.created_at)}
                        </span>
                      </span>
                    </Link>
                  ))}
            </Panel>
          </Section>

          <div className="space-y-8">
          <Section title="Highest risk" description="Latest finished scan of each repository.">
            <Panel className="divide-y">
              {!data ? (
                <div className="px-4 py-3">
                  <Skeleton className="h-4 w-2/3" />
                </div>
              ) : data.risk.length === 0 ? (
                <p className="px-4 py-3 text-sm text-muted-foreground">No finished scans yet.</p>
              ) : (
                data.risk.slice(0, 6).map((r) => (
                  <Link
                    key={r.scan_id}
                    href={`/scans/${r.scan_id}`}
                    className="flex items-center justify-between gap-3 px-4 py-2.5 text-sm transition-colors hover:bg-surface-raised"
                  >
                    <span className="min-w-0 truncate">{r.repository_name}</span>
                    <RiskScore score={r.score} rating={r.rating} coverage={r.coverage} />
                  </Link>
                ))
              )}
            </Panel>
          </Section>
          <Section
            title="Ecosystem coverage"
            description="Detected in the latest scan of each repository."
          >
            <Panel className="divide-y">
              {!data || !ecosystems.data ? (
                <div className="px-4 py-3">
                  <Skeleton className="h-4 w-2/3" />
                </div>
              ) : data.ecosystems_detected.length === 0 ? (
                <p className="px-4 py-3 text-sm text-muted-foreground">
                  No manifests detected yet.
                </p>
              ) : (
                data.ecosystems_detected.map((id) => {
                  const eco = ecosystems.data.find((e) => e.id === id);
                  return (
                    <div key={id} className="flex items-center justify-between px-4 py-2.5 text-sm">
                      <span>{ECOSYSTEM_LABELS[id] ?? id}</span>
                      {eco?.analysis_supported ? (
                        <span className="text-xs text-ok">Analysed</span>
                      ) : (
                        <span className="text-xs text-muted-foreground">Detected only</span>
                      )}
                    </div>
                  );
                })
              )}
            </Panel>
            <p className="text-xs leading-relaxed text-subtle">
              Lockfiles of analysed ecosystems are checked against OSV.dev. Other ecosystems are
              detected and recorded, but not yet checked for vulnerabilities.
            </p>
          </Section>
          </div>
        </div>
      )}
    </div>
  );
}

function RiskSummary({ data }: { data: Overview | undefined }) {
  const f = data?.findings;
  const cells = [
    { label: "Critical", value: f?.by_severity.critical, sev: "critical" as const, href: "/findings" },
    { label: "High", value: f?.by_severity.high, sev: "high" as const, href: "/findings" },
    { label: "Vulnerable packages", value: f?.vulnerable_packages, href: "/findings" },
    {
      label: "Malicious packages",
      value: f?.malicious,
      href: "/findings",
      tone: (f?.malicious ?? 0) > 0 ? "text-sev-critical" : undefined,
    },
  ];
  return (
    <div className="space-y-2">
      <div className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border bg-border md:grid-cols-4">
        {cells.map((c) => (
          <Link
            key={c.label}
            href={c.href}
            className="group bg-surface px-5 py-4 transition-colors hover:bg-surface-raised"
          >
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              {c.sev ? <SeverityDot severity={c.sev} /> : null}
              {c.label}
            </div>
            {f ? (
              <div className={`tnum mt-2 text-2xl font-semibold ${c.tone ?? ""}`}>{c.value}</div>
            ) : (
              <Skeleton className="mt-3 h-6 w-10" />
            )}
          </Link>
        ))}
      </div>
      {f ? (
        <p className="text-xs text-subtle">
          From the latest finished scan of {f.scans_considered} repositor
          {f.scans_considered === 1 ? "y" : "ies"}
          {f.partial_scans
            ? `; ${f.partial_scans} had partial results, so these totals may be low`
            : ""}
          . Presence of a vulnerable package is not proof that it is exploitable.
        </p>
      ) : null}
    </div>
  );
}
