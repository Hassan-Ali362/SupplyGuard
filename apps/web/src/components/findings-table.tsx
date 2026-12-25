"use client";

import { ChevronLeft, ChevronRight, Search } from "lucide-react";
import Link from "next/link";

import { SeverityBadge, severityLabel } from "@/components/severity";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { SEVERITIES, type Finding, type Severity } from "@/lib/types";
import { cn } from "@/lib/utils";

export const PAGE_SIZE = 50;

export interface FindingFilters {
  severity: Severity[];
  q: string;
  includeDev: boolean;
  page: number;
}

export const DEFAULT_FILTERS: FindingFilters = { severity: [], q: "", includeDev: true, page: 0 };

export function filterParams(f: FindingFilters) {
  return {
    severity: f.severity,
    q: f.q.trim() || undefined,
    include_dev: f.includeDev ? undefined : false,
    limit: PAGE_SIZE,
    offset: f.page * PAGE_SIZE,
  };
}

export function FindingFilterBar({
  value,
  onChange,
}: {
  value: FindingFilters;
  onChange: (next: FindingFilters) => void;
}) {
  const toggle = (s: Severity) =>
    onChange({
      ...value,
      page: 0,
      severity: value.severity.includes(s)
        ? value.severity.filter((x) => x !== s)
        : [...value.severity, s],
    });
  return (
    <div className="flex flex-wrap items-center gap-2">
      <div className="relative">
        <Search
          className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
          aria-hidden
        />
        <Input
          value={value.q}
          onChange={(e) => onChange({ ...value, q: e.target.value, page: 0 })}
          placeholder="Package, advisory or CVE"
          aria-label="Search findings"
          maxLength={100}
          className="h-8 w-56 pl-8 text-sm"
        />
      </div>
      <div className="flex flex-wrap gap-1" role="group" aria-label="Filter by severity">
        {SEVERITIES.map((s) => (
          <button
            key={s}
            type="button"
            onClick={() => toggle(s)}
            aria-pressed={value.severity.includes(s)}
            className={cn(
              "rounded-md border px-2 py-1 text-xs transition-colors",
              value.severity.includes(s)
                ? "border-signal/40 bg-signal/10 text-foreground"
                : "text-muted-foreground hover:text-foreground",
            )}
          >
            {severityLabel(s)}
          </button>
        ))}
      </div>
      <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
        <input
          type="checkbox"
          checked={value.includeDev}
          onChange={(e) => onChange({ ...value, includeDev: e.target.checked, page: 0 })}
          className="accent-[var(--signal)]"
        />
        Include dev-only
      </label>
    </div>
  );
}

export function FindingsTable({
  items,
  loading,
  showRepository,
  image,
  empty,
}: {
  items: Finding[] | undefined;
  loading: boolean;
  showRepository?: boolean;
  image?: boolean;
  empty: React.ReactNode;
}) {
  if (loading && !items) {
    return (
      <div className="divide-y">
        {Array.from({ length: 4 }, (_, i) => (
          <div key={i} className="px-4 py-3">
            <Skeleton className="h-4 w-2/3" />
          </div>
        ))}
      </div>
    );
  }
  if (!items?.length) return <div className="px-4 py-8 text-center text-sm text-muted-foreground">{empty}</div>;
  return (
    <ul className={cn("divide-y", loading && "opacity-60")}>
      {items.map((f) => (
        <li key={f.id}>
          <Link
            href={`/findings/${f.id}`}
            className="grid gap-x-4 gap-y-1 px-4 py-3 transition-colors hover:bg-surface-raised md:grid-cols-[88px_minmax(0,1.1fr)_minmax(0,1.4fr)_140px]"
          >
            <div className="pt-0.5">
              <SeverityBadge severity={f.severity} malicious={f.kind === "malicious"} />
            </div>
            <div className="min-w-0">
              <p className="truncate font-mono text-[13px]">
                {f.package.name}
                <span className="text-muted-foreground">@{f.package.version}</span>
              </p>
              <p className="truncate text-xs text-muted-foreground">
                {showRepository && f.repository ? `${f.repository.name} · ` : ""}
                {image || f.repository?.source_type === "image"
                  ? "In a container image"
                  : f.package.is_direct
                  ? "Direct"
                  : f.example_path.length > 2
                    ? `Transitive via ${f.example_path.at(-2)}`
                    : "Not a direct dependency; the lockfile doesn’t say what needs it"}
                {f.package.dev_only ? " · dev only" : ""}
                {f.path_count > 1 ? ` · ${f.path_count.toLocaleString()} paths` : ""}
              </p>
            </div>
            <div className="min-w-0">
              <p className="truncate text-sm">{f.advisory.summary ?? f.advisory.id}</p>
              <p className="truncate font-mono text-xs text-muted-foreground">
                {[f.advisory.id, ...f.advisory.aliases.slice(0, 2)].join(" · ")}
              </p>
            </div>
            <div className="text-xs md:text-right">
              {f.kind === "malicious" ? (
                <span className="text-sev-critical">Remove package</span>
              ) : f.fixed_versions.length ? (
                <span>
                  <span className="text-muted-foreground">Fixed in </span>
                  <span className="font-mono">{f.fixed_versions[0]}</span>
                </span>
              ) : (
                <span className="text-muted-foreground">No fix published</span>
              )}
            </div>
          </Link>
        </li>
      ))}
    </ul>
  );
}

export function Pager({
  page,
  total,
  onPage,
}: {
  page: number;
  total: number;
  onPage: (page: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  if (pages <= 1) return null;
  return (
    <div className="flex items-center justify-end gap-2 border-t px-4 py-2 text-xs text-muted-foreground">
      <span className="tnum">
        {page * PAGE_SIZE + 1}–{Math.min(total, (page + 1) * PAGE_SIZE)} of {total.toLocaleString()}
      </span>
      <button
        type="button"
        onClick={() => onPage(page - 1)}
        disabled={page === 0}
        className="rounded p-1 hover:text-foreground disabled:opacity-40"
        aria-label="Previous page"
      >
        <ChevronLeft className="size-4" />
      </button>
      <button
        type="button"
        onClick={() => onPage(page + 1)}
        disabled={page + 1 >= pages}
        className="rounded p-1 hover:text-foreground disabled:opacity-40"
        aria-label="Next page"
      >
        <ChevronRight className="size-4" />
      </button>
    </div>
  );
}
