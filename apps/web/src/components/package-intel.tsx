"use client";

import { Skull } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

import { PAGE_SIZE, Pager } from "@/components/findings-table";
import { Panel, Section } from "@/components/page";
import { Message } from "@/components/scanner-results";
import { errorMessage } from "@/lib/api";
import { qs, useOrgId, useScanPackages } from "@/lib/queries";
import type { PackageAssessment, PackageLevel, ScanDetail } from "@/lib/types";
import { cn } from "@/lib/utils";

const LEVELS: Record<PackageLevel, { label: string; chip: string }> = {
  confirmed: {
    label: "Confirmed malicious",
    chip: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
  },
  strong: {
    label: "Strongly suspicious",
    chip: "border-sev-high/40 bg-sev-high/10 text-sev-high",
  },
  potential: {
    label: "Potentially suspicious",
    chip: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  },
  unknown: { label: "Unknown", chip: "border-unknown/40 bg-unknown/10 text-muted-foreground" },
  none: { label: "No known indicators", chip: "border-border text-muted-foreground" },
};
const ORDER = Object.keys(LEVELS) as PackageLevel[];
const TO_REVIEW: PackageLevel[] = ["confirmed", "strong", "potential"];

export function PackageIntelSection({ scan }: { scan: ScanDetail }) {
  const summary = scan.summary.packages!;
  const [chosen, setChosen] = useState<PackageLevel | null>(null);
  const [page, setPage] = useState(0);
  const packages = useScanPackages(
    useOrgId(),
    scan.id,
    qs({ level: chosen ? [chosen] : TO_REVIEW, limit: PAGE_SIZE, offset: page * PAGE_SIZE }),
  );
  const items = packages.data?.items;
  const listed = packages.data?.total ?? 0;
  const counted = chosen ? summary.levels[chosen] : 0;
  return (
    <Section
      title="Package trust"
      description="Signs that a package may be malicious, from registry metadata. Only a published advisory confirms it; everything else is a hint to look into, does not affect the risk score, and can be wrong. Code inside packages is not examined."
    >
      <div className="flex flex-wrap gap-1" role="group" aria-label="Filter by level">
        {ORDER.map((level) => (
          <button
            key={level}
            type="button"
            aria-pressed={chosen === level}
            onClick={() => {
              setChosen(chosen === level ? null : level);
              setPage(0);
            }}
            className={cn(
              "tnum rounded-md border px-2 py-0.5 text-xs transition-colors",
              chosen === level
                ? "border-signal/40 bg-signal/10 text-foreground"
                : "text-muted-foreground hover:text-foreground",
            )}
          >
            {LEVELS[level].label} {summary.levels[level].toLocaleString()}
          </button>
        ))}
      </div>
      <Panel>
        {packages.isError ? (
          <Message error>{errorMessage(packages.error)}</Message>
        ) : !items ? (
          <Message>Loading…</Message>
        ) : items.length === 0 ? (
          <Message>
            {chosen
              ? counted
                ? "These packages gave nothing to list one by one."
                : "No package is at this level."
              : summary.status === "unavailable"
                ? "The package registries could not be reached, so nothing is known."
                : "No package stood out."}
          </Message>
        ) : (
          <ul className={cn("divide-y", packages.isFetching && "opacity-60")}>
            {items.map((p) => (
              <Row key={p.dependency_id} scanId={scan.id} item={p} />
            ))}
          </ul>
        )}
        <Pager page={page} total={listed} onPage={setPage} />
        {chosen === "none" && items?.length ? (
          <p className="border-t px-4 py-2 text-xs text-muted-foreground">
            Only packages with something to note are listed, such as an install script.
          </p>
        ) : null}
        {summary.unknown_reasons.length ? (
          <p className="border-t px-4 py-2 text-xs text-muted-foreground">
            Unknown:{" "}
            {summary.unknown_reasons
              .map((r) => `${r.count.toLocaleString()} × ${r.reason.toLowerCase()}`)
              .join("; ")}
            .
          </p>
        ) : null}
      </Panel>
    </Section>
  );
}

function Row({ scanId, item }: { scanId: string; item: PackageAssessment }) {
  const level = LEVELS[item.level];
  return (
    <li className="space-y-1.5 px-4 py-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span
          className={cn(
            "inline-flex items-center gap-1 rounded border px-1.5 py-px text-[11px] font-medium",
            level.chip,
          )}
        >
          {item.level === "confirmed" ? <Skull className="size-3" aria-hidden /> : null}
          {level.label}
        </span>
        <span className="font-mono text-[13px]">
          {item.package.name}
          <span className="text-muted-foreground">@{item.package.version}</span>
        </span>
        <span className="text-xs text-muted-foreground">
          {item.package.is_direct ? "direct" : "transitive"}
          {item.package.dev_only ? " · dev only" : ""}
          {TO_REVIEW.includes(item.level) ? ` · ${item.confidence} confidence` : ""}
        </span>
        <Link
          href={`/scans/${scanId}/what-if?package=${item.dependency_id}`}
          className="ml-auto text-xs text-signal hover:underline"
        >
          What if I change it?
        </Link>
      </div>
      {item.note ? <p className="text-xs text-muted-foreground">{item.note}.</p> : null}
      <ul className="space-y-1">
        {item.signals.map((s) => (
          <li key={s.id} className="text-xs">
            <span className={s.points ? "text-foreground" : "text-muted-foreground"}>{s.title}.</span>{" "}
            <span className="break-words text-muted-foreground">
              {s.detail} ({s.source}
              {s.points ? `, ${s.points} point${s.points === 1 ? "" : "s"}` : ""})
            </span>
          </li>
        ))}
      </ul>
    </li>
  );
}
