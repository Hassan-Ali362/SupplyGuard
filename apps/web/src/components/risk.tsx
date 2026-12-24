"use client";

import { ChevronDown } from "lucide-react";
import { useState } from "react";

import { Panel } from "@/components/page";
import type { RiskAssessment, RiskRating } from "@/lib/types";
import { cn } from "@/lib/utils";

const RATING: Record<RiskRating, { label: string; text: string; bar: string }> = {
  none: { label: "No known risk", text: "text-ok", bar: "bg-ok" },
  low: { label: "Low", text: "text-sev-low", bar: "bg-sev-low" },
  moderate: { label: "Moderate", text: "text-sev-medium", bar: "bg-sev-medium" },
  high: { label: "High", text: "text-sev-high", bar: "bg-sev-high" },
  critical: { label: "Critical", text: "text-sev-critical", bar: "bg-sev-critical" },
  unknown: { label: "Unknown", text: "text-unknown", bar: "bg-unknown" },
};

const COVERAGE: Record<string, string> = {
  complete: "Every supported lockfile and requirements file was analysed against a reachable advisory source.",
  lower_bound:
    "Some dependencies could not be checked, so the true score may be higher. Treat it as a minimum.",
  unavailable: "The advisory source was unreachable, so no score could be computed.",
  not_enough_data: "No supported lockfile or pinned requirements file was analysed, so there is nothing to score yet.",
  not_run: "This scan predates risk scoring.",
};

export function RiskScore({
  score,
  rating,
  coverage,
  size = "sm",
}: {
  score: number | null;
  rating: RiskRating;
  coverage?: string;
  size?: "sm" | "lg";
}) {
  const t = RATING[rating];
  if (score === null) {
    return <span className={cn("text-xs", t.text)}>Unknown</span>;
  }
  return (
    <span className={cn("tnum inline-flex items-baseline gap-1.5", t.text)}>
      <span className={size === "lg" ? "text-4xl font-semibold" : "text-sm font-semibold"}>
        {coverage === "lower_bound" ? "≥" : ""}
        {score}
      </span>
      <span className={size === "lg" ? "text-sm" : "text-xs"}>{t.label}</span>
    </span>
  );
}

export function RiskPanel({ risk }: { risk: RiskAssessment | undefined }) {
  const [open, setOpen] = useState(false);
  if (!risk) {
    return (
      <Panel className="px-4 py-3 text-sm text-muted-foreground">{COVERAGE.not_run}</Panel>
    );
  }
  const t = RATING[risk.rating];
  const p = risk.parameters;
  return (
    <Panel className="divide-y">
      <div className="grid gap-6 p-4 md:grid-cols-[220px_minmax(0,1fr)]">
        <div className="space-y-3">
          <RiskScore score={risk.score} rating={risk.rating} coverage={risk.coverage} size="lg" />
          {risk.score !== null ? (
            <div className="h-1.5 overflow-hidden rounded-full bg-muted" role="img" aria-label={`Risk ${risk.score} of 100`}>
              <div className={cn("h-full", t.bar)} style={{ width: `${Math.max(risk.score, 1)}%` }} />
            </div>
          ) : null}
          <p className="text-xs leading-relaxed text-muted-foreground">{COVERAGE[risk.coverage]}</p>
        </div>
        <div className="min-w-0 space-y-2">
          <p className="text-xs text-muted-foreground">
            {risk.contributing_packages
              ? `${risk.contributing_packages} package${risk.contributing_packages === 1 ? "" : "s"} contribute ${risk.raw_points} points. Largest contributors:`
              : `No findings among ${risk.analysed_packages.toLocaleString()} analysed packages.`}
          </p>
          {risk.contributions.length ? (
            <ul className="space-y-1">
              {risk.contributions.slice(0, 6).map((c) => (
                <li key={c.package} className="flex items-center justify-between gap-3 text-sm">
                  <span className="min-w-0 truncate font-mono text-xs">{c.package}</span>
                  <span className="tnum flex shrink-0 items-center gap-3 text-xs text-muted-foreground">
                    <span>
                      {c.advisories} advisor{c.advisories === 1 ? "y" : "ies"}
                      {c.distinct_vulnerabilities !== undefined && c.distinct_vulnerabilities < c.advisories
                        ? ` (${c.distinct_vulnerabilities} distinct)`
                        : ""}{" "}
                      · {c.worst}
                      {c.exposure !== "production" ? " · dev only" : ""}
                    </span>
                    <span className="w-12 text-right text-foreground">{c.points}</span>
                  </span>
                </li>
              ))}
            </ul>
          ) : null}
          {risk.floors_applied.map((f) => (
            <p key={f.rule} className="text-xs text-muted-foreground">
              Raised to at least {f.minimum}: {f.rule}.
            </p>
          ))}
        </div>
      </div>
      <div>
        <button
          type="button"
          onClick={() => setOpen(!open)}
          aria-expanded={open}
          className="flex w-full items-center justify-between px-4 py-2 text-xs text-muted-foreground hover:text-foreground"
        >
          How this score is calculated ({risk.model})
          <ChevronDown className={cn("size-3.5 transition-transform", open && "rotate-180")} aria-hidden />
        </button>
        {open ? (
          <div className="space-y-2 px-4 pb-4 text-xs leading-relaxed text-muted-foreground">
            <p>
              Points per finding: critical {p.severity_points.critical}, high {p.severity_points.high},
              medium {p.severity_points.medium}, low {p.severity_points.low}, unknown{" "}
              {p.severity_points.unknown}; malicious package {p.malicious_points}. Packages reached
              only through development dependencies count ×{p.dev_only_factor}. Advisories on one
              package that share an id or alias (such as two records for one CVE) count once.
              Further distinct vulnerabilities on the same package count ×{p.extra_advisory_factor}. The total is mapped to 0–100 as
              100 × (1 − e<sup>−points/{p.scale}</sup>). A malicious package in production raises the
              score to at least {p.malicious_floor}; a critical finding in production to at least{" "}
              {p.critical_floor}.
            </p>
            <p>
              The score is computed by fixed rules from recorded findings only. It measures known
              advisories present in the dependency tree, not proven exploitability. Not yet covered:{" "}
              {risk.not_covered.join(", ")}.
            </p>
          </div>
        ) : null}
      </div>
    </Panel>
  );
}
