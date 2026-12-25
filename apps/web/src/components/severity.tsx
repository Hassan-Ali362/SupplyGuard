import { Skull } from "lucide-react";

import { SEVERITIES, type Severity } from "@/lib/types";
import { cn } from "@/lib/utils";

const TONE: Record<Severity, { label: string; text: string; dot: string; chip: string }> = {
  critical: {
    label: "Critical",
    text: "text-sev-critical",
    dot: "bg-sev-critical",
    chip: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
  },
  high: {
    label: "High",
    text: "text-sev-high",
    dot: "bg-sev-high",
    chip: "border-sev-high/40 bg-sev-high/10 text-sev-high",
  },
  medium: {
    label: "Medium",
    text: "text-sev-medium",
    dot: "bg-sev-medium",
    chip: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  },
  low: {
    label: "Low",
    text: "text-sev-low",
    dot: "bg-sev-low",
    chip: "border-sev-low/40 bg-sev-low/10 text-sev-low",
  },
  unknown: {
    label: "Unknown",
    text: "text-unknown",
    dot: "bg-unknown",
    chip: "border-unknown/40 bg-unknown/10 text-muted-foreground",
  },
};

export function severityLabel(s: Severity) {
  return TONE[s].label;
}

export function SeverityBadge({
  severity,
  malicious,
  className,
}: {
  severity: Severity;
  malicious?: boolean;
  className?: string;
}) {
  const t = TONE[severity];
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-px text-[11px] font-medium",
        t.chip,
        className,
      )}
    >
      {malicious ? <Skull className="size-3" aria-hidden /> : null}
      {malicious ? "Malicious" : t.label}
    </span>
  );
}

export function SeverityDot({ severity }: { severity: Severity }) {
  return <span className={cn("inline-block size-2 shrink-0 rounded-full", TONE[severity].dot)} />;
}

/** Compact "2 C · 1 H · 4 M" style counts; zero counts are omitted. */
export function SeverityCounts({
  counts,
  className,
}: {
  counts: Partial<Record<Severity, number>>;
  className?: string;
}) {
  const present = SEVERITIES.filter((s) => (counts[s] ?? 0) > 0);
  if (!present.length) return null;
  return (
    <span className={cn("tnum inline-flex items-center gap-2.5 text-xs", className)}>
      {present.map((s) => (
        <span key={s} className={cn("inline-flex items-center gap-1", TONE[s].text)} title={TONE[s].label}>
          <SeverityDot severity={s} />
          {counts[s]}
          <span className="font-normal text-muted-foreground">{TONE[s].label.toLowerCase()}</span>
        </span>
      ))}
    </span>
  );
}

/** One-line description of the vulnerability coverage for a finished scan. */
export function coverageText(status: string | undefined, findings: number | undefined): string {
  if (status === "unavailable") return "Vulnerability source unreachable — results unknown";
  if (status === "incomplete") return "Some advisories could not be retrieved";
  if (status === "complete")
    return findings ? `${findings} finding${findings === 1 ? "" : "s"}` : "No known advisories matched";
  return "Not analysed";
}
