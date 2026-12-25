"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { Panel, Section } from "@/components/page";
import { Message } from "@/components/scanner-results";
import { errorMessage } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { isActive, useOrgId, useTimeline } from "@/lib/queries";
import type { RepositoryDetail, TimelinePoint } from "@/lib/types";

export function TimelineSection({ repo }: { repo: RepositoryDetail }) {
  const done = repo.scans.find((s) => !isActive(s.status));
  const { data, error, isError } = useTimeline(useOrgId(), repo.id, done?.id ?? "");
  const r = data?.remediation;
  return (
    <Section
      title="Security over time"
      description="The dependency risk score of each finished scan, from 0 to 100. Lower is better."
    >
      <Panel className="divide-y">
        {isError ? (
          <Message error>{errorMessage(error)}</Message>
        ) : !data ? (
          <Message>Loading…</Message>
        ) : data.points.length === 0 ? (
          <Message>No scan has finished yet.</Message>
        ) : (
          <>
            {data.points.length > 1 ? (
              <ScoreChart points={data.points} />
            ) : (
              <Message>The line appears once there are two finished scans.</Message>
            )}
            {r ? (
              <dl className="grid grid-cols-2 gap-4 px-4 py-3 text-sm sm:grid-cols-4">
                <Fact label="Open findings" value={r.open.toLocaleString()} />
                <Fact
                  label="Resolved"
                  value={`${r.resolved.toLocaleString()} of ${r.seen.toLocaleString()}`}
                />
                <Fact
                  label="Median time to resolve"
                  value={
                    r.median_days_to_resolve === null
                      ? "—"
                      : r.median_days_to_resolve < 1
                        ? "under a day"
                        : `${r.median_days_to_resolve} days`
                  }
                />
                <Fact
                  label="Oldest open finding"
                  value={
                    r.oldest_open_days === null
                      ? "—"
                      : r.oldest_open_days < 1
                        ? "seen today"
                        : `${r.oldest_open_days} days`
                  }
                />
              </dl>
            ) : null}
            {data.truncated ? (
              <p className="px-4 py-2 text-xs text-muted-foreground">
                Covers the latest {data.points.length} scans only.
              </p>
            ) : null}
          </>
        )}
      </Panel>
    </Section>
  );
}

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="tnum">{value}</dd>
    </div>
  );
}

const W = 720;
const H = 180;
const PAD = { left: 36, right: 24, top: 14, bottom: 26 };

/** One point per scan, evenly spaced: several scans can fall on one day and then none for
 * weeks. The scan table below the chart holds the same data. */
function ScoreChart({ points }: { points: TimelinePoint[] }) {
  const router = useRouter();
  const [at, setAt] = useState<number | null>(null);
  const x = (i: number) =>
    PAD.left + (i * (W - PAD.left - PAD.right)) / Math.max(points.length - 1, 1);
  const y = (score: number) => PAD.top + ((100 - score) * (H - PAD.top - PAD.bottom)) / 100;
  // A scan without a score leaves a gap instead of a made-up value.
  const runs: string[] = [];
  let run = "";
  points.forEach((p, i) => {
    if (p.risk_score === null) {
      if (run) runs.push(run);
      run = "";
    } else run += `${run ? "L" : "M"}${x(i).toFixed(1)},${y(p.risk_score).toFixed(1)}`;
  });
  if (run) runs.push(run);
  const day = (p: TimelinePoint) =>
    new Date(p.created_at).toLocaleDateString(undefined, { month: "short", day: "numeric" });
  const focus = at === null ? null : points[at];
  const last = points[points.length - 1];
  const nearest = (clientX: number, box: DOMRect) => {
    const at = ((clientX - box.left) / box.width) * W;
    const i = Math.round(((at - PAD.left) / (W - PAD.left - PAD.right)) * (points.length - 1));
    return Math.min(Math.max(i, 0), points.length - 1);
  };
  return (
    <div className="relative px-2 py-3">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="w-full cursor-pointer outline-none focus-visible:outline-2 focus-visible:outline-signal"
        role="img"
        tabIndex={0}
        aria-label={`Risk score over ${points.length} scans, now ${last.risk_score ?? "unknown"}. Arrow keys move between scans, Enter opens one.`}
        onPointerMove={(e) => setAt(nearest(e.clientX, e.currentTarget.getBoundingClientRect()))}
        onPointerLeave={() => setAt(null)}
        onBlur={() => setAt(null)}
        onClick={(e) =>
          router.push(
            `/scans/${points[nearest(e.clientX, e.currentTarget.getBoundingClientRect())].scan_id}`,
          )
        }
        onKeyDown={(e) => {
          const step = e.key === "ArrowLeft" ? -1 : e.key === "ArrowRight" ? 1 : 0;
          if (step) {
            e.preventDefault();
            setAt(Math.min(Math.max((at ?? points.length - 1) + step, 0), points.length - 1));
          } else if (e.key === "Enter" && focus) router.push(`/scans/${focus.scan_id}`);
        }}
      >
        {[0, 50, 100].map((v) => (
          <g key={v}>
            <line x1={PAD.left} x2={W - PAD.right} y1={y(v)} y2={y(v)} stroke="var(--border)" />
            <text
              x={PAD.left - 8}
              y={y(v) + 3.5}
              textAnchor="end"
              className="tnum fill-muted-foreground text-[10px]"
            >
              {v}
            </text>
          </g>
        ))}
        {[0, points.length - 1].map((i) => (
          <text
            key={i}
            x={x(i)}
            y={H - 8}
            textAnchor={i ? "end" : "start"}
            className="fill-muted-foreground text-[10px]"
          >
            {day(points[i])}
          </text>
        ))}
        {at !== null ? (
          <line x1={x(at)} x2={x(at)} y1={PAD.top} y2={y(0)} stroke="var(--subtle)" />
        ) : null}
        {runs.map((d) => (
          <path key={d} d={d} fill="none" stroke="var(--signal)" strokeWidth={2} strokeLinejoin="round" />
        ))}
        {points.map((p, i) =>
          p.risk_score !== null && (points.length <= 20 || i === points.length - 1 || i === at) ? (
            <circle
              key={p.scan_id}
              cx={x(i)}
              cy={y(p.risk_score)}
              r={i === at ? 5 : 4}
              fill="var(--signal)"
              stroke="var(--surface)"
              strokeWidth={2}
            />
          ) : null,
        )}
      </svg>
      {focus && at !== null ? (
        <div
          className="pointer-events-none absolute top-2 z-10 w-56 rounded-md border bg-surface-raised px-3 py-2 text-xs shadow-lg"
          style={
            x(at) > W / 2
              ? { right: `${100 - (x(at) / W) * 100 + 2}%` }
              : { left: `${(x(at) / W) * 100 + 2}%` }
          }
        >
          <p className="font-medium">
            {focus.risk_score === null
              ? "No score"
              : `Score ${focus.score_is_lower_bound ? "at least " : ""}${focus.risk_score}`}
          </p>
          <p className="text-muted-foreground">{dateTime(focus.created_at)}</p>
          {focus.by_severity ? (
            <p className="tnum mt-1">
              {focus.by_severity.critical} critical, {focus.by_severity.high} high
            </p>
          ) : (
            <p className="mt-1 text-muted-foreground">Vulnerabilities were not checked</p>
          )}
          {focus.changes && focus.changes.findings_new !== null ? (
            <p className="tnum text-muted-foreground">
              {focus.changes.findings_new} new, {focus.changes.findings_resolved} resolved
            </p>
          ) : null}
          {focus.policies ? (
            <p className="tnum text-muted-foreground">
              Policies: {focus.policies.fail} fail, {focus.policies.review} review,{" "}
              {focus.policies.pass} pass
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
