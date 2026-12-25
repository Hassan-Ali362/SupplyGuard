"use client";

import Link from "next/link";
import { type ReactNode, useState } from "react";

import { Panel, Section } from "@/components/page";
import { Message } from "@/components/scanner-results";
import { SeverityBadge } from "@/components/severity";
import { errorMessage } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useOrgId, useRepository, useScanChanges } from "@/lib/queries";
import type { ChangedFinding, ChangedPlace, ScanChanges, ScanDetail } from "@/lib/types";

const VERDICT = { pass: "pass", review: "needs review", fail: "fail" };

export function ChangesSection({ scan }: { scan: ScanDetail }) {
  const orgId = useOrgId();
  const [base, setBase] = useState("");
  const repo = useRepository(orgId, scan.repository.id);
  const others = (repo.data?.scans ?? []).filter(
    (s) => s.id !== scan.id && (s.status === "completed" || s.status === "partial"),
  );
  const { data, error, isError } = useScanChanges(orgId, scan.id, base);
  return (
    <Section
      title="What changed"
      description={
        data?.base_scan_id
          ? `Compared with the scan of ${dateTime(data.base_created_at)}.`
          : "Security differences to another scan of this repository."
      }
      actions={
        others.length ? (
          <select
            aria-label="Compare security results with"
            value={base}
            onChange={(e) => setBase(e.target.value)}
            className="h-8 shrink-0 rounded-md border bg-surface px-2 text-xs"
          >
            <option value="">Previous scan</option>
            {others.map((s) => (
              <option key={s.id} value={s.id}>
                {dateTime(s.created_at)} · {s.id.slice(0, 8)}
              </option>
            ))}
          </select>
        ) : null
      }
    >
      <Panel>
        {isError ? (
          <Message error>{errorMessage(error)}</Message>
        ) : !data ? (
          <Message>Loading…</Message>
        ) : !data.changes ? (
          <Message>There is no earlier finished scan to compare with.</Message>
        ) : (
          <Changes changes={data.changes} truncated={data.truncated} />
        )}
      </Panel>
    </Section>
  );
}

function Changes({
  changes: c,
  truncated,
}: {
  changes: NonNullable<ScanChanges["changes"]>;
  truncated: boolean;
}) {
  const n = c.counts;
  const rows: { label: string; count: number; body: ReactNode }[] = [
    {
      label: "New findings",
      count: n.findings_new ?? 0,
      body: <Findings list={c.findings?.new ?? []} />,
    },
    {
      label: "Resolved findings",
      count: n.findings_resolved ?? 0,
      body: <Findings list={c.findings?.resolved ?? []} />,
    },
    {
      label: "New suspicious packages",
      count: n.suspicious_new ?? 0,
      body: <Lines lines={(c.suspicious ?? []).map((s) => `${s.package}: ${s.level}`)} />,
    },
    {
      label: "New possible secrets",
      count: n.secrets_new ?? 0,
      body: <Places list={c.secrets?.new ?? []} />,
    },
    {
      label: "Secrets no longer found",
      count: n.secrets_resolved ?? 0,
      body: <Places list={c.secrets?.resolved ?? []} />,
    },
    {
      label: "New code weaknesses",
      count: n.code_new ?? 0,
      body: <Places list={c.code?.new ?? []} />,
    },
    {
      label: "Code weaknesses no longer found",
      count: n.code_resolved ?? 0,
      body: <Places list={c.code?.resolved ?? []} />,
    },
    {
      label: "New container settings",
      count: n.containers_new ?? 0,
      body: <Places list={c.containers?.new ?? []} />,
    },
    {
      label: "Container settings no longer found",
      count: n.containers_resolved ?? 0,
      body: <Places list={c.containers?.resolved ?? []} />,
    },
    {
      label: "Dependencies added, removed or updated",
      count: c.packages?.length ? (n.packages_added ?? 0) + (n.packages_removed ?? 0) + (n.packages_updated ?? 0) : 0,
      body: (
        <Lines
          lines={(c.packages ?? []).map((p) =>
            p.kind === "added"
              ? `added ${p.name} ${p.after.join(", ")}`
              : p.kind === "removed"
                ? `removed ${p.name} ${p.before.join(", ")}`
                : `updated ${p.name} ${p.before.join(", ") || "+"} → ${p.after.join(", ") || "fewer versions"}`,
          )}
        />
      ),
    },
    {
      label: "Policy results that changed",
      count: c.policies.length,
      body: (
        <Lines
          lines={c.policies.map(
            (p) => `${p.name}: ${p.before ? VERDICT[p.before] : "not judged"} → ${VERDICT[p.after]}`,
          )}
        />
      ),
    },
  ];
  const shown = rows.filter((r) => r.count > 0);
  const { before, after } = c.score;
  return (
    <div className="divide-y text-sm">
      <p className="px-4 py-3">
        Risk score {before ?? "unknown"} →{" "}
        <span className="tnum font-medium">{after ?? "unknown"}</span>
        {before !== null && after !== null && before !== after ? (
          <span className="text-muted-foreground">
            {" "}
            ({after > before ? "up" : "down"} {Math.abs(after - before)}, lower is better)
          </span>
        ) : null}
      </p>
      {shown.map((r) => (
        <details key={r.label} className="group px-4 py-2">
          <summary className="cursor-pointer py-1">
            {r.label} <span className="tnum text-muted-foreground">{r.count.toLocaleString()}</span>
          </summary>
          <div className="max-h-72 overflow-y-auto py-2 pl-4">{r.body}</div>
        </details>
      ))}
      {shown.length === 0 ? (
        <Message>No difference in what could be compared.</Message>
      ) : null}
      {c.not_comparable.length || truncated ? (
        <p className="px-4 py-2 text-xs text-muted-foreground">
          {c.not_comparable.length
            ? `Not compared, because a check did not complete in one of the scans: ${c.not_comparable.join(", ")}. `
            : ""}
          {truncated ? "Long lists are cut after 200 entries." : ""}
        </p>
      ) : null}
    </div>
  );
}

function Findings({ list }: { list: ChangedFinding[] }) {
  return (
    <ul className="space-y-1.5 text-xs">
      {list.map((f) => (
        <li key={f.finding_id} className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={f.severity} malicious={f.malicious} />
          <Link href={`/findings/${f.finding_id}`} className="font-mono hover:underline">
            {f.package}@{f.versions.join(", ")}
          </Link>
          <span className="text-muted-foreground">
            {f.advisory_id}
            {f.package_was_present === undefined
              ? ""
              : f.package_was_present
                ? " · already a dependency"
                : " · new dependency"}
          </span>
        </li>
      ))}
    </ul>
  );
}

function Places({ list }: { list: ChangedPlace[] }) {
  return (
    <Lines
      lines={list.map((p) => `${p.path} (${p.rule_id})${p.count > 1 ? ` × ${p.count}` : ""}`)}
    />
  );
}

function Lines({ lines }: { lines: string[] }) {
  return (
    <ul className="space-y-0.5 font-mono text-xs break-words">
      {lines.map((l) => (
        <li key={l}>{l}</li>
      ))}
    </ul>
  );
}
