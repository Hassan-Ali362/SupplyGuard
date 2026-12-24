"use client";

import Link from "next/link";
import { useState } from "react";

import { PAGE_SIZE, Pager } from "@/components/findings-table";
import { Panel, Section } from "@/components/page";
import { LICENSES, Message, missing } from "@/components/scanner-results";
import { errorMessage } from "@/lib/api";
import { dateTime, shortSha } from "@/lib/format";
import { qs, useOrgId, useRepository, useScanComparison, useScanLicenses } from "@/lib/queries";
import type { ChangeKind, LicenseAction, ScanDetail } from "@/lib/types";
import { cn } from "@/lib/utils";

function FilterButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={cn(
        "tnum rounded-md border px-2 py-1 text-xs transition-colors",
        active
          ? "border-signal/40 bg-signal/10 text-foreground"
          : "text-muted-foreground hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}

const ACTIONS: { id: LicenseAction; label: string }[] = [
  { id: "deny", label: "Not allowed" },
  { id: "review", label: "Needs review" },
  { id: "allow", label: "Allowed" },
];

export function LicenceSection({ scan }: { scan: ScanDetail }) {
  const [action, setAction] = useState<LicenseAction>("deny");
  const [page, setPage] = useState(0);
  const check = useScanLicenses(
    useOrgId(),
    scan.id,
    qs({ action, limit: PAGE_SIZE, offset: page * PAGE_SIZE }),
  );
  const data = check.data;
  if (missing(scan.summary.sbom?.status ?? "not_run")) return null;
  return (
    <Section
      title="Licence policy"
      description="Components compared with your current policy, using the licences Syft could read. An aid for review, not legal advice."
      actions={
        data?.configured ? (
          <div className="flex shrink-0 gap-1" role="group" aria-label="Filter by policy result">
            {ACTIONS.map((a) => (
              <FilterButton
                key={a.id}
                active={action === a.id}
                onClick={() => {
                  setAction(a.id);
                  setPage(0);
                }}
              >
                {a.label} {(data.counts[a.id] ?? 0).toLocaleString()}
              </FilterButton>
            ))}
          </div>
        ) : null
      }
    >
      <Panel>
        {check.isError ? (
          <Message error>{errorMessage(check.error)}</Message>
        ) : !data ? (
          <Message>Loading…</Message>
        ) : !data.configured ? (
          <Message>
            No licence policy is set, so nothing was judged.{" "}
            <Link href="/licences" className="text-signal hover:underline">
              Set a policy
            </Link>
          </Message>
        ) : data.items.length === 0 ? (
          <Message>No components in this group.</Message>
        ) : (
          <ul className={cn("divide-y", check.isFetching && "opacity-60")}>
            {data.items.map((c) => (
              <li
                key={c.id}
                className="grid gap-x-4 gap-y-1 px-4 py-2 text-xs md:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)_140px]"
              >
                <span className="truncate font-mono" title={c.purl ?? c.name}>
                  {c.name}
                  {c.version ? <span className="text-muted-foreground">@{c.version}</span> : null}
                </span>
                <span className="truncate" title={c.licenses.join(", ")}>
                  {c.licenses.join(", ") || "—"}
                </span>
                <span className="text-muted-foreground md:text-right">
                  {LICENSES[c.license_category]}
                </span>
              </li>
            ))}
          </ul>
        )}
        <Pager page={page} total={data?.total ?? 0} onPage={setPage} />
      </Panel>
    </Section>
  );
}

const KINDS: { id: ChangeKind; label: string }[] = [
  { id: "added", label: "Added" },
  { id: "updated", label: "Updated" },
  { id: "removed", label: "Removed" },
];

export function ComparisonSection({ scan }: { scan: ScanDetail }) {
  const orgId = useOrgId();
  const [base, setBase] = useState("");
  const [kind, setKind] = useState<ChangeKind | null>(null);
  const [page, setPage] = useState(0);
  const repo = useRepository(orgId, scan.repository.id);
  const others = (repo.data?.scans ?? []).filter(
    (s) => s.id !== scan.id && (s.status === "completed" || s.status === "partial"),
  );
  const comparison = useScanComparison(
    orgId,
    scan.id,
    qs({ base, kind, limit: PAGE_SIZE, offset: page * PAGE_SIZE }),
  );
  const data = comparison.data;
  const changed = Object.values(data?.counts ?? {}).reduce((a, b) => a + b, 0);
  return (
    <Section
      title="Component changes"
      description={
        data?.status === "ok" && data.base ? (
          <>
            Compared with the scan of {dateTime(data.base.created_at)}
            {data.base.commit_sha ? ` (${shortSha(data.base.commit_sha, 7)})` : ""}.
            {data.complete ? "" : " One of the two lists was cut short, so some changes may be wrong."}
            {data.base.tool_version !== data.target.tool_version
              ? " The scans used different Syft versions, which can itself cause differences."
              : ""}
          </>
        ) : (
          "What changed in the software bill of materials since another scan of this repository."
        )
      }
      actions={
        others.length ? (
          <select
            aria-label="Compare with"
            value={base}
            onChange={(e) => {
              setBase(e.target.value);
              setPage(0);
            }}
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
      {data?.status === "ok" && changed > 0 ? (
        <div className="flex gap-1" role="group" aria-label="Filter by change">
          {KINDS.map((k) => (
            <FilterButton
              key={k.id}
              active={kind === k.id}
              onClick={() => {
                setKind(kind === k.id ? null : k.id);
                setPage(0);
              }}
            >
              {k.label} {(data.counts[k.id] ?? 0).toLocaleString()}
            </FilterButton>
          ))}
        </div>
      ) : null}
      <Panel>
        {comparison.isError ? (
          <Message error>{errorMessage(comparison.error)}</Message>
        ) : !data ? (
          <Message>Loading…</Message>
        ) : data.status === "no_base" ? (
          <Message>There is no earlier scan of this repository to compare with.</Message>
        ) : data.status === "unavailable" ? (
          <Message>One of the two scans has no SBOM, so they can’t be compared.</Message>
        ) : data.items.length === 0 ? (
          <Message>{kind ? "No changes of this kind." : "The components are the same in both scans."}</Message>
        ) : (
          <ul className={cn("divide-y", comparison.isFetching && "opacity-60")}>
            {data.items.map((c) => {
              const from = c.licenses_before.join(", ");
              const to = c.licenses_after.join(", ");
              return (
                <li
                  key={`${c.package_type}:${c.name}`}
                  className="grid gap-x-4 gap-y-1 px-4 py-2 text-xs md:grid-cols-[72px_minmax(0,1.2fr)_minmax(0,1fr)_minmax(0,1fr)]"
                >
                  <span className="text-muted-foreground capitalize">{c.kind}</span>
                  <span className="truncate font-mono" title={c.name}>
                    {c.name}
                    <span className="text-muted-foreground"> {c.package_type}</span>
                  </span>
                  <span className="truncate font-mono">
                    {c.kind === "updated"
                      ? `${c.before.join(", ") || "?"} → ${c.after.join(", ") || "?"}`
                      : (c.kind === "added" ? c.after : c.before).join(", ")}
                  </span>
                  <span className="truncate text-muted-foreground">
                    {c.kind === "updated" && from !== to
                      ? `${from || "no licence data"} → ${to || "no licence data"}`
                      : from || to}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
        <Pager page={page} total={data?.total ?? 0} onPage={setPage} />
      </Panel>
    </Section>
  );
}
