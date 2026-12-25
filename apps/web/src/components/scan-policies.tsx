"use client";

import { CircleCheck, CircleX, Eye } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { toast } from "sonner";

import { Panel, Section } from "@/components/page";
import { Message } from "@/components/scanner-results";
import { Button } from "@/components/ui/button";
import { errorMessage } from "@/lib/api";
import { useCurrentOrg, useEvaluatePolicies, useOrgId, useScanPolicies } from "@/lib/queries";
import type { PolicyVerdict, ScanDetail, ScanPolicies } from "@/lib/types";
import { cn } from "@/lib/utils";

const VERDICTS = {
  pass: { label: "Pass", icon: CircleCheck, tone: "text-muted-foreground" },
  review: { label: "Needs review", icon: Eye, tone: "text-sev-medium" },
  fail: { label: "Fail", icon: CircleX, tone: "text-sev-critical" },
} as const;

export function VerdictBadge({ verdict }: { verdict: PolicyVerdict }) {
  const { label, icon: Icon, tone } = VERDICTS[verdict];
  return (
    <span className={cn("inline-flex shrink-0 items-center gap-1.5 text-xs font-medium", tone)}>
      <Icon className="size-3.5" aria-hidden />
      {label}
    </span>
  );
}

export function PoliciesSection({ scan }: { scan: ScanDetail }) {
  const orgId = useOrgId();
  const canRun = useCurrentOrg()?.role !== "viewer";
  const policies = useScanPolicies(orgId, scan.id);
  const evaluate = useEvaluatePolicies(orgId, scan.id);
  const data = policies.data;
  return (
    <Section
      title="Policies"
      description={
        data?.outdated
          ? "Your policies have changed since this scan was judged."
          : "This scan judged by your workspace’s policies."
      }
      actions={
        data?.outdated && canRun ? (
          <Button
            size="sm"
            variant="outline"
            disabled={evaluate.isPending}
            onClick={() =>
              evaluate.mutate(undefined, { onError: (err) => toast.error(errorMessage(err)) })
            }
          >
            Judge by current policies
          </Button>
        ) : null
      }
    >
      <Panel>
        {policies.isError ? (
          <Message error>{errorMessage(policies.error)}</Message>
        ) : !data ? (
          <Message>Loading…</Message>
        ) : data.results.length === 0 ? (
          <Message>
            No policy has judged this scan.{" "}
            <Link href="/policies" className="text-signal hover:underline">
              Set up policies
            </Link>
          </Message>
        ) : (
          <ul className="divide-y">
            {data.results.map((r) => (
              <Result key={r.id} result={r} />
            ))}
          </ul>
        )}
      </Panel>
    </Section>
  );
}

function Result({ result: r }: { result: ScanPolicies["results"][number] }) {
  const [open, setOpen] = useState(false);
  const hidden = r.violations - r.evidence.length;
  return (
    <li className="space-y-1 px-4 py-3">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <p className="min-w-0 text-sm break-words">
          {r.policy.name}
          {r.policy_id ? "" : " (deleted)"}
        </p>
        <VerdictBadge verdict={r.result} />
      </div>
      <p className="text-xs text-muted-foreground">
        {r.message}
        {r.evidence.length ? (
          <>
            {" "}
            <button
              type="button"
              aria-expanded={open}
              onClick={() => setOpen(!open)}
              className="text-signal hover:underline"
            >
              {open ? "Hide" : "Show"} details
            </button>
          </>
        ) : null}
      </p>
      {open ? (
        <div className="space-y-2 pt-1 text-xs">
          <ul className="max-h-64 space-y-0.5 overflow-y-auto font-mono break-words">
            {r.evidence.map((e) => (
              <li key={e}>{e}</li>
            ))}
            {hidden > 0 ? <li className="text-muted-foreground">and {hidden} more</li> : null}
          </ul>
          {r.remediation ? <p className="text-muted-foreground">{r.remediation}</p> : null}
        </div>
      ) : null}
    </li>
  );
}
