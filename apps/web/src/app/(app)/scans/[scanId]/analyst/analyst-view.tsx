"use client";

import { Download, LoaderCircle, Send, ShieldCheck, TriangleAlert } from "lucide-react";
import Link from "next/link";
import { useId, useState } from "react";
import { toast } from "sonner";

import { AnalystText } from "@/components/analyst-text";
import { ErrorState, PageHeader, Panel, Section } from "@/components/page";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { errorMessage } from "@/lib/api";
import { dateTime } from "@/lib/format";
import {
  useAnalystAnswers,
  useAnalystStatus,
  useAskAnalyst,
  useCurrentOrg,
  useOrgId,
  useScan,
} from "@/lib/queries";
import type { AnalystAnswer, AnalystRequest } from "@/lib/types";
import { cn } from "@/lib/utils";

const TASKS: { kind: AnalystRequest["kind"]; label: string }[] = [
  { kind: "summary", label: "Summarise this project" },
  { kind: "priorities", label: "What should be fixed first?" },
  { kind: "score", label: "Explain the risk score" },
  { kind: "report", label: "Write a report commentary" },
];

export function AnalystView({
  scanId,
  findingId,
  simulationId,
}: {
  scanId: string;
  findingId: string | null;
  simulationId: string | null;
}) {
  const orgId = useOrgId();
  const isViewer = useCurrentOrg()?.role === "viewer";
  const scan = useScan(orgId, scanId);
  const status = useAnalystStatus();
  const answers = useAnalystAnswers(orgId, scanId);
  const ask = useAskAnalyst(orgId, scanId);
  const [question, setQuestion] = useState("");

  const send = (request: AnalystRequest) =>
    ask.mutate(request, {
      onSuccess: () => request.kind === "question" && setQuestion(""),
      onError: (err) => toast.error(errorMessage(err)),
    });

  if (scan.isError)
    return <ErrorState message={errorMessage(scan.error)} onRetry={() => scan.refetch()} />;
  const report = `/api/v1/orgs/${orgId}/scans/${scanId}/report.md`;
  return (
    <div className="space-y-8">
      <PageHeader
        eyebrow={
          <Link href={`/scans/${scanId}`} className="hover:text-foreground">
            {scan.data?.repository.name ?? "Repository"} / Scan {scanId.slice(0, 8)}
          </Link>
        }
        title="Explain and report"
        description="An AI analyst explains the recorded results of this scan. It cannot change findings or the score."
        actions={
          orgId ? (
            <Button asChild variant="outline" size="sm">
              <a href={report} download>
                <Download aria-hidden /> Report without AI
              </a>
            </Button>
          ) : null
        }
      />

      {status.isError ? (
        <ErrorState message={errorMessage(status.error)} onRetry={() => status.refetch()} />
      ) : !status.data ? (
        <Skeleton className="h-28 w-full" />
      ) : !status.data.configured ? (
        <Panel className="space-y-1 px-4 py-3 text-sm">
          <p className="font-medium">The AI analyst is not set up</p>
          <p className="text-muted-foreground">
            {status.data.reason}. Whoever runs this server can choose a provider in the .env file;
            .env.example lists the settings. Everything else works without it, including the report
            above.
          </p>
        </Panel>
      ) : isViewer ? (
        <p className="text-sm text-muted-foreground">Viewers can read answers but not ask.</p>
      ) : (
        <Section title="Ask">
          <Panel className="space-y-3 px-4 py-4">
            <div className="flex flex-wrap gap-2">
              {findingId ? (
                <Button
                  size="sm"
                  disabled={ask.isPending}
                  onClick={() => send({ kind: "finding", finding_id: findingId })}
                >
                  Explain the finding you came from
                </Button>
              ) : null}
              {simulationId ? (
                <Button
                  size="sm"
                  disabled={ask.isPending}
                  onClick={() => send({ kind: "simulation", simulation_id: simulationId })}
                >
                  Explain the what-if result
                </Button>
              ) : null}
              {TASKS.map((t) => (
                <Button
                  key={t.kind}
                  size="sm"
                  variant="outline"
                  disabled={ask.isPending}
                  onClick={() => send({ kind: t.kind })}
                >
                  {t.label}
                </Button>
              ))}
            </div>
            <form
              className="flex gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                if (question.trim() && !ask.isPending)
                  send({ kind: "question", question: question.trim() });
              }}
            >
              <Input
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="Is lodash used in production?"
                aria-label="Your question about this scan"
                maxLength={1000}
                className="h-8 text-sm"
              />
              <Button type="submit" size="sm" disabled={ask.isPending || !question.trim()}>
                <Send aria-hidden /> Ask
              </Button>
            </form>
            <p className="text-xs text-muted-foreground">
              Your question and facts from this scan (package names and versions, advisories, file
              paths, rule names) are sent to {status.data.provider} at {status.data.host}, model{" "}
              {status.data.model}. Secret values and source code are not sent.
            </p>
          </Panel>
        </Section>
      )}

      {ask.isPending ? (
        <Panel className="flex items-center gap-3 px-4 py-4 text-sm" role="status">
          <LoaderCircle className="size-4 animate-spin text-signal" aria-hidden />
          Waiting for the answer and checking it against the scan.
        </Panel>
      ) : null}

      <Section title="Answers" description="The last 30 for this scan, visible to your organization.">
        {answers.isError ? (
          <ErrorState message={errorMessage(answers.error)} onRetry={() => answers.refetch()} />
        ) : !answers.data ? (
          <Skeleton className="h-24 w-full" />
        ) : answers.data.length === 0 ? (
          <Panel className="px-4 py-3 text-sm text-muted-foreground">None yet.</Panel>
        ) : (
          <div className="space-y-4">
            {answers.data.map((a) => (
              <Answer key={a.id} answer={a} report={report} />
            ))}
          </div>
        )}
      </Section>
    </div>
  );
}

function Answer({ answer: a, report }: { answer: AnalystAnswer; report: string }) {
  const [open, setOpen] = useState(false);
  const [cited, setCited] = useState<string | null>(null);
  const base = useId();
  const cite = (id: string) => {
    if (!a.evidence.some((e) => e.id === id)) return;
    setOpen(true);
    setCited(id);
    // The list is rendered after this handler.
    setTimeout(() => document.getElementById(base + id)?.scrollIntoView({ block: "nearest" }));
  };
  const removed = [...a.checks.unknown_ids, ...a.checks.unknown_versions];
  return (
    <Panel className="divide-y">
      <div className="space-y-3 px-4 py-4">
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <h3 className="min-w-0 text-sm font-medium break-words">{a.question}</h3>
          <p className="text-xs text-muted-foreground">
            AI answer · {a.model} · {dateTime(a.created_at)}
          </p>
        </div>
        <AnalystText text={a.answer} onCite={cite} />
        {a.truncated ? (
          <p className="text-xs text-muted-foreground">
            The answer reached the length limit and is cut off.
          </p>
        ) : null}
      </div>
      <div className="space-y-1 px-4 py-2 text-xs text-muted-foreground">
        {a.checks.ok ? (
          <p className="flex gap-2">
            <ShieldCheck className="size-3.5 shrink-0" aria-hidden />
            Every advisory id, version and reference in this answer is in the scan results. The
            reasoning itself was not checked and can be wrong.
          </p>
        ) : (
          <p className="flex gap-2">
            <TriangleAlert className="size-3.5 shrink-0 text-sev-medium" aria-hidden />
            <span>
              {removed.length
                ? `Removed because the scan does not contain it: ${removed.join(", ")}. `
                : ""}
              {a.checks.unknown_citations.length
                ? `Refers to facts that do not exist: ${a.checks.unknown_citations.join(", ")}. `
                : ""}
              Treat the rest with extra care.
            </span>
          </p>
        )}
        {a.checks.left_out ? (
          <p>
            {a.checks.left_out.toLocaleString()} facts did not fit in the request, so the answer
            does not consider them.
          </p>
        ) : null}
      </div>
      <div className="px-4 py-2">
        <div className="flex flex-wrap items-center gap-4 text-xs">
          <button
            type="button"
            aria-expanded={open}
            onClick={() => setOpen(!open)}
            className="text-signal hover:underline"
          >
            {open ? "Hide" : "Show"} the {a.evidence.length} facts it was given
          </button>
          {a.kind === "report" ? (
            <a
              href={`${report}?commentary=${a.id}`}
              download
              className="text-signal hover:underline"
            >
              Download the report with this commentary
            </a>
          ) : null}
        </div>
        {open ? (
          <ul className="mt-2 max-h-96 divide-y overflow-y-auto rounded-md border">
            {a.evidence.map((e) => (
              <li
                key={e.id}
                id={base + e.id}
                className={cn("space-y-1 px-3 py-2 text-xs", cited === e.id && "bg-surface-raised")}
              >
                <p>
                  <span className="font-mono text-signal">{e.id}</span> {e.title}{" "}
                  <span className="text-muted-foreground">· {e.kind}</span>
                </p>
                <pre className="font-mono whitespace-pre-wrap break-words text-muted-foreground">
                  {JSON.stringify(e.data, null, 1)}
                </pre>
              </li>
            ))}
          </ul>
        ) : null}
      </div>
    </Panel>
  );
}
