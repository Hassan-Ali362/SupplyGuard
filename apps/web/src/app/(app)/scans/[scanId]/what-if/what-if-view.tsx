"use client";

import { LoaderCircle, Plus, Wand2, X } from "lucide-react";
import Link from "next/link";
import { useDeferredValue, useState } from "react";
import { toast } from "sonner";

import { ErrorState, PageHeader, Panel, Section } from "@/components/page";
import { SimulationReport } from "@/components/simulation-report";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { errorMessage } from "@/lib/api";
import { dateTime } from "@/lib/format";
import {
  isActive,
  qs,
  useChangeOptions,
  useCurrentOrg,
  useOrgId,
  useRunSimulation,
  useScan,
  useScanDependencies,
  useSimulation,
  useSimulations,
} from "@/lib/queries";
import type { ChangeOptions, SimulationChange } from "@/lib/types";
import { cn } from "@/lib/utils";

const MAX_CHANGES = 10;
const selectClass =
  "h-8 rounded-md border bg-background px-2 text-sm text-foreground focus-visible:outline-2 focus-visible:outline-signal";

function describe(c: SimulationChange): string {
  if (c.type === "fix_severe") return "Fix every critical and high finding";
  if (c.type === "remove") return `Remove ${c.label}`;
  if (c.type === "upgrade") return `Change ${c.label} to ${c.version}${c.force ? " (forced)" : ""}`;
  return `Replace ${c.label} with ${c.name}${c.version ? ` ${c.version}` : ""}`;
}

export function WhatIfView({
  scanId,
  initialPackage,
}: {
  scanId: string;
  initialPackage: string | null;
}) {
  const orgId = useOrgId();
  const canRun = useCurrentOrg()?.role !== "viewer";
  const scan = useScan(orgId, scanId);
  const history = useSimulations(orgId, scanId);
  const run = useRunSimulation(orgId, scanId);
  const [picked, setPicked] = useState<string | null>(initialPackage);
  const [changes, setChanges] = useState<SimulationChange[]>([]);
  const [shown, setShown] = useState<string | null>(null);
  const simulation = useSimulation(orgId, shown);

  const start = (list: SimulationChange[]) =>
    run.mutate(list, {
      onSuccess: (sim) => {
        setShown(sim.id);
        setChanges([]);
        setPicked(null);
      },
      onError: (err) => toast.error(errorMessage(err)),
    });

  if (scan.isError) return <ErrorState message={errorMessage(scan.error)} onRetry={() => scan.refetch()} />;
  return (
    <div className="space-y-8">
      <PageHeader
        eyebrow={
          <Link href={`/scans/${scanId}`} className="hover:text-foreground">
            {scan.data?.repository.name ?? "Repository"} / Scan {scanId.slice(0, 8)}
          </Link>
        }
        title="What if…"
        description="See what a dependency change would probably do before you make it. The scan and your repository stay as they are."
      />

      {canRun ? (
        <Section title="Changes to try">
          <Panel className="divide-y">
            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
              <div>
                <p className="text-sm">Fix every critical and high finding</p>
                <p className="text-xs text-muted-foreground">
                  Looks for the least disruptive version of each affected package.
                </p>
              </div>
              <Button size="sm" disabled={run.isPending} onClick={() => start([{ type: "fix_severe" }])}>
                <Wand2 aria-hidden /> Simulate
              </Button>
            </div>
            <div className="space-y-3 px-4 py-3">
              <p className="text-sm">Or change single packages</p>
              {picked ? (
                <ChangeForm
                  key={picked}
                  orgId={orgId}
                  scanId={scanId}
                  dependencyId={picked}
                  onPick={setPicked}
                  onCancel={() => setPicked(null)}
                  onAdd={(c) => {
                    setChanges([...changes, c]);
                    setPicked(null);
                  }}
                />
              ) : changes.length < MAX_CHANGES ? (
                <PackagePicker orgId={orgId} scanId={scanId} onPick={setPicked} />
              ) : null}
            </div>
            {changes.length ? (
              <div className="space-y-3 px-4 py-3">
                <ol className="space-y-1">
                  {changes.map((c, i) => (
                    <li key={i} className="flex items-center justify-between gap-3 text-sm">
                      <span className="min-w-0 truncate">
                        {i + 1}. {describe(c)}
                      </span>
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        aria-label={`Drop: ${describe(c)}`}
                        onClick={() => setChanges(changes.filter((_, n) => n !== i))}
                      >
                        <X aria-hidden />
                      </Button>
                    </li>
                  ))}
                </ol>
                <Button size="sm" disabled={run.isPending} onClick={() => start(changes)}>
                  Simulate {changes.length === 1 ? "this change" : `these ${changes.length} changes`}
                </Button>
              </div>
            ) : null}
          </Panel>
        </Section>
      ) : (
        <p className="text-sm text-muted-foreground">
          Viewers can read simulations but not start them.
        </p>
      )}

      {shown ? (
        simulation.isError ? (
          <ErrorState message={errorMessage(simulation.error)} onRetry={() => simulation.refetch()} />
        ) : !simulation.data ? (
          <Skeleton className="h-40 w-full" />
        ) : isActive(simulation.data.status) ? (
          <Panel className="flex items-center gap-3 px-4 py-4 text-sm">
            <LoaderCircle className="size-4 animate-spin text-signal" aria-hidden />
            {simulation.data.status === "queued"
              ? "Waiting for the worker. It runs one job at a time, so a scan may be ahead."
              : "Resolving versions with the package registries. Large projects take a minute or two."}
          </Panel>
        ) : simulation.data.status === "failed" || !simulation.data.result ? (
          <ErrorState message={simulation.data.error ?? "The simulation failed"} />
        ) : (
          <div className="space-y-2">
            <SimulationReport
              key={simulation.data.id}
              id={simulation.data.id}
              result={simulation.data.result}
              title={simulation.data.changes.map(describe).join("; ")}
            />
            <Link
              href={`/scans/${scanId}/analyst?simulation=${simulation.data.id}`}
              className="text-xs text-signal hover:underline"
            >
              Ask the AI analyst about this result
            </Link>
          </div>
        )
      ) : null}

      <Section title="Earlier simulations" description="The last 20 for this scan.">
        <Panel className="divide-y">
          {history.isError ? (
            <p className="px-4 py-3 text-sm text-sev-critical">{errorMessage(history.error)}</p>
          ) : !history.data ? (
            <Skeleton className="m-4 h-4 w-1/2" />
          ) : history.data.length === 0 ? (
            <p className="px-4 py-3 text-sm text-muted-foreground">None yet.</p>
          ) : (
            history.data.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => setShown(s.id)}
                aria-current={s.id === shown}
                className={cn(
                  "flex w-full flex-wrap items-center justify-between gap-x-4 px-4 py-2 text-left text-sm hover:bg-surface-raised",
                  s.id === shown && "bg-surface-raised",
                )}
              >
                <span className="min-w-0 truncate">{s.changes.map(describe).join("; ")}</span>
                <span className="tnum shrink-0 text-xs text-muted-foreground">
                  {s.status === "completed"
                    ? `score ${s.score_before ?? "—"} → ${s.score_after ?? "—"}`
                    : s.status}{" "}
                  · {dateTime(s.created_at)}
                </span>
              </button>
            ))
          )}
        </Panel>
      </Section>
    </div>
  );
}

function PackagePicker({
  orgId,
  scanId,
  onPick,
}: {
  orgId: string | null;
  scanId: string;
  onPick: (id: string) => void;
}) {
  const [text, setText] = useState("");
  const q = useDeferredValue(text.trim());
  const found = useScanDependencies(orgId, scanId, qs({ q, limit: 8 }), q.length > 0);
  const items = (found.data?.items ?? []).filter((d) => !d.is_local);
  return (
    <div className="space-y-2">
      <Input
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder="Find a package"
        aria-label="Find a package"
        maxLength={100}
        className="h-8 max-w-sm text-sm"
      />
      {q ? (
        <ul className="max-w-xl divide-y rounded-md border">
          {items.map((d) => (
            <li key={d.id}>
              <button
                type="button"
                onClick={() => onPick(d.id)}
                className="flex w-full items-center justify-between gap-3 px-3 py-1.5 text-left hover:bg-surface-raised"
              >
                <span className="truncate font-mono text-xs">
                  {d.name}@{d.version}
                </span>
                <span className="shrink-0 text-xs text-muted-foreground">
                  {d.is_direct ? "direct" : "transitive"}
                  {d.finding_count ? ` · ${d.finding_count} findings` : ""}
                </span>
              </button>
            </li>
          ))}
          {found.data && items.length === 0 ? (
            <li className="px-3 py-1.5 text-xs text-muted-foreground">No package matches.</li>
          ) : null}
        </ul>
      ) : null}
    </div>
  );
}

function ChangeForm({
  orgId,
  scanId,
  dependencyId,
  onPick,
  onAdd,
  onCancel,
}: {
  orgId: string | null;
  scanId: string;
  dependencyId: string;
  onPick: (id: string) => void;
  onAdd: (change: SimulationChange) => void;
  onCancel: () => void;
}) {
  const options = useChangeOptions(orgId, scanId, dependencyId);
  if (options.isError)
    return (
      <div className="flex items-center gap-3 text-sm">
        <span className="text-sev-critical">{errorMessage(options.error)}</span>
        <Button variant="outline" size="sm" onClick={onCancel}>
          Choose another
        </Button>
      </div>
    );
  if (!options.data) return <Skeleton className="h-8 w-80" />;
  return <ChangeFields options={options.data} onPick={onPick} onAdd={onAdd} onCancel={onCancel} />;
}

function ChangeFields({
  options,
  onPick,
  onAdd,
  onCancel,
}: {
  options: ChangeOptions;
  onPick: (id: string) => void;
  onAdd: (change: SimulationChange) => void;
  onCancel: () => void;
}) {
  const others = options.versions.filter((v) => v.version !== options.version);
  const [kind, setKind] = useState<"upgrade" | "remove" | "replace">("upgrade");
  const [version, setVersion] = useState(
    options.latest && options.latest !== options.version ? options.latest : (others[0]?.version ?? ""),
  );
  const [force, setForce] = useState(false);
  const [name, setName] = useState("");
  const label = `${options.name}@${options.version}`;
  const parents = options.parents.filter((p) => !p.first_party);
  const canAdd = kind === "remove" || (kind === "upgrade" ? version !== "" : name.trim() !== "");

  const add = () => {
    const base = { dependency_id: options.dependency_id, label };
    if (kind === "remove") onAdd({ type: "remove", ...base });
    else if (kind === "upgrade") onAdd({ type: "upgrade", ...base, version, force });
    else onAdd({ type: "replace", ...base, name: name.trim() });
  };

  return (
    <form
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (canAdd) add();
      }}
    >
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="font-mono text-xs">{label}</span>
        <select
          className={selectClass}
          aria-label="Kind of change"
          value={kind}
          onChange={(e) => setKind(e.target.value as typeof kind)}
        >
          <option value="upgrade">Change version to</option>
          <option value="remove">Remove</option>
          {options.is_direct ? <option value="replace">Replace with</option> : null}
        </select>
        {kind === "upgrade" ? (
          <select
            className={selectClass}
            aria-label="Version"
            value={version}
            onChange={(e) => setVersion(e.target.value)}
          >
            {others.map((v) => (
              <option key={v.version} value={v.version}>
                {v.version}
                {v.version === options.latest ? " · latest" : ""}
                {v.breaking ? " · may break" : ""}
                {options.known_advisories
                  ? v.advisories === null
                    ? " · advisories unclear"
                    : ` · ${v.advisories} of ${options.known_advisories} advisories`
                  : ""}
              </option>
            ))}
          </select>
        ) : null}
        {kind === "replace" ? (
          <Input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Package name"
            aria-label="Name of the replacement"
            maxLength={214}
            className="h-8 w-56 text-sm"
          />
        ) : null}
        <Button type="submit" size="sm" variant="outline" disabled={!canAdd}>
          <Plus aria-hidden /> Add
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
      </div>
      {kind === "upgrade" && parents.length && options.ecosystem !== "maven" ? (
        <label className="flex items-start gap-2 text-xs text-muted-foreground">
          <input
            type="checkbox"
            checked={force}
            onChange={(e) => setForce(e.target.checked)}
            className="mt-0.5 accent-[var(--signal)]"
          />
          Force it on packages that ask for another version, if the package manager has overrides
          (npm, pnpm, Yarn, uv, PDM)
        </label>
      ) : null}
      {kind === "upgrade" && options.known_advisories ? (
        <p className="text-xs text-muted-foreground">
          Advisory counts here cover only those found on {options.version}. The simulation checks the
          chosen version for others too.
        </p>
      ) : null}
      {parents.length ? (
        <p className="text-xs text-muted-foreground">
          Brought in by{" "}
          {parents.slice(0, 6).map((p, i) => (
            <span key={p.id}>
              {i ? ", " : ""}
              <button
                type="button"
                onClick={() => onPick(p.id)}
                className="font-mono text-signal hover:underline"
                title="Change this package instead"
              >
                {p.name}@{p.version}
              </button>
              {p.spec ? ` (asks for ${p.spec})` : ""}
            </span>
          ))}
          {parents.length > 6 ? ` and ${parents.length - 6} more` : ""}. Choose one to change it
          instead.
        </p>
      ) : null}
    </form>
  );
}
