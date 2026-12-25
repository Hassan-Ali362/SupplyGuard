"use client";

import { ClipboardCheck, Pencil, Plus, Trash2 } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { toast } from "sonner";

import { CopyField } from "@/components/copy-field";
import { EmptyState, ErrorState, PageHeader, Panel, Section } from "@/components/page";
import { SeverityBadge } from "@/components/severity";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { errorMessage } from "@/lib/api";
import { dateTime } from "@/lib/format";
import {
  useAddStarterPolicies,
  useCiTokens,
  useCreateCiToken,
  useCurrentOrg,
  useDeletePolicy,
  usePolicies,
  useRevokeCiToken,
  useSavePolicy,
} from "@/lib/queries";
import type { Policy, PolicyInput, PolicyRule } from "@/lib/types";

const RULES: Record<PolicyRule, { label: string; start: Record<string, unknown> }> = {
  vulnerabilities: {
    label: "Vulnerabilities by severity",
    start: { severities: ["critical"], include_dev: true, only_fixable: false },
  },
  malicious_packages: { label: "Malicious packages", start: { levels: ["confirmed"] } },
  licenses: { label: "Licences (uses the licence policy)", start: {} },
  packages: {
    label: "Approved or refused packages",
    start: { mode: "never", packages: [], direct_only: false },
  },
  pinned_versions: { label: "Versions must be pinned", start: {} },
  secrets: { label: "Exposed secrets", start: { include_generic: false } },
  code: { label: "Code weaknesses by severity", start: { severities: ["high"] } },
  containers: { label: "Container settings by severity", start: { severities: ["high"] } },
  risk_score: { label: "Risk score limit", start: { max_score: 60 } },
};
const selectClass =
  "h-8 rounded-md border bg-background px-2 text-sm focus-visible:outline-2 focus-visible:outline-signal";
const failed = (err: unknown) => void toast.error(errorMessage(err));

function describe(p: PolicyInput): string {
  const c = p.config as Record<string, never>;
  const list = (v: unknown) => (Array.isArray(v) ? v.join(", ") : "");
  switch (p.rule) {
    case "vulnerabilities":
      return `Any ${list(c.severities)} finding${c.include_dev ? "" : " in production dependencies"}${c.only_fixable ? " that has a fix" : ""}`;
    case "malicious_packages":
      return `Packages at trust level: ${list(c.levels)}`;
    case "licenses":
      return "Licences the licence policy does not allow";
    case "packages":
      return `${c.mode === "only" ? "Packages other than" : "Any of"} ${list(c.packages)}${c.direct_only ? " (direct dependencies only)" : ""}`;
    case "pinned_versions":
      return "Manifests without a lockfile or exact versions";
    case "secrets":
      return c.include_generic
        ? "Any possible secret"
        : "Secrets in a known provider’s format";
    case "code":
      return `Possible code weaknesses of severity: ${list(c.severities)}`;
    case "containers":
      return `Risky container settings of severity: ${list(c.severities)}`;
    case "risk_score":
      return `A risk score above ${c.max_score}`;
  }
}

export default function PoliciesPage() {
  const current = useCurrentOrg();
  const orgId = current?.org.id ?? null;
  const canEdit = current?.role === "owner" || current?.role === "admin";
  const list = usePolicies(orgId);
  const starter = useAddStarterPolicies(orgId);
  const save = useSavePolicy(orgId);
  const remove = useDeletePolicy(orgId);
  const [editing, setEditing] = useState<string | null>(null); // a policy id, or "new"

  const row = (p: Policy) => (
    <div key={p.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <p className="text-sm">{p.name}</p>
          <SeverityBadge severity={p.severity} />
          {p.enabled ? null : <span className="text-xs text-muted-foreground">Off</span>}
        </div>
        <p className="text-xs break-words text-muted-foreground">
          {describe(p)}: {p.outcome === "fail" ? "fails" : "needs review"}.
          {p.description ? ` ${p.description}` : ""}
        </p>
      </div>
      {canEdit ? (
        <div className="flex gap-1">
          <Button
            size="sm"
            variant="ghost"
            disabled={save.isPending}
            onClick={() => save.mutate({ ...p, enabled: !p.enabled }, { onError: failed })}
          >
            Turn {p.enabled ? "off" : "on"}
          </Button>
          <Button
            size="icon-sm"
            variant="ghost"
            aria-label={`Edit ${p.name}`}
            onClick={() => setEditing(p.id)}
          >
            <Pencil aria-hidden />
          </Button>
          <Button
            size="icon-sm"
            variant="ghost"
            aria-label={`Delete ${p.name}`}
            disabled={remove.isPending}
            onClick={() => remove.mutate(p.id, { onError: failed })}
          >
            <Trash2 aria-hidden />
          </Button>
        </div>
      ) : null}
    </div>
  );

  return (
    <div className="space-y-8">
      <PageHeader
        title="Policies"
        description="Rules that every new scan is judged by: pass, needs review or fail. If a check could not run, the result is never a pass."
        actions={
          canEdit && editing !== "new" ? (
            <Button size="sm" onClick={() => setEditing("new")}>
              <Plus aria-hidden /> Add policy
            </Button>
          ) : null
        }
      />
      {editing === "new" ? <PolicyForm orgId={orgId} onClose={() => setEditing(null)} /> : null}
      {list.isError ? (
        <ErrorState message={errorMessage(list.error)} onRetry={() => list.refetch()} />
      ) : !list.data ? (
        <Skeleton className="h-40 w-full" />
      ) : list.data.length === 0 ? (
        editing === "new" ? null : (
          <Panel>
            <EmptyState
              icon={ClipboardCheck}
              title="No policies yet"
              description="Nothing is enforced until you add one. The suggested set covers critical and high vulnerabilities, malicious packages, secrets and pinned versions."
              action={
                canEdit ? (
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={starter.isPending}
                    onClick={() => starter.mutate(undefined, { onError: failed })}
                  >
                    Add the suggested set
                  </Button>
                ) : null
              }
            />
          </Panel>
        )
      ) : (
        <Panel className="divide-y">
          {list.data.map((p) =>
            p.id === editing ? (
              <PolicyForm key={p.id} orgId={orgId} policy={p} onClose={() => setEditing(null)} />
            ) : (
              row(p)
            ),
          )}
        </Panel>
      )}
      {canEdit ? <Tokens orgId={orgId} /> : null}
    </div>
  );
}

function PolicyForm({
  orgId,
  policy,
  onClose,
}: {
  orgId: string | null;
  policy?: Policy;
  onClose: () => void;
}) {
  const save = useSavePolicy(orgId);
  const [form, setForm] = useState<PolicyInput>(
    policy ?? {
      name: "",
      description: "",
      rule: "vulnerabilities",
      config: RULES.vulnerabilities.start,
      outcome: "fail",
      severity: "high",
      enabled: true,
    },
  );
  const [names, setNames] = useState(
    Array.isArray(form.config.packages) ? form.config.packages.join("\n") : "",
  );
  const set = (part: Partial<PolicyInput>) => setForm({ ...form, ...part });
  const setConfig = (part: Record<string, unknown>) =>
    set({ config: { ...form.config, ...part } });
  const c = form.config;

  const choices = (key: string, options: string[]) => (
    <fieldset className="flex flex-wrap gap-3">
      <legend className="sr-only">{key}</legend>
      {options.map((o) => {
        const chosen = (c[key] as string[]) ?? [];
        return (
          <Check
            key={o}
            label={o}
            checked={chosen.includes(o)}
            onChange={(on) =>
              setConfig({ [key]: options.filter((x) => (x === o ? on : chosen.includes(x))) })
            }
          />
        );
      })}
    </fieldset>
  );

  return (
    <form
      className="space-y-4 rounded-lg border bg-surface-raised px-4 py-4 text-sm"
      onSubmit={(e) => {
        e.preventDefault();
        const packages = names.split(/[\s,]+/).filter(Boolean);
        save.mutate(
          {
            ...form,
            id: policy?.id,
            config: form.rule === "packages" ? { ...c, packages } : c,
          },
          { onSuccess: onClose, onError: failed },
        );
      }}
    >
      <Row label="Name">
        <Input
          value={form.name}
          onChange={(e) => set({ name: e.target.value })}
          aria-label="Name"
          required
          maxLength={120}
          className="h-8 max-w-md text-sm"
        />
      </Row>
      <Row label="Description">
        <Input
          value={form.description}
          onChange={(e) => set({ description: e.target.value })}
          aria-label="Description"
          maxLength={500}
          className="h-8 text-sm"
        />
      </Row>
      <Row label="Rule">
        <select
          aria-label="Rule"
          className={selectClass}
          value={form.rule}
          onChange={(e) => {
            const rule = e.target.value as PolicyRule;
            set({ rule, config: RULES[rule].start });
          }}
        >
          {Object.entries(RULES).map(([id, r]) => (
            <option key={id} value={id}>
              {r.label}
            </option>
          ))}
        </select>
      </Row>
      {form.rule === "vulnerabilities" ? (
        <Row label="Applies to">
          {choices("severities", ["critical", "high", "medium", "low", "unknown"])}
          <Check
            label="Include development dependencies"
            checked={!!c.include_dev}
            onChange={(include_dev) => setConfig({ include_dev })}
          />
          <Check
            label="Only if a fixed version exists"
            checked={!!c.only_fixable}
            onChange={(only_fixable) => setConfig({ only_fixable })}
          />
        </Row>
      ) : form.rule === "code" || form.rule === "containers" ? (
        <Row label="Applies to">{choices("severities", ["high", "medium", "low"])}</Row>
      ) : form.rule === "malicious_packages" ? (
        <Row label="Trust levels">
          {choices("levels", ["confirmed", "strong", "potential"])}
          <p className="text-xs text-muted-foreground">
            Levels below confirmed are hints and can be wrong; “needs review” suits them better.
          </p>
        </Row>
      ) : form.rule === "secrets" ? (
        <Row label="Applies to">
          <Check
            label="Include generic patterns, which are often false alarms"
            checked={!!c.include_generic}
            onChange={(include_generic) => setConfig({ include_generic })}
          />
        </Row>
      ) : form.rule === "risk_score" ? (
        <Row label="Highest allowed">
          <Input
            type="number"
            min={0}
            max={99}
            aria-label="Highest allowed score"
            value={String(c.max_score)}
            onChange={(e) => setConfig({ max_score: Number(e.target.value) })}
            className="h-8 w-24 text-sm"
          />
        </Row>
      ) : form.rule === "packages" ? (
        <Row label="Packages">
          <select
            aria-label="Meaning of the list"
            className={selectClass}
            value={String(c.mode)}
            onChange={(e) => setConfig({ mode: e.target.value })}
          >
            <option value="never">Never allow these</option>
            <option value="only">Allow only these</option>
          </select>
          <textarea
            aria-label="Package names, one per line"
            value={names}
            onChange={(e) => setNames(e.target.value)}
            rows={4}
            placeholder={"left-pad\n@acme/*\npypi:requests"}
            className="w-full max-w-md rounded-md border bg-background px-2 py-1 font-mono text-xs"
          />
          <Check
            label="Direct dependencies only"
            checked={!!c.direct_only}
            onChange={(direct_only) => setConfig({ direct_only })}
          />
        </Row>
      ) : form.rule === "licenses" ? (
        <Row label="Setting">
          <p className="text-xs text-muted-foreground">
            Which licences are allowed is set under{" "}
            <Link href="/licences" className="text-signal hover:underline">
              Licence policy
            </Link>
            . Licences marked “review” there need review here too.
          </p>
        </Row>
      ) : null}
      <Row label="If violated">
        <div className="flex flex-wrap gap-2">
          <select
            aria-label="Result if violated"
            className={selectClass}
            value={form.outcome}
            onChange={(e) => set({ outcome: e.target.value as PolicyInput["outcome"] })}
          >
            <option value="fail">Fail</option>
            <option value="review">Needs review</option>
          </select>
          <select
            aria-label="Severity"
            className={selectClass}
            value={form.severity}
            onChange={(e) => set({ severity: e.target.value as PolicyInput["severity"] })}
          >
            {["critical", "high", "medium", "low"].map((s) => (
              <option key={s} value={s}>
                {s} severity
              </option>
            ))}
          </select>
        </div>
      </Row>
      <div className="flex gap-2">
        <Button type="submit" size="sm" disabled={save.isPending}>
          Save policy
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={onClose}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-2 sm:grid-cols-[8rem_1fr]">
      <span className="pt-1 text-xs text-muted-foreground">{label}</span>
      <div className="space-y-2">{children}</div>
    </div>
  );
}

function Check({
  label,
  checked,
  onChange,
}: {
  label: string;
  checked: boolean;
  onChange: (on: boolean) => void;
}) {
  return (
    <label className="flex items-center gap-2 text-sm">
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className="accent-[var(--signal)]"
      />
      {label}
    </label>
  );
}

function Tokens({ orgId }: { orgId: string | null }) {
  const tokens = useCiTokens(orgId, true);
  const create = useCreateCiToken(orgId);
  const revoke = useRevokeCiToken(orgId);
  const [name, setName] = useState("");
  const [made, setMade] = useState<string | null>(null);
  return (
    <Section
      title="CI tokens"
      description="Let a build upload its source, wait for the scan and stop if a policy fails, using cli/supplyguard_ci.py. A token can do nothing else and lasts 90 days."
    >
      <Panel className="divide-y">
        {tokens.data?.map((t) => (
          <div key={t.id} className="flex items-center justify-between gap-3 px-4 py-2 text-sm">
            <span className="min-w-0 truncate">
              {t.name} <span className="font-mono text-xs text-muted-foreground">{t.prefix}…</span>
            </span>
            <span className="flex items-center gap-3 text-xs text-muted-foreground">
              {t.last_used_at ? `Used ${dateTime(t.last_used_at)}` : "Never used"} · Expires{" "}
              {dateTime(t.expires_at)}
              <Button
                size="sm"
                variant="ghost"
                disabled={revoke.isPending}
                onClick={() => revoke.mutate(t.id, { onError: failed })}
              >
                Revoke
              </Button>
            </span>
          </div>
        ))}
        {tokens.isError ? (
          <p className="px-4 py-3 text-sm text-sev-critical">{errorMessage(tokens.error)}</p>
        ) : null}
        <form
          className="flex gap-2 px-4 py-3"
          onSubmit={(e) => {
            e.preventDefault();
            create.mutate(
              { name: name.trim(), days: 90 },
              {
                onSuccess: (t) => {
                  setMade(t.token);
                  setName("");
                },
                onError: failed,
              },
            );
          }}
        >
          <Input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Name, such as the pipeline"
            aria-label="Token name"
            maxLength={80}
            className="h-8 max-w-xs text-sm"
          />
          <Button
            type="submit"
            size="sm"
            variant="outline"
            disabled={!name.trim() || create.isPending}
          >
            Create token
          </Button>
        </form>
        {made ? (
          <div className="space-y-2 px-4 py-3">
            <p className="text-xs text-muted-foreground">
              Store it as a secret in your CI system. It is shown only now.
            </p>
            <CopyField label="Token" value={made} />
          </div>
        ) : null}
      </Panel>
    </Section>
  );
}
