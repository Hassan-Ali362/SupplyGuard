"use client";

import { X } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { ErrorState, PageHeader, Panel, Section } from "@/components/page";
import { LICENSES } from "@/components/scanner-results";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { errorMessage } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useCurrentOrg, useLicensePolicy, useSaveLicensePolicy } from "@/lib/queries";
import type { LicenseAction, LicenseCategory, LicensePolicy } from "@/lib/types";
import { cn } from "@/lib/utils";

const EXAMPLES: Record<LicenseCategory, string> = {
  permissive: "MIT, Apache-2.0, BSD, ISC",
  weak_copyleft: "LGPL, MPL, EPL",
  strong_copyleft: "GPL, EUPL",
  network_copyleft: "AGPL, SSPL, OSL",
  unrecognised: "A licence is given, but SupplyGuard doesn’t know it",
  unknown: "Syft found no licence; common for Python, Go and Rust lockfiles",
};
const ORDER = Object.keys(EXAMPLES) as LicenseCategory[];

// Only a starting point for the form: nothing is judged until a policy is saved.
const STARTING_RULES: Record<LicenseCategory, LicenseAction> = {
  permissive: "allow",
  weak_copyleft: "review",
  strong_copyleft: "review",
  network_copyleft: "review",
  unrecognised: "review",
  unknown: "review",
};

const ACTIONS: { id: LicenseAction; label: string }[] = [
  { id: "allow", label: "Allow" },
  { id: "review", label: "Review" },
  { id: "deny", label: "Don’t allow" },
];

export default function LicencesPage() {
  const current = useCurrentOrg();
  const orgId = current?.org.id ?? null;
  const policy = useLicensePolicy(orgId);
  const canEdit = current?.role === "owner" || current?.role === "admin";
  return (
    <div className="space-y-6">
      <PageHeader
        title="Licence policy"
        description="Which licences your components may use. Scans you already have are judged by it too."
      />
      {policy.isError ? (
        <ErrorState message={errorMessage(policy.error)} onRetry={() => policy.refetch()} />
      ) : !policy.data ? (
        <Skeleton className="h-64 w-full" />
      ) : (
        <PolicyForm
          key={`${orgId}-${policy.data.updated_at}`}
          orgId={orgId}
          policy={policy.data}
          canEdit={canEdit}
        />
      )}
    </div>
  );
}

function ActionPicker({
  label,
  value,
  onChange,
  disabled,
}: {
  label: string;
  value: LicenseAction;
  onChange: (value: LicenseAction) => void;
  disabled: boolean;
}) {
  return (
    <div className="flex shrink-0 gap-1" role="group" aria-label={label}>
      {ACTIONS.map((a) => (
        <button
          key={a.id}
          type="button"
          disabled={disabled}
          aria-pressed={value === a.id}
          onClick={() => onChange(a.id)}
          className={cn(
            "rounded-md border px-2 py-1 text-xs transition-colors",
            value === a.id
              ? "border-signal/40 bg-signal/10 text-foreground"
              : "text-muted-foreground enabled:hover:text-foreground",
          )}
        >
          {a.label}
        </button>
      ))}
    </div>
  );
}

function PolicyForm({
  orgId,
  policy,
  canEdit,
}: {
  orgId: string | null;
  policy: LicensePolicy;
  canEdit: boolean;
}) {
  const [rules, setRules] = useState(policy.rules ?? STARTING_RULES);
  const [exceptions, setExceptions] = useState(policy.exceptions);
  const [added, setAdded] = useState("");
  const save = useSaveLicensePolicy(orgId);
  const store = (next: Pick<LicensePolicy, "rules" | "exceptions"> | null, done: string) =>
    save.mutate(next, {
      onSuccess: () => toast.success(done),
      onError: (err) => toast.error(errorMessage(err)),
    });

  return (
    <form
      className="space-y-6"
      onSubmit={(e) => {
        e.preventDefault();
        store({ rules, exceptions }, "Licence policy saved");
      }}
    >
      <p className="text-sm text-muted-foreground">
        {policy.configured
          ? `Last changed ${dateTime(policy.updated_at)}.`
          : "No policy is saved yet, so nothing is judged. The choices below are only a suggestion."}
        {canEdit ? "" : " Only owners and admins can change it."}
      </p>
      <Section
        title="Licence groups"
        description="If a component offers a choice of licences, the mildest result counts; if several apply together, the strictest does."
      >
        <Panel className="divide-y">
          {ORDER.map((c) => (
            <div key={c} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-4 py-3">
              <div>
                <p className="text-sm">{LICENSES[c]}</p>
                <p className="text-xs text-muted-foreground">{EXAMPLES[c]}</p>
              </div>
              <ActionPicker
                label={LICENSES[c]}
                value={rules[c]}
                disabled={!canEdit}
                onChange={(a) => setRules({ ...rules, [c]: a })}
              />
            </div>
          ))}
        </Panel>
      </Section>
      <Section
        title="Exceptions"
        description="Single licences that are treated differently from their group, by SPDX id such as LGPL-2.1-only."
      >
        <Panel className="divide-y">
          {Object.entries(exceptions).map(([id, action]) => (
            <div key={id} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-4 py-2">
              <span className="font-mono text-xs">{id}</span>
              <div className="flex items-center gap-2">
                <ActionPicker
                  label={id}
                  value={action}
                  disabled={!canEdit}
                  onChange={(a) => setExceptions({ ...exceptions, [id]: a })}
                />
                {canEdit ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={`Remove the exception for ${id}`}
                    onClick={() =>
                      setExceptions(
                        Object.fromEntries(Object.entries(exceptions).filter(([k]) => k !== id)),
                      )
                    }
                  >
                    <X aria-hidden />
                  </Button>
                ) : null}
              </div>
            </div>
          ))}
          {canEdit ? (
            <div className="flex gap-2 px-4 py-3">
              <Input
                value={added}
                onChange={(e) => setAdded(e.target.value)}
                placeholder="Licence id"
                aria-label="Licence id"
                maxLength={128}
                className="h-8 w-56 text-sm"
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={!added.trim() || added.trim().toLowerCase() in exceptions}
                onClick={() => {
                  setExceptions({ ...exceptions, [added.trim().toLowerCase()]: "review" });
                  setAdded("");
                }}
              >
                Add exception
              </Button>
            </div>
          ) : Object.keys(exceptions).length === 0 ? (
            <p className="px-4 py-3 text-sm text-muted-foreground">None.</p>
          ) : null}
        </Panel>
      </Section>
      {canEdit ? (
        <div className="flex gap-2">
          <Button type="submit" disabled={save.isPending}>
            Save policy
          </Button>
          {policy.configured ? (
            <Button
              type="button"
              variant="outline"
              disabled={save.isPending}
              onClick={() => store(null, "Licence policy removed")}
            >
              Remove policy
            </Button>
          ) : null}
        </div>
      ) : null}
    </form>
  );
}
