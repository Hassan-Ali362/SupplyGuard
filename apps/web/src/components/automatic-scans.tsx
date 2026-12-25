"use client";

import { useState } from "react";
import { toast } from "sonner";

import { CopyField } from "@/components/copy-field";
import { Panel, Section } from "@/components/page";
import { Button } from "@/components/ui/button";
import { errorMessage } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useOrgId, useSetSchedule, useWebhook } from "@/lib/queries";
import type { RepositoryDetail, ScanSchedule } from "@/lib/types";

export function AutomaticScans({
  repo,
  canWrite,
  isAdmin,
}: {
  repo: RepositoryDetail;
  canWrite: boolean;
  isAdmin: boolean;
}) {
  const orgId = useOrgId();
  const schedule = useSetSchedule(orgId, repo.id);
  const webhook = useWebhook(orgId, repo.id);
  const [created, setCreated] = useState<{ path: string; secret: string } | null>(null);
  const failed = (err: unknown) => void toast.error(errorMessage(err));
  const github = repo.source_type === "github";
  return (
    <Section
      title="Automatic scans"
      description="New advisories appear for code that has not changed, so scanning regularly helps even then."
    >
      <Panel className="divide-y">
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div>
            <p className="text-sm">Schedule</p>
            <p className="text-xs text-muted-foreground">
              {repo.next_scan_at
                ? `Next scan ${dateTime(repo.next_scan_at)}, or when SupplyGuard next runs after that.`
                : github
                  ? "Fetches the latest commit and scans it."
                  : "Scans the last uploaded archive again."}
            </p>
          </div>
          <select
            aria-label="Schedule"
            value={repo.schedule}
            disabled={!canWrite || schedule.isPending}
            onChange={(e) => schedule.mutate(e.target.value as ScanSchedule, { onError: failed })}
            className="h-8 rounded-md border bg-background px-2 text-sm"
          >
            <option value="off">Off</option>
            <option value="daily">Every day</option>
            <option value="weekly">Every week</option>
          </select>
        </div>
        {github ? (
          <div className="space-y-3 px-4 py-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <p className="text-sm">
                  GitHub webhook {repo.webhook_enabled ? "is accepted" : "is off"}
                </p>
                <p className="max-w-xl text-xs text-muted-foreground">
                  Scans after each push to the watched branch. GitHub has to be able to reach this
                  server, which it cannot on a computer at home without a tunnel.
                </p>
              </div>
              {isAdmin ? (
                <div className="flex gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={webhook.enable.isPending}
                    onClick={() =>
                      webhook.enable.mutate(undefined, { onSuccess: setCreated, onError: failed })
                    }
                  >
                    {repo.webhook_enabled ? "Replace secret" : "Create secret"}
                  </Button>
                  {repo.webhook_enabled ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={webhook.disable.isPending}
                      onClick={() =>
                        webhook.disable.mutate(undefined, {
                          onSuccess: () => setCreated(null),
                          onError: failed,
                        })
                      }
                    >
                      Turn off
                    </Button>
                  ) : null}
                </div>
              ) : null}
            </div>
            {created ? (
              <div className="space-y-2">
                <p className="text-xs text-muted-foreground">
                  In the repository on GitHub, add a webhook with content type application/json and
                  only the push event. The secret is shown once.
                </p>
                <CopyField label="Payload URL" value={`${window.location.origin}${created.path}`} />
                <CopyField label="Secret" value={created.secret} />
              </div>
            ) : null}
          </div>
        ) : null}
      </Panel>
    </Section>
  );
}
