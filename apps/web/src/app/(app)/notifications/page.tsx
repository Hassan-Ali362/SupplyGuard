"use client";

import { Bell, CircleAlert, Info, TriangleAlert } from "lucide-react";
import Link from "next/link";

import { EmptyState, ErrorState, PageHeader, Panel } from "@/components/page";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { errorMessage } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useMarkNotificationsSeen, useNotifications, useOrgId } from "@/lib/queries";
import { cn } from "@/lib/utils";

const LEVEL = {
  critical: { icon: CircleAlert, tone: "text-sev-critical", label: "Critical" },
  warning: { icon: TriangleAlert, tone: "text-sev-medium", label: "Warning" },
  info: { icon: Info, tone: "text-muted-foreground", label: "Information" },
};

export default function NotificationsPage() {
  const orgId = useOrgId();
  const list = useNotifications(orgId);
  const seen = useMarkNotificationsSeen(orgId);
  return (
    <div className="space-y-6">
      <PageHeader
        title="Notifications"
        description="What got worse since the scan before: new severe findings, suspicious packages, secrets, failing policies and a rising score."
        actions={
          list.data?.unread ? (
            <Button
              size="sm"
              variant="outline"
              disabled={seen.isPending}
              onClick={() => seen.mutate(undefined)}
            >
              Mark all as read
            </Button>
          ) : null
        }
      />
      {list.isError ? (
        <ErrorState message={errorMessage(list.error)} onRetry={() => list.refetch()} />
      ) : !list.data ? (
        <Skeleton className="h-40 w-full" />
      ) : list.data.items.length === 0 ? (
        <Panel>
          <EmptyState
            icon={Bell}
            title="Nothing to report"
            description="Notifications appear when a scan finds something its predecessor did not."
          />
        </Panel>
      ) : (
        <Panel>
          <ul className="divide-y">
            {list.data.items.map((n) => {
              const { icon: Icon, tone, label } = LEVEL[n.level];
              return (
                <li key={n.id} className="flex gap-3 px-4 py-3">
                  <Icon className={cn("mt-0.5 size-4 shrink-0", tone)} aria-label={label} />
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                      <Link
                        href={`/scans/${n.scan_id}`}
                        className={cn("text-sm hover:underline", n.unread && "font-medium")}
                      >
                        {n.title}
                      </Link>
                      <span className="text-xs text-muted-foreground">
                        {n.unread ? "New · " : ""}
                        {dateTime(n.created_at)}
                      </span>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      <Link href={`/repositories/${n.repository_id}`} className="hover:underline">
                        {n.repository}
                      </Link>
                    </p>
                    {n.details.length ? (
                      <ul className="text-xs break-words text-muted-foreground">
                        {n.details.map((d) => (
                          <li key={d}>{d}</li>
                        ))}
                      </ul>
                    ) : null}
                  </div>
                </li>
              );
            })}
          </ul>
        </Panel>
      )}
    </div>
  );
}
