import { CircleAlert, CircleCheck, CircleDashed, CircleX, LoaderCircle } from "lucide-react";

import type { ScanStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

const STYLES: Record<ScanStatus, { label: string; className: string; Icon: typeof CircleCheck }> = {
  queued: { label: "Queued", className: "text-muted-foreground", Icon: CircleDashed },
  running: { label: "Running", className: "text-signal", Icon: LoaderCircle },
  completed: { label: "Completed", className: "text-ok", Icon: CircleCheck },
  partial: { label: "Partial results", className: "text-sev-medium", Icon: CircleAlert },
  failed: { label: "Failed", className: "text-sev-critical", Icon: CircleX },
};

export function ScanStatusBadge({
  status,
  stage,
  className,
}: {
  status: ScanStatus;
  stage?: string | null;
  className?: string;
}) {
  const { label, className: tone, Icon } = STYLES[status];
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-xs font-medium", tone, className)}>
      <Icon className={cn("size-3.5", status === "running" && "animate-spin")} aria-hidden />
      {label}
      {status === "running" && stage ? (
        <span className="font-normal text-muted-foreground">· {stage}</span>
      ) : null}
    </span>
  );
}
