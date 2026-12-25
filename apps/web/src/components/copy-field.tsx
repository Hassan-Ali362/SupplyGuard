"use client";

import { Copy } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";

export function CopyField({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center gap-2 text-xs">
      <span className="w-24 shrink-0 text-muted-foreground">{label}</span>
      <code className="min-w-0 flex-1 overflow-x-auto rounded border bg-background px-2 py-1 font-mono whitespace-nowrap">
        {value}
      </code>
      <Button
        type="button"
        size="icon-sm"
        variant="ghost"
        aria-label={`Copy ${label}`}
        onClick={() =>
          navigator.clipboard.writeText(value).then(
            () => toast.success(`${label} copied`),
            () => toast.error("Copying is blocked here; select the text instead"),
          )
        }
      >
        <Copy aria-hidden />
      </Button>
    </div>
  );
}
