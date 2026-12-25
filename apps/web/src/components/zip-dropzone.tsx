"use client";

import { FileArchive, Upload, X } from "lucide-react";
import { useRef, useState } from "react";

import { bytes } from "@/lib/format";
import { cn } from "@/lib/utils";

/** Server-enforced limit (SG_MAX_UPLOAD_BYTES). Checked here only for fast feedback. */
const MAX_UPLOAD_BYTES = 200 * 1024 * 1024;

/** Server-enforced limit (SG_MAX_IMAGE_BYTES). */
const MAX_IMAGE_BYTES = 1024 * 1024 * 1024;

export type UploadKind = "zip" | "image";
const KINDS = {
  zip: { extension: ".zip", accept: ".zip,application/zip", limit: MAX_UPLOAD_BYTES, prompt: "Drop a .zip archive" },
  image: { extension: ".tar", accept: ".tar,application/x-tar", limit: MAX_IMAGE_BYTES, prompt: "Drop an exported image (.tar)" },
};

export function validateUpload(file: File, kind: UploadKind = "zip"): string | null {
  const { extension, limit } = KINDS[kind];
  if (!file.name.toLowerCase().endsWith(extension)) return `Choose a ${extension} file`;
  if (file.size === 0) return "This file is empty";
  if (file.size > limit) return `Files are limited to ${bytes(limit)}`;
  return null;
}

export function ZipDropzone({
  file,
  onChange,
  disabled,
  kind = "zip",
}: {
  kind?: UploadKind;
  file: File | null;
  onChange: (file: File | null) => void;
  disabled?: boolean;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  if (file) {
    return (
      <div className="flex items-center justify-between gap-3 rounded-lg border bg-surface-raised px-4 py-3">
        <div className="flex min-w-0 items-center gap-3">
          <FileArchive className="size-5 shrink-0 text-signal" aria-hidden />
          <div className="min-w-0">
            <p className="truncate text-sm font-medium">{file.name}</p>
            <p className="text-xs text-muted-foreground">{bytes(file.size)}</p>
          </div>
        </div>
        {!disabled ? (
          <button
            type="button"
            onClick={() => onChange(null)}
            className="rounded p-1 text-muted-foreground hover:bg-accent hover:text-foreground"
            aria-label="Remove file"
          >
            <X className="size-4" />
          </button>
        ) : null}
      </div>
    );
  }

  return (
    <button
      type="button"
      disabled={disabled}
      onClick={() => input.current?.click()}
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        const dropped = e.dataTransfer.files[0];
        if (dropped) onChange(dropped);
      }}
      className={cn(
        "flex w-full flex-col items-center gap-2 rounded-lg border border-dashed px-6 py-10 text-center transition-colors",
        dragging ? "border-signal bg-signal/5" : "hover:border-foreground/25 hover:bg-surface-raised",
      )}
    >
      <Upload className="size-5 text-muted-foreground" aria-hidden />
      <span className="text-sm">
        <span className="font-medium">{KINDS[kind].prompt}</span>{" "}
        <span className="text-muted-foreground">or click to browse</span>
      </span>
      <span className="text-xs text-subtle">Up to {bytes(KINDS[kind].limit)}</span>
      <input
        ref={input}
        type="file"
        accept={KINDS[kind].accept}
        className="sr-only"
        tabIndex={-1}
        onChange={(e) => onChange(e.target.files?.[0] ?? null)}
      />
    </button>
  );
}

export function UploadProgress({ fraction }: { fraction: number }) {
  const done = fraction >= 1;
  return (
    <div className="space-y-1.5" aria-live="polite">
      <div className="h-1 overflow-hidden rounded-full bg-muted">
        <div
          className="h-full bg-signal transition-[width] duration-200"
          style={{ width: `${Math.round(fraction * 100)}%` }}
        />
      </div>
      <p className="text-xs text-muted-foreground">
        {done
          ? "Uploaded. Validating the archive on the server…"
          : `Uploading… ${Math.round(fraction * 100)}%`}
      </p>
    </div>
  );
}
