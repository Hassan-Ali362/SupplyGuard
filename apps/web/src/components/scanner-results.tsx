"use client";

import { Download } from "lucide-react";
import { useDeferredValue, useState } from "react";

import { PAGE_SIZE, Pager } from "@/components/findings-table";
import { Panel, Section } from "@/components/page";
import { SeverityBadge, severityLabel } from "@/components/severity";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { errorMessage } from "@/lib/api";
import { qs, useOrgId, useScanCode, useScanContainers, useScanSbom, useScanSecrets } from "@/lib/queries";
import type { LicenseCategory, ScanDetail } from "@/lib/types";
import { cn } from "@/lib/utils";

export const missing = (status: string) => status === "failed" || status === "unavailable";

export function Message({ children, error }: { children: React.ReactNode; error?: boolean }) {
  return (
    <p className={cn("px-4 py-6 text-center text-sm text-muted-foreground", error && "text-sev-critical")}>
      {children}
    </p>
  );
}

export function SecretsSection({ scan }: { scan: ScanDetail }) {
  const summary = scan.summary.secrets!;
  const [page, setPage] = useState(0);
  const secrets = useScanSecrets(
    useOrgId(),
    scan.id,
    qs({ limit: PAGE_SIZE, offset: page * PAGE_SIZE }),
  );
  const items = secrets.data?.items;
  return (
    <Section
      title={summary.findings ? `Possible secrets (${summary.findings.toLocaleString()})` : "Possible secrets"}
      description="Pattern matches in this snapshot’s files; git history is not scanned. Values are never stored or shown, and a match isn’t proof that a credential is live."
    >
      <Panel>
        {missing(summary.status) ? (
          <Message>Secrets were not checked in this scan, so some may be present.</Message>
        ) : secrets.isError ? (
          <Message error>{errorMessage(secrets.error)}</Message>
        ) : !items ? (
          <Message>Loading…</Message>
        ) : items.length === 0 ? (
          <Message>No secret patterns matched.</Message>
        ) : (
          <>
            <ul className={cn("divide-y", secrets.isFetching && "opacity-60")}>
              {items.map((s) => (
                <li
                  key={s.id}
                  className="grid gap-x-4 gap-y-1 px-4 py-3 md:grid-cols-[minmax(0,1.2fr)_minmax(0,1.4fr)_120px]"
                >
                  <p className="truncate font-mono text-[13px]" title={`${s.path}:${s.start_line}`}>
                    {s.path}
                    <span className="text-muted-foreground">:{s.start_line}</span>
                  </p>
                  <div className="min-w-0">
                    <p className="font-mono text-xs">{s.rule_id}</p>
                    <p className="text-xs text-muted-foreground">{s.description}</p>
                  </div>
                  <p className="text-xs text-muted-foreground md:text-right">
                    {s.confidence === "specific" ? "Known format" : "Generic pattern"}
                  </p>
                </li>
              ))}
            </ul>
            <p className="border-t px-4 py-3 text-xs text-muted-foreground">
              If a match is a real credential, revoke or rotate it first. Deleting the line doesn’t
              help on its own, because the value stays in git history.
            </p>
          </>
        )}
        <Pager page={page} total={secrets.data?.total ?? 0} onPage={setPage} />
      </Panel>
    </Section>
  );
}

const LEVELS = ["high", "medium", "low"] as const;

export function CodeSection({ scan }: { scan: ScanDetail }) {
  const summary = scan.summary.code!;
  const [severity, setSeverity] = useState<(typeof LEVELS)[number] | null>(null);
  const [page, setPage] = useState(0);
  const code = useScanCode(
    useOrgId(),
    scan.id,
    qs({ severity, limit: PAGE_SIZE, offset: page * PAGE_SIZE }),
  );
  const items = code.data?.items;
  const nothing = summary.files_scanned
    ? "No rule matched. The rules cover common mistakes only, so this isn’t proof that the code is safe."
    : "No JavaScript, TypeScript or Python files to check.";
  return (
    <Section
      title={summary.findings ? `Possible code weaknesses (${summary.findings.toLocaleString()})` : "Possible code weaknesses"}
      description={`SupplyGuard’s own Semgrep rules for JavaScript, TypeScript and Python; other languages aren’t checked.${
        summary.files_scanned !== undefined
          ? ` ${summary.files_scanned.toLocaleString()} files scanned.`
          : ""
      } Each match needs a person to confirm it.`}
      actions={
        summary.findings ? (
          <div className="flex shrink-0 gap-1" role="group" aria-label="Filter by severity">
            {LEVELS.filter((s) => summary.by_severity?.[s]).map((s) => (
              <button
                key={s}
                type="button"
                aria-pressed={severity === s}
                onClick={() => {
                  setSeverity(severity === s ? null : s);
                  setPage(0);
                }}
                className={cn(
                  "tnum rounded-md border px-2 py-1 text-xs transition-colors",
                  severity === s
                    ? "border-signal/40 bg-signal/10 text-foreground"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                {severityLabel(s)} {summary.by_severity?.[s]}
              </button>
            ))}
          </div>
        ) : null
      }
    >
      <Panel>
        {missing(summary.status) ? (
          <Message>Source code was not checked in this scan.</Message>
        ) : code.isError ? (
          <Message error>{errorMessage(code.error)}</Message>
        ) : !items ? (
          <Message>Loading…</Message>
        ) : items.length === 0 ? (
          <Message>{nothing}</Message>
        ) : (
          <ul className={cn("divide-y", code.isFetching && "opacity-60")}>
            {items.map((f) => (
              <li key={f.id} className="space-y-2 px-4 py-3">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <SeverityBadge severity={f.severity} />
                  <span className="text-sm font-medium">{f.title}</span>
                  <span className="min-w-0 truncate font-mono text-xs text-muted-foreground" title={f.path}>
                    {f.path}:{f.start_line}
                  </span>
                </div>
                <p className="text-sm text-muted-foreground">{f.message}</p>
                {f.snippet?.length ? (
                  <pre className="overflow-x-auto rounded-md border bg-surface-raised px-3 py-2 font-mono text-xs">
                    {f.snippet.map((line, i) => (
                      <div key={i}>
                        <span className="tnum mr-3 text-subtle select-none">{f.start_line + i}</span>
                        {line}
                      </div>
                    ))}
                  </pre>
                ) : null}
                <p className="text-sm">
                  <span className="text-muted-foreground">Fix: </span>
                  {f.remediation}
                </p>
                <p className="font-mono text-xs text-muted-foreground">
                  {[f.rule_id, f.cwe, `${f.confidence} confidence`].filter(Boolean).join(" · ")}
                </p>
              </li>
            ))}
          </ul>
        )}
        <Pager page={page} total={code.data?.total ?? 0} onPage={setPage} />
      </Panel>
    </Section>
  );
}

export const LICENSES: Record<LicenseCategory, string> = {
  network_copyleft: "Network copyleft",
  strong_copyleft: "Strong copyleft",
  weak_copyleft: "Weak copyleft",
  permissive: "Permissive",
  unrecognised: "Unrecognised",
  unknown: "No licence data",
};

export function SbomSection({ scan }: { scan: ScanDetail }) {
  const summary = scan.summary.sbom!;
  const orgId = useOrgId();
  const [q, setQ] = useState("");
  const [category, setCategory] = useState<LicenseCategory | null>(null);
  const [page, setPage] = useState(0);
  const deferredQ = useDeferredValue(q);
  const sbom = useScanSbom(
    orgId,
    scan.id,
    qs({
      q: deferredQ.trim() || undefined,
      license_category: category,
      limit: PAGE_SIZE,
      offset: page * PAGE_SIZE,
    }),
  );
  const items = sbom.data?.items;
  const counts = Object.entries(summary.by_license_category ?? {}) as [LicenseCategory, number][];

  return (
    <Section
      title={
        summary.components !== undefined
          ? `Software bill of materials (${summary.components.toLocaleString()})`
          : "Software bill of materials"
      }
      description="Every component Syft found, in any ecosystem. Being listed here doesn’t mean it was checked for vulnerabilities. Licence groups are an automated aid, not legal advice."
      actions={
        missing(summary.status) ? null : (
          <div className="flex shrink-0 gap-2">
            {(["cyclonedx", "spdx"] as const).map((format) => (
              <a
                key={format}
                href={`/api/v1/orgs/${orgId}/scans/${scan.id}/sbom/export?format=${format}`}
                download
                className="inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs text-muted-foreground transition-colors hover:text-foreground"
              >
                <Download className="size-3.5" aria-hidden />
                {format === "spdx" ? "SPDX" : "CycloneDX"}
              </a>
            ))}
          </div>
        )
      }
    >
      {missing(summary.status) ? (
        <Panel>
          <Message>The SBOM could not be generated for this scan.</Message>
        </Panel>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <Input
              value={q}
              onChange={(e) => {
                setQ(e.target.value);
                setPage(0);
              }}
              placeholder="Component or licence"
              aria-label="Search components"
              maxLength={100}
              className="h-8 w-56 text-sm"
            />
            <div className="flex flex-wrap gap-1" role="group" aria-label="Filter by licence group">
              {counts.map(([c, n]) => (
                <button
                  key={c}
                  type="button"
                  aria-pressed={category === c}
                  onClick={() => {
                    setCategory(category === c ? null : c);
                    setPage(0);
                  }}
                  className={cn(
                    "tnum rounded-md border px-2 py-1 text-xs transition-colors",
                    category === c
                      ? "border-signal/40 bg-signal/10 text-foreground"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {LICENSES[c]} {n.toLocaleString()}
                </button>
              ))}
            </div>
          </div>
          <Panel>
            {sbom.isError ? (
              <Message error>{errorMessage(sbom.error)}</Message>
            ) : !items ? (
              <Message>Loading…</Message>
            ) : items.length === 0 ? (
              <Message>
                {q || category ? "No components match these filters." : "Syft found no components."}
              </Message>
            ) : (
              <Table className={cn(sbom.isFetching && "opacity-60")}>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead className="pl-4">Component</TableHead>
                    <TableHead>Type</TableHead>
                    <TableHead>Licence</TableHead>
                    <TableHead className="pr-4">Found in</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((c) => (
                    <TableRow key={c.id}>
                      <TableCell className="max-w-[320px] truncate pl-4 font-mono text-xs" title={c.purl ?? c.name}>
                        {c.name}
                        {c.version ? <span className="text-muted-foreground">@{c.version}</span> : null}
                      </TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        {c.package_type ?? c.kind}
                      </TableCell>
                      <TableCell className="max-w-[220px] truncate text-xs" title={LICENSES[c.license_category]}>
                        {c.licenses.length ? (
                          c.licenses.join(", ")
                        ) : (
                          <span className="text-muted-foreground">{LICENSES.unknown}</span>
                        )}
                      </TableCell>
                      <TableCell
                        className="max-w-[260px] truncate pr-4 font-mono text-xs text-muted-foreground"
                        title={c.locations.join("\n")}
                      >
                        {c.locations[0] ?? "—"}
                        {c.locations.length > 1 ? ` +${c.locations.length - 1}` : ""}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
            <Pager page={page} total={sbom.data?.total ?? 0} onPage={setPage} />
          </Panel>
        </>
      )}
    </Section>
  );
}

export function ContainersSection({ scan }: { scan: ScanDetail }) {
  const summary = scan.summary.containers!;
  const [page, setPage] = useState(0);
  const query = qs({ limit: PAGE_SIZE, offset: page * PAGE_SIZE });
  const found = useScanContainers(useOrgId(), scan.id, query);
  const items = found.data?.items;
  if (!summary.image && !summary.files) return null; // no container files in this repository
  return (
    <Section
      title={summary.findings ? `Container settings (${summary.findings.toLocaleString()})` : "Container settings"}
      description={
        summary.image
          ? "The image’s own settings. They are separate from the packages inside it, and are not part of a score."
          : `Fixed checks of ${summary.files} Dockerfile and Compose ${summary.files === 1 ? "file" : "files"}. Base images are judged by their name only, not downloaded; to check the packages inside, upload the built image.`
      }
    >
      {summary.base_images.length ? (
        <Panel className="divide-y">
          {summary.base_images.slice(0, 20).map((b, i) => (
            <div key={i} className="flex flex-wrap items-center justify-between gap-x-4 px-4 py-2 text-xs">
              <span className="min-w-0 truncate font-mono" title={b.image}>
                {b.image}
              </span>
              <span className="text-muted-foreground">
                {b.path}:{b.line}
                {b.pinned ? " · pinned by digest" : ""}
                {b.ended ? <span className="text-sev-high"> · support ended {b.ended}</span> : null}
              </span>
            </div>
          ))}
        </Panel>
      ) : null}
      <Panel>
        {found.isError ? (
          <Message error>{errorMessage(found.error)}</Message>
        ) : !items ? (
          <Message>Loading…</Message>
        ) : items.length === 0 ? (
          <Message>No rule matched.</Message>
        ) : (
          <ul className={cn("divide-y", found.isFetching && "opacity-60")}>
            {items.map((f) => (
              <li key={f.id} className="space-y-1.5 px-4 py-3">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <SeverityBadge severity={f.severity} />
                  <span className="text-sm font-medium">{f.title}</span>
                  {f.line ? (
                    <span className="min-w-0 truncate font-mono text-xs text-muted-foreground" title={f.path}>
                      {f.path}:{f.line}
                    </span>
                  ) : null}
                </div>
                <p className="text-sm break-words text-muted-foreground">{f.message}</p>
                <p className="text-sm">
                  <span className="text-muted-foreground">Fix: </span>
                  {f.remediation}
                </p>
              </li>
            ))}
          </ul>
        )}
        <Pager page={page} total={found.data?.total ?? 0} onPage={setPage} />
      </Panel>
    </Section>
  );
}
