"use client";

import { FileArchive, FolderGit2, GitBranch, Plus, X } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Fragment } from "react";

import { EmptyState, ErrorState, PageHeader, Panel } from "@/components/page";
import { ScanStatusBadge } from "@/components/scan-status";
import { RiskScore } from "@/components/risk";
import { SeverityCounts } from "@/components/severity";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { errorMessage } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { isActive, useOrgId, useRepositories } from "@/lib/queries";
import type { Repository } from "@/lib/types";

const FILTERS: Record<string, { label: string; match: (r: Repository) => boolean }> = {
  failed: { label: "Latest scan failed", match: (r) => r.latest_scan?.status === "failed" },
  active: { label: "Scan in progress", match: (r) => isActive(r.latest_scan?.status) },
};

export function RepositoryList() {
  const router = useRouter();
  const filterKey = useSearchParams().get("status");
  const filter = filterKey ? FILTERS[filterKey] : undefined;
  const orgId = useOrgId();
  const repos = useRepositories(orgId);
  const rows = repos.data?.filter((r) => (filter ? filter.match(r) : true));

  return (
    <div className="space-y-6">
      <PageHeader
        title="Repositories"
        description="Each repository keeps its full history of scan snapshots."
        actions={
          <Button asChild size="sm">
            <Link href="/repositories/new">
              <Plus aria-hidden /> Add repository
            </Link>
          </Button>
        }
      />

      {filter ? (
        <div className="flex items-center gap-2 text-sm">
          <span className="text-muted-foreground">Filtered:</span>
          <button
            onClick={() => router.replace("/repositories")}
            className="inline-flex items-center gap-1 rounded-md border bg-surface px-2 py-0.5 hover:bg-surface-raised"
          >
            {filter.label} <X className="size-3.5" aria-label="Clear filter" />
          </button>
        </div>
      ) : null}

      {repos.isError ? (
        <ErrorState message={errorMessage(repos.error)} onRetry={() => repos.refetch()} />
      ) : null}

      <Panel>
        {repos.isPending ? (
          <div className="space-y-3 p-4">
            {Array.from({ length: 4 }, (_, i) => (
              <Skeleton key={i} className="h-5 w-full" />
            ))}
          </div>
        ) : rows && rows.length === 0 ? (
          <EmptyState
            icon={FolderGit2}
            title={filter ? "No matching repositories" : "No repositories yet"}
            description={
              filter
                ? "No repository's latest scan matches this filter."
                : "Upload a ZIP archive or import a public GitHub repository."
            }
            action={
              filter ? undefined : (
                <Button asChild size="sm">
                  <Link href="/repositories/new">Add repository</Link>
                </Button>
              )
            }
          />
        ) : (
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="pl-4">Name</TableHead>
                <TableHead className="hidden sm:table-cell">Source</TableHead>
                <TableHead>Latest scan</TableHead>
                <TableHead className="hidden sm:table-cell">Known advisories</TableHead>
                <TableHead>Risk</TableHead>
                <TableHead className="hidden pr-4 text-right sm:table-cell">Last scanned</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows?.map((repo) => (
                <TableRow
                  key={repo.id}
                  className="cursor-pointer"
                  onClick={() => router.push(`/repositories/${repo.id}`)}
                >
                  <TableCell className="pl-4 font-medium whitespace-normal [overflow-wrap:anywhere] sm:whitespace-nowrap">
                    <Link href={`/repositories/${repo.id}`} onClick={(e) => e.stopPropagation()}>
                      {/* On a phone, a long name breaks after the slash first. */}
                      {repo.name.split("/").map((part, i) => (
                        <Fragment key={i}>
                          {i ? <>/<wbr /></> : null}
                          {part}
                        </Fragment>
                      ))}
                    </Link>
                  </TableCell>
                  <TableCell className="hidden sm:table-cell">
                    <SourceLabel repo={repo} />
                  </TableCell>
                  <TableCell>
                    {repo.latest_scan ? (
                      <ScanStatusBadge
                        status={repo.latest_scan.status}
                        stage={repo.latest_scan.current_stage}
                      />
                    ) : (
                      <span className="text-xs text-muted-foreground">Never scanned</span>
                    )}
                  </TableCell>
                  <TableCell className="hidden sm:table-cell">
                    <AdvisoryCell repo={repo} />
                  </TableCell>
                  <TableCell>
                    {repo.latest_scan?.risk_rating ? (
                      <RiskScore
                        score={repo.latest_scan.risk_score}
                        rating={repo.latest_scan.risk_rating}
                      />
                    ) : (
                      <span className="text-xs text-muted-foreground">—</span>
                    )}
                  </TableCell>
                  <TableCell className="hidden pr-4 text-right text-xs text-muted-foreground sm:table-cell">
                    {timeAgo(repo.latest_scan?.created_at)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Panel>
    </div>
  );
}

function AdvisoryCell({ repo }: { repo: Repository }) {
  const v = repo.latest_scan?.vulnerability_summary;
  if (!v) return <span className="text-xs text-muted-foreground">—</span>;
  if (v.status === "unavailable") return <span className="text-xs text-unknown">Unknown</span>;
  if (!v.findings) return <span className="text-xs text-muted-foreground">None known</span>;
  return <SeverityCounts counts={v.by_severity ?? {}} />;
}

export function SourceLabel({ repo }: { repo: Repository }) {
  return repo.source_type === "github" ? (
    <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
      <GitBranch className="size-3.5" aria-hidden />
      <span className="font-mono">
        {repo.github_owner}/{repo.github_repo}
        {repo.github_ref ? `@${repo.github_ref}` : ""}
      </span>
    </span>
  ) : (
    <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
      <FileArchive className="size-3.5" aria-hidden />
      {repo.source_type === "image" ? "Container image" : "ZIP upload"}
    </span>
  );
}
