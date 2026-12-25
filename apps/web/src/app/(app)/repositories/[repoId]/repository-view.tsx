"use client";

import { useQueryClient } from "@tanstack/react-query";
import { History, RefreshCw, Trash2, Upload } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { toast } from "sonner";

import { AutomaticScans } from "@/components/automatic-scans";
import { TimelineSection } from "@/components/timeline";
import { EmptyState, ErrorState, PageHeader, Panel, Section } from "@/components/page";
import { VerdictBadge } from "@/components/scan-policies";
import { ScanStatusBadge } from "@/components/scan-status";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { UploadProgress, ZipDropzone, validateUpload } from "@/components/zip-dropzone";
import { ApiError, errorMessage } from "@/lib/api";
import { dateTime, duration, shortSha, timeAgo } from "@/lib/format";
import {
  isActive,
  uploadWithProgress,
  useCurrentOrg,
  useDeleteRepository,
  useRepository,
  useRescan,
} from "@/lib/queries";
import type { RepositoryDetail, ScanBrief, ScanTrigger } from "@/lib/types";

import { SourceLabel } from "../repository-list";

const TRIGGERS: Record<ScanTrigger, string> = {
  manual: "",
  schedule: "Scheduled",
  webhook: "After a push",
  ci: "From CI",
};

export function RepositoryView({ repoId }: { repoId: string }) {
  const router = useRouter();
  const current = useCurrentOrg();
  const orgId = current?.org.id ?? null;
  const repo = useRepository(orgId, repoId);
  const rescan = useRescan(orgId, repoId);

  if (repo.error instanceof ApiError && repo.error.status === 404) {
    return (
      <EmptyState
        icon={History}
        title="Repository not found"
        description="It may have been deleted, or it belongs to another workspace."
        action={
          <Button asChild size="sm" variant="secondary">
            <Link href="/repositories">Back to repositories</Link>
          </Button>
        }
      />
    );
  }
  if (repo.isError) {
    return <ErrorState message={errorMessage(repo.error)} onRetry={() => repo.refetch()} />;
  }
  if (!repo.data) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-7 w-64" />
        <Skeleton className="h-40 w-full" />
      </div>
    );
  }

  const data = repo.data;
  const canWrite = current?.role !== "viewer";
  const canDelete = current?.role === "owner" || current?.role === "admin";
  const scanning = data.scans.some((s) => isActive(s.status));

  return (
    <div className="space-y-8">
      <PageHeader
        eyebrow={
          <Link href="/repositories" className="hover:text-foreground">
            Repositories
          </Link>
        }
        title={data.name}
        description={<SourceLabel repo={data} />}
        actions={
          <>
            {canWrite ? (
              <Button
                size="sm"
                variant="secondary"
                disabled={rescan.isPending || scanning}
                onClick={() =>
                  rescan.mutate(undefined, {
                    onSuccess: (scan) => router.push(`/scans/${scan.id}`),
                    onError: (err) => toast.error(errorMessage(err)),
                  })
                }
              >
                <RefreshCw aria-hidden />
                {data.source_type === "github" ? "Re-scan latest commit" : data.source_type === "image" ? "Re-scan image" : "Re-scan archive"}
              </Button>
            ) : null}
            {canWrite && data.source_type !== "github" ? <UploadVersionDialog repo={data} /> : null}
            {canDelete ? <DeleteDialog repo={data} /> : null}
          </>
        }
      />

      <TimelineSection repo={data} />
      <AutomaticScans repo={data} canWrite={canWrite} isAdmin={canDelete} />

      <Section
        title="Scan history"
        description="Each scan is an immutable snapshot of the repository at that point."
      >
        <Panel>
          {data.scans.length === 0 ? (
            <EmptyState icon={History} title="No scans" description="Run a scan to see results." />
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className="pl-4">Status</TableHead>
                  <TableHead>{data.source_type === "github" ? "Commit" : "Started"}</TableHead>
                  <TableHead>Policies</TableHead>
                  <TableHead>Duration</TableHead>
                  <TableHead className="pr-4 text-right">Created</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.scans.map((scan) => (
                  <ScanRow key={scan.id} scan={scan} github={data.source_type === "github"} />
                ))}
              </TableBody>
            </Table>
          )}
        </Panel>
      </Section>
    </div>
  );
}

function ScanRow({ scan, github }: { scan: ScanBrief; github: boolean }) {
  const router = useRouter();
  return (
    <TableRow className="cursor-pointer" onClick={() => router.push(`/scans/${scan.id}`)}>
      <TableCell className="pl-4">
        <Link href={`/scans/${scan.id}`} onClick={(e) => e.stopPropagation()}>
          <ScanStatusBadge status={scan.status} stage={scan.current_stage} />
        </Link>
        {scan.status === "failed" && scan.error_message ? (
          <p className="mt-1 max-w-md truncate text-xs text-muted-foreground">
            {scan.error_message}
          </p>
        ) : null}
      </TableCell>
      <TableCell className="font-mono text-xs text-muted-foreground">
        {github
          ? scan.commit_sha
            ? `${shortSha(scan.commit_sha)}${scan.source_ref ? ` · ${scan.source_ref}` : ""}`
            : "—"
          : dateTime(scan.started_at)}
      </TableCell>
      <TableCell>
        {scan.policy_verdict ? <VerdictBadge verdict={scan.policy_verdict} /> : null}
      </TableCell>
      <TableCell className="tnum text-xs text-muted-foreground">
        {duration(scan.started_at, scan.finished_at)}
      </TableCell>
      <TableCell className="pr-4 text-right text-xs text-muted-foreground">
        {TRIGGERS[scan.trigger] ? `${TRIGGERS[scan.trigger]} · ` : ""}
        {timeAgo(scan.created_at)}
      </TableCell>
    </TableRow>
  );
}

function UploadVersionDialog({ repo }: { repo: RepositoryDetail }) {
  const kind = repo.source_type === "image" ? "image" : "zip";
  const router = useRouter();
  const qc = useQueryClient();
  const orgId = useCurrentOrg()?.org.id;
  const [open, setOpen] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [progress, setProgress] = useState<number | null>(null);

  async function upload() {
    if (!file || !orgId) return;
    setError(null);
    setProgress(0);
    const form = new FormData();
    form.append("file", file);
    try {
      const scan = await uploadWithProgress<ScanBrief>(
        `/orgs/${orgId}/repositories/${repo.id}/${kind === "image" ? "image" : "scans"}/upload`,
        form,
        setProgress,
      );
      await qc.invalidateQueries({ queryKey: ["org", orgId] });
      router.push(`/scans/${scan.id}`);
    } catch (err) {
      setProgress(null);
      setError(errorMessage(err));
    }
  }

  return (
    <Dialog open={open} onOpenChange={(o) => progress === null && setOpen(o)}>
      <DialogTrigger asChild>
        <Button size="sm" variant="secondary">
          <Upload aria-hidden /> Upload new version
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Upload a new version</DialogTitle>
          <DialogDescription>
            Scans a new {kind === "image" ? "export" : "archive"} of {repo.name}. Earlier scans are kept for comparison.
          </DialogDescription>
        </DialogHeader>
        <ZipDropzone
          kind={kind}
          file={file}
          disabled={progress !== null}
          onChange={(f) => {
            const problem = f ? validateUpload(f, kind) : null;
            setError(problem);
            setFile(f && !problem ? f : null);
          }}
        />
        {progress !== null ? <UploadProgress fraction={progress} /> : null}
        {error ? <p className="text-sm text-sev-critical">{error}</p> : null}
        <div className="flex justify-end">
          <Button onClick={upload} disabled={!file || progress !== null}>
            Upload and scan
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

function DeleteDialog({ repo }: { repo: RepositoryDetail }) {
  const router = useRouter();
  const orgId = useCurrentOrg()?.org.id ?? null;
  const remove = useDeleteRepository(orgId);
  return (
    <AlertDialog>
      <AlertDialogTrigger asChild>
        <Button size="sm" variant="ghost" className="text-muted-foreground hover:text-sev-critical">
          <Trash2 aria-hidden /> Delete
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Delete {repo.name}?</AlertDialogTitle>
          <AlertDialogDescription>
            This permanently deletes the repository, all {repo.scans.length} of its scans and their
            stored archives. This can’t be undone.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction
            className="bg-destructive text-white hover:bg-destructive/90"
            onClick={() =>
              remove.mutate(repo.id, {
                onSuccess: () => {
                  toast.success(`Deleted ${repo.name}`);
                  router.replace("/repositories");
                },
                onError: (err) => toast.error(errorMessage(err)),
              })
            }
          >
            Delete repository
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
