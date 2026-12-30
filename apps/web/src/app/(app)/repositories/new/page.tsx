"use client";

import { useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState } from "react";

import { FormField } from "@/components/form-field";
import { PageHeader, Panel } from "@/components/page";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { UploadProgress, ZipDropzone, validateUpload, type UploadKind } from "@/components/zip-dropzone";
import { errorMessage } from "@/lib/api";
import { uploadWithProgress, useImportGitHub, useOrgId } from "@/lib/queries";
import type { Repository, ScanBrief } from "@/lib/types";

export default function NewRepositoryPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Repositories"
        title="Add repository"
        description="Every import creates a repository and runs its first scan."
      />
      <div className="grid grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1fr)_300px]">
        <Tabs defaultValue="zip">
          <TabsList>
            <TabsTrigger value="zip">Upload ZIP</TabsTrigger>
            <TabsTrigger value="github">Public GitHub</TabsTrigger>
            <TabsTrigger value="image">Container image</TabsTrigger>
          </TabsList>
          <TabsContent value="zip" className="mt-4">
            <UploadForm kind="zip" />
          </TabsContent>
          <TabsContent value="image" className="mt-4 space-y-4">
            <UploadForm kind="image" />
            <p className="text-xs leading-relaxed text-muted-foreground">
              Export one image with <code className="font-mono">docker save -o image.tar name:tag</code>.
              Its packages are checked for known vulnerabilities (Debian, Ubuntu, Alpine, npm, PyPI,
              Go, Cargo, NuGet, RubyGems and Composer). The image is never started, and it is not searched for secret files.
            </p>
          </TabsContent>
          <TabsContent value="github" className="mt-4">
            <GitHubForm />
          </TabsContent>
        </Tabs>
        <aside className="space-y-3 text-sm text-muted-foreground">
          <div className="flex items-center gap-2 text-foreground">
            <ShieldCheck className="size-4 text-signal" aria-hidden />
            <span className="font-medium">How imports are handled</span>
          </div>
          <ul className="list-disc space-y-2 pl-4 text-xs leading-relaxed">
            <li>Archives are checked for path traversal, symlinks, ZIP bombs and encryption.</li>
            <li>Nothing in the repository is executed or installed.</li>
            <li>The extracted copy is deleted when the scan finishes; the archive is kept for re-scans.</li>
            <li>GitHub imports are pinned to an exact commit.</li>
          </ul>
        </aside>
      </div>
    </div>
  );
}

function UploadForm({ kind }: { kind: UploadKind }) {
  const router = useRouter();
  const qc = useQueryClient();
  const orgId = useOrgId();
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [progress, setProgress] = useState<number | null>(null);

  function choose(f: File | null) {
    setError(f ? validateUpload(f, kind) : null);
    setFile(f && !validateUpload(f, kind) ? f : null);
    if (f && !name) setName(f.name.replace(/\.(zip|tar)$/i, "").slice(0, 200));
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!file || !orgId) return;
    if (!name.trim()) return setError("Enter a name");
    setError(null);
    setProgress(0);
    const form = new FormData();
    form.append("name", name.trim());
    form.append("file", file);
    try {
      const res = await uploadWithProgress<{ repository: Repository; scan: ScanBrief }>(
        `/orgs/${orgId}/repositories/${kind === "image" ? "image/" : ""}upload`,
        form,
        setProgress,
      );
      await qc.invalidateQueries({ queryKey: ["org", orgId] });
      router.push(`/scans/${res.scan.id}`);
    } catch (err) {
      setProgress(null);
      setError(errorMessage(err));
    }
  }

  const busy = progress !== null;
  return (
    <Panel className="p-5">
      <form onSubmit={submit} className="space-y-5">
        <ZipDropzone kind={kind} file={file} onChange={choose} disabled={busy} />
        <FormField
          id={`${kind}-name`}
          label={kind === "image" ? "Name" : "Repository name"}
          value={name}
          maxLength={200}
          disabled={busy}
          onChange={(e) => setName(e.target.value)}
        />
        {progress !== null ? <UploadProgress fraction={progress} /> : null}
        {error ? (
          <p role="alert" className="text-sm text-sev-critical">
            {error}
          </p>
        ) : null}
        <Button type="submit" disabled={!file || busy}>
          {busy ? "Uploading…" : "Upload and scan"}
        </Button>
      </form>
    </Panel>
  );
}

function GitHubForm() {
  const router = useRouter();
  const orgId = useOrgId();
  const importRepo = useImportGitHub(orgId);
  const [url, setUrl] = useState("");
  const [name, setName] = useState("");

  function submit(e: React.FormEvent) {
    e.preventDefault();
    importRepo.mutate(
      { url: url.trim(), name: name.trim() || undefined },
      { onSuccess: (res) => router.push(`/scans/${res.scan.id}`) },
    );
  }

  return (
    <Panel className="p-5">
      <form onSubmit={submit} className="space-y-5">
        <FormField
          id="gh-url"
          label="Repository URL"
          placeholder="https://github.com/owner/repository"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          hint="To scan a branch or tag, use its URL: …/tree/<branch>. Private repositories aren’t supported yet."
          className="font-mono text-[13px]"
        />
        <FormField
          id="gh-name"
          label="Display name (optional)"
          placeholder="Defaults to owner/repository"
          value={name}
          maxLength={200}
          onChange={(e) => setName(e.target.value)}
        />
        {importRepo.isError ? (
          <p role="alert" className="text-sm text-sev-critical">
            {errorMessage(importRepo.error)}
          </p>
        ) : null}
        <Button type="submit" disabled={!url.trim() || importRepo.isPending}>
          {importRepo.isPending ? "Importing…" : "Import and scan"}
        </Button>
      </form>
    </Panel>
  );
}
