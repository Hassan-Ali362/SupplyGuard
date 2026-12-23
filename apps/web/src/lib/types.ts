// Mirrors services/api/src/supplyguard/api/schemas.py. Keep in sync (OpenAPI codegen
// will replace this once the API surface settles).

export type Role = "owner" | "admin" | "member" | "viewer";
export type ScanStatus = "queued" | "running" | "completed" | "failed";
export type SourceType = "zip" | "github";

export interface Org {
  id: string;
  name: string;
  slug: string;
}

export interface Me {
  user: { id: string; email: string; display_name: string };
  memberships: { organization: Org; role: Role }[];
}

export interface ScanBrief {
  id: string;
  status: ScanStatus;
  current_stage: string | null;
  stages_total: number;
  stages_done: number;
  source_ref: string | null;
  commit_sha: string | null;
  error_code: string | null;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Repository {
  id: string;
  name: string;
  source_type: SourceType;
  github_owner: string | null;
  github_repo: string | null;
  github_ref: string | null;
  created_at: string;
  latest_scan: ScanBrief | null;
}

export interface RepositoryDetail extends Repository {
  scans: ScanBrief[];
}

export interface ScanEvent {
  id: number;
  stage: string;
  level: "info" | "warn" | "error";
  message: string;
  data: Record<string, unknown>;
  created_at: string;
}

export interface Manifest {
  path: string;
  ecosystem: string;
  kind: "manifest" | "lockfile" | "container";
  tool: string;
  size_bytes: number;
}

export interface ScanSummary {
  languages?: { name: string; bytes: number; files: number; share: number }[];
  ecosystems?: {
    ecosystem: string;
    manifests: number;
    lockfiles: number;
    containers: number;
    tools: string[];
  }[];
  manifests_without_lockfile?: string[];
  skipped_directories?: string[];
  manifests_truncated?: boolean;
}

export interface ScanDetail extends ScanBrief {
  repository: { id: string; name: string; source_type: SourceType };
  archive_sha256: string | null;
  archive_bytes: number | null;
  file_count: number | null;
  extracted_bytes: number | null;
  summary: ScanSummary;
  events: ScanEvent[];
  manifests: Manifest[];
}

export interface Overview {
  repositories: number;
  scans_total: number;
  scans_by_status: Partial<Record<ScanStatus, number>>;
  ecosystems_detected: string[];
  recent_scans: {
    id: string;
    status: ScanStatus;
    created_at: string;
    finished_at: string | null;
    repository_id: string;
    repository_name: string;
  }[];
}

export interface Ecosystem {
  id: string;
  label: string;
  tools: string[];
  analysis_supported: boolean;
}
