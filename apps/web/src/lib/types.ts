// Mirrors services/api/src/supplyguard/api/schemas.py. Keep in sync (OpenAPI codegen
// will replace this once the API surface settles).

export type Role = "owner" | "admin" | "member" | "viewer";
/** "partial": the scan finished but some analysis could not run, so missing findings
 * must not be read as "no issues". */
export type ScanStatus = "queued" | "running" | "completed" | "partial" | "failed";
export type Severity = "critical" | "high" | "medium" | "low" | "unknown";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "unknown"];
export type SourceType = "zip" | "github" | "image";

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
  vulnerability_summary: VulnerabilitySummary | null;
  risk_score: number | null;
  risk_rating: RiskRating | null;
  trigger: ScanTrigger;
  policy_verdict: PolicyVerdict | null;
}

export type RiskRating = "none" | "low" | "moderate" | "high" | "critical" | "unknown";

export interface RiskAssessment {
  model: string;
  score: number | null;
  rating: RiskRating;
  coverage: "complete" | "lower_bound" | "unavailable" | "not_enough_data";
  raw_points: number;
  floors_applied: { rule: string; minimum: number }[];
  contributions: {
    package: string;
    points: number;
    base_points: number;
    exposure: string;
    advisories: number;
    distinct_vulnerabilities?: number;
    worst: Severity | "malicious";
    is_direct: boolean;
  }[];
  contributing_packages: number;
  analysed_packages: number;
  not_covered: string[];
  parameters: {
    severity_points: Record<Severity, number>;
    malicious_points: number;
    dev_only_factor: number;
    extra_advisory_factor: number;
    scale: number;
    malicious_floor: number;
    critical_floor: number;
  };
}

export type ChangeState = "same" | "added" | "removed";

export interface GraphNode {
  id: string;
  name: string;
  version: string;
  kind: "root" | "package";
  is_direct: boolean;
  is_local: boolean;
  dev_only: boolean;
  layer: number;
  reachable: boolean;
  findings: number;
  worst: Severity | "malicious" | null;
  advisories: string[];
  state?: ChangeState; // only in a what-if comparison
}

export interface GraphEdge {
  source: string;
  target: string;
  kind: string;
  state?: ChangeState;
}

export interface AttackGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  vulnerable_total: number;
  vulnerable_shown: number;
  truncated: boolean;
}

export interface VulnerabilitySummary {
  status: "complete" | "incomplete" | "unavailable";
  source: string;
  checked_at?: string;
  packages_checked: number;
  findings?: number;
  by_severity?: Record<Severity, number>;
  vulnerable_packages?: number;
  malicious?: number;
  withdrawn_skipped?: number;
  advisories_missing?: string[];
  /** RustSec notices such as "unmaintained". Not vulnerabilities, so not scored. */
  notices?: { id: string; kind: string; package: string; version: string; summary: string | null }[];
}

export interface LockfileReport {
  path: string;
  tool: string;
  status: "parsed" | "error" | "unsupported" | "ignored";
  message?: string;
  packages?: number;
  unresolved?: number;
  unpinned?: number;
}

export interface DependencySummary {
  total: number;
  direct: number;
  transitive: number;
  dev_only: number;
  local: number;
  projects: number;
  lockfiles: LockfileReport[];
  manifests_not_analysed: string[];
  /** Container images: packages that could not be looked up, by type. */
  not_checked?: Record<string, number>;
  complete: boolean;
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
  schedule: ScanSchedule;
  next_scan_at: string | null;
  webhook_enabled: boolean;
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
  dependencies?: DependencySummary;
  vulnerabilities?: VulnerabilitySummary;
  packages?: PackageIntelSummary;
  risk?: RiskAssessment;
  secrets?: ToolSummary & {
    findings?: number;
    stored?: number;
    files?: number;
    by_confidence?: Partial<Record<"specific" | "heuristic", number>>;
    history_scanned?: boolean;
  };
  code?: ToolSummary & {
    findings?: number;
    stored?: number;
    by_severity?: Record<"high" | "medium" | "low", number>;
    files_scanned?: number;
    files_not_analysed?: number;
    files_partly_analysed?: number;
    languages?: string[];
  };
  containers?: {
    status: ToolStatus;
    findings: number;
    by_severity: Record<"high" | "medium" | "low", number>;
    base_images: {
      image: string;
      path: string;
      line: number;
      pinned: boolean;
      ended: string | null;
    }[];
    files?: number;
    unreadable?: string[];
    /** Only for scans of an exported image. */
    image?: {
      tag: string | null;
      created: string | null;
      platform: string;
      system: string | null;
      runs_as: string;
    };
  };
  sbom?: ToolSummary & {
    components?: number;
    stored?: number;
    by_type?: Record<string, number>;
    by_license_category?: Partial<Record<LicenseCategory, number>>;
  };
}

export type ToolStatus = "complete" | "incomplete" | "failed" | "unavailable" | "not_run";

export interface ToolSummary {
  status: ToolStatus;
  reason?: string;
  tool?: string;
  version?: string;
}

export type LicenseCategory =
  | "network_copyleft"
  | "strong_copyleft"
  | "weak_copyleft"
  | "permissive"
  | "unrecognised"
  | "unknown";

export type LicenseAction = "allow" | "review" | "deny";

export interface LicensePolicy {
  configured: boolean;
  rules: Record<LicenseCategory, LicenseAction> | null;
  /** Lower-case licence id to action; takes precedence over the rules. */
  exceptions: Record<string, LicenseAction>;
  updated_at: string | null;
}

export interface LicenseCheck {
  configured: boolean;
  status: ToolStatus;
  counts: Partial<Record<LicenseAction, number>>;
  items: (ComponentPage["items"][number] & { action: LicenseAction })[];
  total: number;
}

export type ChangeKind = "added" | "removed" | "updated";

export interface ComparedScan {
  id: string;
  created_at: string;
  commit_sha: string | null;
  components: number;
  tool_version: string | null;
}

export interface Comparison {
  status: "ok" | "no_base" | "unavailable";
  base: ComparedScan | null;
  target: ComparedScan;
  complete: boolean;
  counts: Partial<Record<ChangeKind, number>>;
  items: {
    kind: ChangeKind;
    package_type: string | null;
    name: string;
    before: string[];
    after: string[];
    licenses_before: string[];
    licenses_after: string[];
  }[];
  total: number;
}

export interface SecretPage {
  items: {
    id: string;
    rule_id: string;
    description: string;
    path: string;
    start_line: number;
    end_line: number;
    entropy: number | null;
    confidence: "specific" | "heuristic";
  }[];
  total: number;
  status: ToolStatus;
}

export interface CodeFindingPage {
  items: {
    id: string;
    rule_id: string;
    title: string;
    message: string;
    remediation: string;
    severity: "high" | "medium" | "low";
    confidence: "high" | "medium" | "low";
    cwe: string | null;
    path: string;
    start_line: number;
    end_line: number;
    snippet: string[] | null;
  }[];
  total: number;
  status: ToolStatus;
}

export interface ComponentPage {
  items: {
    id: string;
    name: string;
    version: string | null;
    kind: string;
    package_type: string | null;
    purl: string | null;
    licenses: string[];
    license_category: LicenseCategory;
    locations: string[];
  }[];
  total: number;
  status: ToolStatus;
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
  findings: {
    by_severity: Record<Severity, number>;
    malicious: number;
    vulnerable_packages: number;
    repositories_affected: number;
    scans_considered: number;
    partial_scans: number;
  };
  risk: {
    scan_id: string;
    repository_id: string;
    repository_name: string;
    score: number | null;
    rating: RiskRating;
    coverage: RiskAssessment["coverage"] | "not_run";
  }[];
}

export interface Remediation {
  action: "upgrade" | "upgrade_transitive" | "no_fix" | "remove";
  summary: string;
  steps: string[];
  notes: string[];
  target_version?: string;
}

export interface Finding {
  id: string;
  scan_id: string;
  kind: "vulnerability" | "malicious";
  severity: Severity;
  advisory: {
    id: string;
    summary: string | null;
    aliases: string[];
    cvss_score: number | null;
    severity_source: string | null;
  };
  package: { name: string; version: string; ecosystem: string; is_direct: boolean; dev_only: boolean };
  fixed_versions: string[];
  affected_ranges: string[];
  example_path: string[];
  path_count: number;
  remediation: Remediation;
  repository: { id: string; name: string; source_type: SourceType } | null;
}

export interface FindingDetail extends Finding {
  advisory: Finding["advisory"] & {
    details: string | null;
    cvss_vector: string | null;
    cwe_ids: string[];
    published: string | null;
    modified: string | null;
    references: { type: string; url: string }[];
    source: string;
  };
  evidence: {
    source: string;
    range_check: "confirmed" | "not_confirmed" | "not_evaluable";
    paths: string[][];
    paths_truncated: boolean;
    is_direct: boolean;
    dev_only: boolean;
    depth: number | null;
    lockfiles: string[];
    osv_modified?: string;
    also_reported_as?: string[];
    /** Container images: the installed packages, and the files that list them. */
    installed?: string[];
    locations?: string[];
  };
  dependency_id: string;
  created_at: string;
}

export interface ContainerPage {
  items: {
    id: string;
    rule_id: string;
    title: string;
    message: string;
    remediation: string;
    severity: "high" | "medium" | "low";
    path: string;
    line: number;
  }[];
  total: number;
  status: ToolStatus;
}

export interface Coverage {
  scan_status: ScanStatus;
  dependencies: "complete" | "incomplete" | "not_run";
  vulnerabilities: "complete" | "incomplete" | "unavailable" | "not_run";
  source: string | null;
  checked_at: string | null;
}

export interface FindingPage {
  items: Finding[];
  total: number;
  coverage: Coverage | null;
}

export interface Dependency {
  id: string;
  name: string;
  version: string;
  ecosystem: string;
  purl: string | null;
  is_direct: boolean;
  is_local: boolean;
  dev_only: boolean;
  optional: boolean;
  depth: number | null;
  license: string | null;
  sources: string[];
  finding_count: number;
  max_severity: Severity | null;
}

export interface DependencyPage {
  items: Dependency[];
  total: number;
}

export interface Ecosystem {
  id: string;
  label: string;
  tools: string[];
  analysis_supported: boolean;
  simulation_supported: boolean;
  analysed_formats: string[];
}

export type SimulationChange =
  | { type: "remove"; dependency_id: string; label?: string }
  | { type: "upgrade"; dependency_id: string; version: string; force?: boolean; label?: string }
  | { type: "replace"; dependency_id: string; name: string; version?: string; label?: string }
  | { type: "fix_severe" };

export interface SimulationBrief {
  id: string;
  scan_id: string;
  changes: SimulationChange[];
  status: "queued" | "running" | "completed" | "failed";
  error: string | null;
  created_at: string;
  finished_at: string | null;
  score_before: number | null;
  score_after: number | null;
}

export interface SimulationSide {
  score: number | null;
  rating: RiskRating;
  coverage: RiskAssessment["coverage"];
  raw_points: number;
  floors_applied: { rule: string; minimum: number }[];
  packages: number;
  findings: number;
  by_severity: Record<Severity, number>;
  malicious: number;
  vulnerable_packages: number;
}

export interface SimulatedFinding {
  ecosystem: string;
  name: string;
  versions: string[];
  advisory_id: string;
  summary: string | null;
  severity: Severity;
  malicious: boolean;
  dev_only: boolean;
}

export interface PackageChange {
  ecosystem: string;
  name: string;
  from: string[];
  to: string[];
  kept: string[];
}

type Listed<T> = { total: number; items: T[] };

export interface SimulationResult {
  before: SimulationSide;
  after: SimulationSide;
  findings: Record<"fixed" | "introduced" | "remaining", Listed<SimulatedFinding>>;
  packages: Record<"added" | "removed" | "changed", Listed<PackageChange>>;
  edges: { added: number; removed: number };
  fixes: {
    package: string;
    to: string | null;
    how: "declared" | "within_ranges" | "forced" | "pinned" | "managed" | "constraint" | "installed" | "parent" | "with_parent" | "partly" | "gone" | null;
    reason: string | null;
  }[];
  conflicts: { package: string; required_by: string; spec: string | null; message: string }[];
  breaking: { package: string; from: string | null; reasons: string[] }[];
  licenses: {
    items: {
      package: string;
      from: string | null;
      to: string;
      new_package: boolean;
      action: LicenseAction | null;
    }[];
    unknown: number;
    not_checked: number;
    policy: boolean;
  };
  graph: { nodes: GraphNode[]; edges: GraphEdge[]; truncated: boolean };
  checked_with_osv: number;
  incomplete: string[];
}

export interface Simulation extends SimulationBrief {
  result: SimulationResult | null;
}

export interface ChangeOptions {
  dependency_id: string;
  ecosystem: string;
  name: string;
  version: string;
  is_direct: boolean;
  latest: string | null;
  versions: { version: string; advisories: number | null; breaking: boolean | null }[];
  known_advisories: number;
  parents: { id: string; name: string; version: string; first_party: boolean; spec: string | null }[];
}

export interface SimulationPatch {
  diff: string;
  files: string[];
  commands: string[];
  manual: string[];
}

export type PackageLevel = "confirmed" | "strong" | "potential" | "unknown" | "none";

export interface PackageIntelSummary {
  status: "complete" | "incomplete" | "unavailable";
  model: string;
  checked: number;
  levels: Record<PackageLevel, number>;
  unknown_reasons: { reason: string; count: number }[];
  with_install_script: number;
}

export interface PackageAssessment {
  dependency_id: string;
  package: Finding["package"];
  level: PackageLevel;
  confidence: "high" | "medium" | "low";
  points: number;
  model: string;
  signals: {
    id: string;
    category: string;
    points: number;
    title: string;
    detail: string;
    source: string;
  }[];
  note: string | null;
}

export interface PackageAssessmentPage {
  status: PackageIntelSummary["status"] | "not_run";
  summary: PackageIntelSummary | null;
  items: PackageAssessment[];
  total: number;
}

export interface AnalystStatus {
  configured: boolean;
  reason: string | null;
  provider: string | null;
  host: string | null;
  model: string | null;
}

export type AnalystKind =
  | "question"
  | "summary"
  | "priorities"
  | "score"
  | "finding"
  | "simulation"
  | "report";

export interface AnalystRequest {
  kind: AnalystKind;
  question?: string;
  finding_id?: string;
  simulation_id?: string;
}

export interface AnalystAnswer {
  id: string;
  scan_id: string;
  kind: AnalystKind;
  question: string;
  answer: string;
  evidence: { id: string; kind: string; title: string; data: Record<string, unknown> }[];
  checks: {
    ok: boolean;
    retried?: boolean;
    unknown_ids: string[];
    unknown_versions: string[];
    unknown_citations: string[];
    left_out: number;
  };
  provider: string;
  model: string;
  truncated: boolean;
  created_at: string;
}

export type PolicyRule =
  | "vulnerabilities"
  | "malicious_packages"
  | "licenses"
  | "packages"
  | "pinned_versions"
  | "secrets"
  | "code"
  | "containers"
  | "risk_score";
export type PolicyVerdict = "pass" | "review" | "fail";

export interface PolicyInput {
  name: string;
  description: string;
  rule: PolicyRule;
  config: Record<string, unknown>;
  outcome: "fail" | "review";
  severity: "critical" | "high" | "medium" | "low";
  enabled: boolean;
}

export interface Policy extends PolicyInput {
  id: string;
  updated_at: string;
}

export interface ScanPolicies {
  verdict: PolicyVerdict | null;
  outdated: boolean;
  results: {
    id: string;
    policy_id: string | null;
    policy: Omit<PolicyInput, "enabled">;
    result: PolicyVerdict;
    message: string;
    remediation: string;
    evidence: string[];
    violations: number;
    created_at: string;
  }[];
}

export type ChangeCounts = Record<
  | "findings_new"
  | "findings_resolved"
  | "packages_added"
  | "packages_removed"
  | "packages_updated"
  | "suspicious_new"
  | "secrets_new"
  | "secrets_resolved"
  | "code_new"
  | "code_resolved"
  | "containers_new"
  | "containers_resolved",
  number | null
> & { policies_changed: number };

export interface ChangedFinding {
  advisory_id: string;
  finding_id: string;
  package: string;
  versions: string[];
  severity: Severity;
  malicious: boolean;
  package_was_present?: boolean;
}
export interface ChangedPlace {
  path: string;
  rule_id: string;
  count: number;
}

export interface ScanChanges {
  base_scan_id: string | null;
  base_created_at: string | null;
  truncated: boolean;
  changes: {
    counts: ChangeCounts;
    score: { before: number | null; after: number | null };
    findings: { new: ChangedFinding[]; resolved: ChangedFinding[]; remaining: number } | null;
    packages:
      | {
          ecosystem: string;
          name: string;
          kind: "added" | "removed" | "updated";
          before: string[];
          after: string[];
        }[]
      | null;
    suspicious: { package: string; level: PackageLevel }[] | null;
    secrets: { new: ChangedPlace[]; resolved: ChangedPlace[] } | null;
    code: { new: ChangedPlace[]; resolved: ChangedPlace[] } | null;
    containers: { new: ChangedPlace[]; resolved: ChangedPlace[] } | null;
    policies: { name: string; before: PolicyVerdict | null; after: PolicyVerdict }[];
    not_comparable: string[];
  } | null;
}

export interface TimelinePoint {
  scan_id: string;
  created_at: string;
  status: ScanStatus;
  trigger: ScanTrigger;
  commit_sha: string | null;
  risk_score: number | null;
  risk_rating: RiskRating | null;
  score_is_lower_bound: boolean;
  by_severity: Record<Severity, number> | null;
  packages: number | null;
  policies: { verdict: PolicyVerdict; pass: number; review: number; fail: number } | null;
  changes: ChangeCounts | null;
}

export interface Timeline {
  points: TimelinePoint[];
  truncated: boolean;
  remediation: {
    seen: number;
    open: number;
    resolved: number;
    median_days_to_resolve: number | null;
    oldest_open_days: number | null;
  } | null;
}

export type ScanTrigger = "manual" | "schedule" | "webhook" | "ci";
export type ScanSchedule = "off" | "daily" | "weekly";

export interface AppNotification {
  id: string;
  scan_id: string;
  repository_id: string;
  repository: string;
  kind: string;
  level: "critical" | "warning" | "info";
  title: string;
  details: string[];
  created_at: string;
  unread: boolean;
}

export interface CiToken {
  id: string;
  name: string;
  prefix: string;
  created_at: string;
  expires_at: string;
  last_used_at: string | null;
}
