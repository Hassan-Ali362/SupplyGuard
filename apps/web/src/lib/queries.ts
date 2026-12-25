"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { ApiError, api } from "@/lib/api";
import { useOrgStore } from "@/lib/org-store";
import type {
  AppNotification,
  CiToken,
  Policy,
  PolicyInput,
  ScanChanges,
  ScanPolicies,
  ScanSchedule,
  Timeline,
  AnalystAnswer,
  AnalystRequest,
  AnalystStatus,
  AttackGraph,
  ChangeOptions,
  CodeFindingPage,
  ContainerPage,
  Comparison,
  ComponentPage,
  DependencyPage,
  Ecosystem,
  FindingDetail,
  FindingPage,
  LicenseCheck,
  LicensePolicy,
  Me,
  Overview,
  PackageAssessmentPage,
  Repository,
  RepositoryDetail,
  ScanBrief,
  ScanDetail,
  SecretPage,
  Simulation,
  SimulationBrief,
  SimulationChange,
  SimulationPatch,
} from "@/lib/types";

export const keys = {
  me: ["me"] as const,
  overview: (org: string) => ["org", org, "overview"] as const,
  repos: (org: string) => ["org", org, "repos"] as const,
  repo: (org: string, id: string) => ["org", org, "repo", id] as const,
  scan: (org: string, id: string) => ["org", org, "scan", id] as const,
  ecosystems: ["ecosystems"] as const,
  scanFindings: (org: string, id: string, params: string) =>
    ["org", org, "scan", id, "findings", params] as const,
  scanDeps: (org: string, id: string, params: string) =>
    ["org", org, "scan", id, "deps", params] as const,
  findings: (org: string, params: string) => ["org", org, "findings", params] as const,
  finding: (org: string, id: string) => ["org", org, "finding", id] as const,
};

/** Build a query string, dropping empty values; arrays become repeated keys. */
export function qs(params: Record<string, string | number | boolean | string[] | null | undefined>) {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === null || v === undefined || v === "") continue;
    if (Array.isArray(v)) v.forEach((item) => sp.append(k, item));
    else sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

export function useScanFindings(org: string | null, scanId: string, query: string, enabled = true) {
  return useQuery({
    queryKey: keys.scanFindings(org ?? "", scanId, query),
    queryFn: () => api<FindingPage>(`/orgs/${org}/scans/${scanId}/findings${query}`),
    enabled: !!org && enabled,
    placeholderData: (prev) => prev,
  });
}

export function useScanDependencies(org: string | null, scanId: string, query: string, enabled = true) {
  return useQuery({
    queryKey: keys.scanDeps(org ?? "", scanId, query),
    queryFn: () => api<DependencyPage>(`/orgs/${org}/scans/${scanId}/dependencies${query}`),
    enabled: !!org && enabled,
    placeholderData: (prev) => prev,
  });
}

export function useOrgFindings(org: string | null, query: string) {
  return useQuery({
    queryKey: keys.findings(org ?? "", query),
    queryFn: () => api<FindingPage>(`/orgs/${org}/findings${query}`),
    enabled: !!org,
    placeholderData: (prev) => prev,
  });
}

export function useAttackGraph(org: string | null, scanId: string, includeDev: boolean, enabled = true) {
  return useQuery({
    queryKey: ["org", org ?? "", "scan", scanId, "graph", includeDev] as const,
    queryFn: () => api<AttackGraph>(`/orgs/${org}/scans/${scanId}/graph${qs({ include_dev: includeDev })}`),
    enabled: !!org && enabled,
    placeholderData: (prev) => prev,
  });
}

export function useScanSecrets(org: string | null, scanId: string, query: string) {
  return useQuery({
    queryKey: ["org", org ?? "", "scan", scanId, "secrets", query] as const,
    queryFn: () => api<SecretPage>(`/orgs/${org}/scans/${scanId}/secrets${query}`),
    enabled: !!org,
    placeholderData: (prev) => prev,
  });
}

export function useScanCode(org: string | null, scanId: string, query: string) {
  return useQuery({
    queryKey: ["org", org ?? "", "scan", scanId, "code", query] as const,
    queryFn: () => api<CodeFindingPage>(`/orgs/${org}/scans/${scanId}/code${query}`),
    enabled: !!org,
    placeholderData: (prev) => prev,
  });
}

export function useScanContainers(org: string | null, scanId: string, query: string) {
  return useQuery({
    queryKey: ["org", org ?? "", "scan", scanId, "containers", query] as const,
    queryFn: () => api<ContainerPage>(`/orgs/${org}/scans/${scanId}/containers${query}`),
    enabled: !!org,
    placeholderData: (prev) => prev,
  });
}

export function useScanPackages(org: string | null, scanId: string, query: string) {
  return useQuery({
    queryKey: ["org", org ?? "", "scan", scanId, "packages", query] as const,
    queryFn: () => api<PackageAssessmentPage>(`/orgs/${org}/scans/${scanId}/packages${query}`),
    enabled: !!org,
    placeholderData: (prev) => prev,
  });
}

export function useScanSbom(org: string | null, scanId: string, query: string) {
  return useQuery({
    queryKey: ["org", org ?? "", "scan", scanId, "sbom", query] as const,
    queryFn: () => api<ComponentPage>(`/orgs/${org}/scans/${scanId}/sbom${query}`),
    enabled: !!org,
    placeholderData: (prev) => prev,
  });
}

export function useScanLicenses(org: string | null, scanId: string, query: string) {
  return useQuery({
    queryKey: ["org", org ?? "", "scan", scanId, "licenses", query] as const,
    queryFn: () => api<LicenseCheck>(`/orgs/${org}/scans/${scanId}/licenses${query}`),
    enabled: !!org,
    placeholderData: (prev) => prev,
  });
}

export function useScanComparison(org: string | null, scanId: string, query: string) {
  return useQuery({
    queryKey: ["org", org ?? "", "scan", scanId, "compare", query] as const,
    queryFn: () => api<Comparison>(`/orgs/${org}/scans/${scanId}/compare${query}`),
    enabled: !!org,
    placeholderData: (prev) => prev,
  });
}

export function useLicensePolicy(org: string | null) {
  return useQuery({
    queryKey: ["org", org ?? "", "license-policy"] as const,
    queryFn: () => api<LicensePolicy>(`/orgs/${org}/license-policy`),
    enabled: !!org,
  });
}

export function useChangeOptions(org: string | null, scanId: string, dependencyId: string | null) {
  return useQuery({
    queryKey: ["org", org ?? "", "scan", scanId, "options", dependencyId] as const,
    queryFn: () =>
      api<ChangeOptions>(`/orgs/${org}/scans/${scanId}/dependencies/${dependencyId}/options`),
    enabled: !!org && !!dependencyId,
    retry: false,
    staleTime: 5 * 60_000,
  });
}

export function useSimulations(org: string | null, scanId: string) {
  return useQuery({
    queryKey: ["org", org ?? "", "scan", scanId, "simulations"] as const,
    queryFn: () => api<SimulationBrief[]>(`/orgs/${org}/scans/${scanId}/simulations`),
    enabled: !!org,
    refetchInterval: (q) => (q.state.data?.some((s) => isActive(s.status)) ? 3000 : false),
  });
}

export function useSimulation(org: string | null, id: string | null) {
  return useQuery({
    queryKey: ["org", org ?? "", "simulation", id] as const,
    queryFn: () => api<Simulation>(`/orgs/${org}/simulations/${id}`),
    enabled: !!org && !!id,
    refetchInterval: (q) => (isActive(q.state.data?.status) ? 1500 : false),
  });
}

export function useSimulationPatch(org: string | null, id: string) {
  return useQuery({
    queryKey: ["org", org ?? "", "simulation", id, "patch"] as const,
    queryFn: () => api<SimulationPatch>(`/orgs/${org}/simulations/${id}/patch`),
    enabled: !!org,
    retry: false,
  });
}

export function useRunSimulation(org: string | null, scanId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (changes: SimulationChange[]) =>
      api<SimulationBrief>(`/orgs/${org}/scans/${scanId}/simulations`, {
        method: "POST",
        json: { changes },
      }),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["org", org ?? "", "scan", scanId, "simulations"] }),
  });
}

export function useAnalystStatus() {
  return useQuery({
    queryKey: ["analyst-status"] as const,
    queryFn: () => api<AnalystStatus>("/meta/analyst"),
    staleTime: 60_000,
  });
}

export function useAnalystAnswers(org: string | null, scanId: string) {
  return useQuery({
    queryKey: ["org", org ?? "", "scan", scanId, "analyst"] as const,
    queryFn: () => api<AnalystAnswer[]>(`/orgs/${org}/scans/${scanId}/analyst`),
    enabled: !!org,
  });
}

export function useAskAnalyst(org: string | null, scanId: string) {
  const qc = useQueryClient();
  const key = ["org", org ?? "", "scan", scanId, "analyst"];
  return useMutation({
    mutationFn: (json: AnalystRequest) =>
      api<AnalystAnswer>(`/orgs/${org}/scans/${scanId}/analyst`, { method: "POST", json }),
    onSuccess: (answer) => {
      qc.setQueryData<AnalystAnswer[]>(key, (old) => [answer, ...(old ?? [])]);
      return qc.invalidateQueries({ queryKey: key });
    },
  });
}

export function useFinding(org: string | null, id: string) {
  return useQuery({
    queryKey: keys.finding(org ?? "", id),
    queryFn: () => api<FindingDetail>(`/orgs/${org}/findings/${id}`),
    enabled: !!org,
  });
}

export function useMe() {
  return useQuery({
    queryKey: keys.me,
    queryFn: () => api<Me>("/auth/me"),
    retry: (count, err) => !(err instanceof ApiError && err.status === 401) && count < 2,
    staleTime: 60_000,
  });
}

/** The active organisation: the stored choice if still a membership, else the first. */
export function useCurrentOrg() {
  const { data: me } = useMe();
  const storedId = useOrgStore((s) => s.orgId);
  const memberships = me?.memberships ?? [];
  const active = memberships.find((m) => m.organization.id === storedId) ?? memberships[0];
  return active ? { org: active.organization, role: active.role } : null;
}

export function useOrgId(): string | null {
  return useCurrentOrg()?.org.id ?? null;
}

export function useOverview(org: string | null) {
  return useQuery({
    queryKey: keys.overview(org ?? ""),
    queryFn: () => api<Overview>(`/orgs/${org}/overview`),
    enabled: !!org,
    refetchInterval: (q) =>
      q.state.data?.recent_scans.some((s) => s.status === "queued" || s.status === "running")
        ? 3000
        : false,
  });
}

export function useRepositories(org: string | null) {
  return useQuery({
    queryKey: keys.repos(org ?? ""),
    queryFn: () => api<Repository[]>(`/orgs/${org}/repositories`),
    enabled: !!org,
    refetchInterval: (q) =>
      q.state.data?.some((r) => isActive(r.latest_scan?.status)) ? 3000 : false,
  });
}

export function useRepository(org: string | null, id: string) {
  return useQuery({
    queryKey: keys.repo(org ?? "", id),
    queryFn: () => api<RepositoryDetail>(`/orgs/${org}/repositories/${id}`),
    enabled: !!org,
    refetchInterval: (q) => (q.state.data?.scans.some((s) => isActive(s.status)) ? 2500 : false),
  });
}

export function useScan(org: string | null, id: string) {
  return useQuery({
    queryKey: keys.scan(org ?? "", id),
    queryFn: () => api<ScanDetail>(`/orgs/${org}/scans/${id}`),
    enabled: !!org,
    // Poll only while the job is genuinely in progress; stop as soon as it settles.
    refetchInterval: (q) => (isActive(q.state.data?.status) ? 1500 : false),
  });
}

export function useEcosystems() {
  return useQuery({
    queryKey: keys.ecosystems,
    queryFn: () => api<Ecosystem[]>("/meta/ecosystems"),
    staleTime: Infinity,
  });
}

export function isActive(status: string | undefined | null): boolean {
  return status === "queued" || status === "running";
}

// ---- mutations --------------------------------------------------------------

export function useLogout() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api<void>("/auth/logout", { method: "POST" }),
    onSettled: () => qc.clear(),
  });
}

export function useImportGitHub(org: string | null) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { url: string; name?: string }) =>
      api<{ repository: Repository; scan: ScanBrief }>(`/orgs/${org}/repositories/github`, {
        method: "POST",
        json: body,
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["org", org] }),
  });
}

export function useRescan(org: string | null, repoId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      api<ScanBrief>(`/orgs/${org}/repositories/${repoId}/scans`, { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["org", org] }),
  });
}

/** Saves the policy, or removes it when given null. */
export function useSaveLicensePolicy(org: string | null) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (policy: Pick<LicensePolicy, "rules" | "exceptions"> | null) => {
      const path = `/orgs/${org}/license-policy`;
      if (policy) await api<LicensePolicy>(path, { method: "PUT", json: policy });
      else await api<void>(path, { method: "DELETE" });
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["org", org] }),
  });
}

/** For actions whose result shows up in several places of a workspace. */
function useOrgAction<In, Out>(org: string | null, run: (input: In) => Promise<Out>) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: run,
    onSuccess: () => qc.invalidateQueries({ queryKey: ["org", org] }),
  });
}

export function usePolicies(org: string | null) {
  return useQuery({
    queryKey: ["org", org ?? "", "policies"] as const,
    queryFn: () => api<Policy[]>(`/orgs/${org}/policies`),
    enabled: !!org,
  });
}

export function useSavePolicy(org: string | null) {
  return useOrgAction(org, ({ id, ...json }: PolicyInput & { id?: string }) =>
    api<Policy>(`/orgs/${org}/policies${id ? `/${id}` : ""}`, { method: id ? "PUT" : "POST", json }),
  );
}

export function useDeletePolicy(org: string | null) {
  return useOrgAction(org, (id: string) =>
    api<void>(`/orgs/${org}/policies/${id}`, { method: "DELETE" }),
  );
}

export function useAddStarterPolicies(org: string | null) {
  return useOrgAction(org, () =>
    api<Policy[]>(`/orgs/${org}/policies/starter`, { method: "POST" }),
  );
}

export function useScanPolicies(org: string | null, scanId: string) {
  return useQuery({
    queryKey: ["org", org ?? "", "scan", scanId, "policies"] as const,
    queryFn: () => api<ScanPolicies>(`/orgs/${org}/scans/${scanId}/policies`),
    enabled: !!org,
  });
}

export function useEvaluatePolicies(org: string | null, scanId: string) {
  return useOrgAction(org, () =>
    api<ScanPolicies>(`/orgs/${org}/scans/${scanId}/policies`, { method: "POST" }),
  );
}

export function useScanChanges(org: string | null, scanId: string, base: string) {
  return useQuery({
    queryKey: ["org", org ?? "", "scan", scanId, "changes", base] as const,
    queryFn: () => api<ScanChanges>(`/orgs/${org}/scans/${scanId}/changes${qs({ base })}`),
    enabled: !!org,
    placeholderData: (previous) => previous,
  });
}

export function useTimeline(org: string | null, repoId: string, version: string) {
  return useQuery({
    // `version` changes when a scan finishes, so the timeline is read again.
    queryKey: ["org", org ?? "", "repo", repoId, "timeline", version] as const,
    queryFn: () => api<Timeline>(`/orgs/${org}/repositories/${repoId}/timeline`),
    enabled: !!org,
    placeholderData: (previous) => previous,
  });
}

export function useSetSchedule(org: string | null, repoId: string) {
  return useOrgAction(org, (schedule: ScanSchedule) =>
    api<unknown>(`/orgs/${org}/repositories/${repoId}/schedule`, {
      method: "PUT",
      json: { schedule },
    }),
  );
}

export function useWebhook(org: string | null, repoId: string) {
  const path = `/orgs/${org}/repositories/${repoId}/webhook`;
  return {
    enable: useOrgAction(org, () => api<{ path: string; secret: string }>(path, { method: "POST" })),
    disable: useOrgAction(org, () => api<void>(path, { method: "DELETE" })),
  };
}

export function useNotifications(org: string | null) {
  return useQuery({
    queryKey: ["org", org ?? "", "notifications"] as const,
    queryFn: () => api<{ items: AppNotification[]; unread: number }>(`/orgs/${org}/notifications`),
    enabled: !!org,
    refetchInterval: 60_000,
  });
}

export function useMarkNotificationsSeen(org: string | null) {
  return useOrgAction(org, () =>
    api<void>(`/orgs/${org}/notifications/seen`, { method: "POST" }),
  );
}

export function useCiTokens(org: string | null, enabled: boolean) {
  return useQuery({
    queryKey: ["org", org ?? "", "tokens"] as const,
    queryFn: () => api<CiToken[]>(`/orgs/${org}/tokens`),
    enabled: !!org && enabled,
  });
}

export function useCreateCiToken(org: string | null) {
  return useOrgAction(org, (json: { name: string; days: number }) =>
    api<CiToken & { token: string }>(`/orgs/${org}/tokens`, { method: "POST", json }),
  );
}

export function useRevokeCiToken(org: string | null) {
  return useOrgAction(org, (id: string) =>
    api<void>(`/orgs/${org}/tokens/${id}`, { method: "DELETE" }),
  );
}

export function useDeleteRepository(org: string | null) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (repoId: string) =>
      api<void>(`/orgs/${org}/repositories/${repoId}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["org", org] }),
  });
}

/**
 * Multipart upload via XMLHttpRequest, which (unlike fetch) reports real upload
 * progress. Resolves with the parsed JSON body; rejects with ApiError.
 */
export function uploadWithProgress<T>(
  path: string,
  form: FormData,
  onProgress: (fraction: number) => void,
  signal?: AbortSignal,
): Promise<T> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `/api/v1${path}`);
    xhr.withCredentials = true;
    xhr.setRequestHeader("Accept", "application/json");
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) onProgress(e.loaded / e.total);
    };
    xhr.onload = () => {
      let body: unknown = null;
      try {
        body = JSON.parse(xhr.responseText);
      } catch {
        /* non-JSON */
      }
      if (xhr.status >= 200 && xhr.status < 300) return resolve(body as T);
      const err = (body as { error?: { code?: string; message?: string } } | null)?.error;
      reject(
        new ApiError(
          xhr.status,
          err?.code ?? String(xhr.status),
          err?.message ?? (xhr.status === 413 ? "The file is too large" : "Upload failed"),
        ),
      );
    };
    xhr.onerror = () => reject(new ApiError(0, "network", "Upload failed: network error"));
    xhr.onabort = () => reject(new ApiError(0, "aborted", "Upload cancelled"));
    signal?.addEventListener("abort", () => xhr.abort());
    xhr.send(form);
  });
}
