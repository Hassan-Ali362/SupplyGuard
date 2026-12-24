"use client";

import { useDeferredValue, useState } from "react";

import {
  DEFAULT_FILTERS,
  FindingFilterBar,
  FindingsTable,
  Pager,
  filterParams,
} from "@/components/findings-table";
import { ErrorState, PageHeader, Panel } from "@/components/page";
import { errorMessage } from "@/lib/api";
import { qs, useOrgFindings, useOrgId, useOverview } from "@/lib/queries";

export default function FindingsPage() {
  const orgId = useOrgId();
  const [filters, setFilters] = useState(DEFAULT_FILTERS);
  const deferred = useDeferredValue(filters);
  const findings = useOrgFindings(orgId, qs(filterParams(deferred)));
  const overview = useOverview(orgId);
  const partial = overview.data?.findings.partial_scans ?? 0;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Findings"
        description="Known advisories matching packages in the latest finished scan of each repository."
      />
      {partial > 0 ? (
        <Panel className="border-sev-medium/30 px-4 py-3 text-sm text-muted-foreground">
          {partial} of these scans had partial results, so this list may be incomplete. Open the
          repository and rescan to fill the gaps.
        </Panel>
      ) : null}
      <FindingFilterBar value={filters} onChange={setFilters} />
      {findings.isError ? (
        <ErrorState message={errorMessage(findings.error)} onRetry={() => findings.refetch()} />
      ) : (
        <Panel>
          <FindingsTable
            items={findings.data?.items}
            loading={findings.isFetching}
            showRepository
            empty={
              overview.data && overview.data.findings.scans_considered === 0
                ? "No finished scans yet. Add a repository to scan it."
                : "No findings match. This covers analysed ecosystems only (npm, Python, Go and Rust)."
            }
          />
          <Pager
            page={filters.page}
            total={findings.data?.total ?? 0}
            onPage={(page) => setFilters({ ...filters, page })}
          />
        </Panel>
      )}
    </div>
  );
}
