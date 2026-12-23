import { Suspense } from "react";

import { RepositoryView } from "./repository-view";

export default function RepositoryPage({ params }: PageProps<"/repositories/[repoId]">) {
  return (
    <Suspense>
      <Resolved params={params} />
    </Suspense>
  );
}

async function Resolved({ params }: { params: Promise<{ repoId: string }> }) {
  const { repoId } = await params;
  return <RepositoryView repoId={repoId} />;
}
