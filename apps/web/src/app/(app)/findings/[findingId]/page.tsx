import { Suspense } from "react";

import { FindingView } from "./finding-view";

export default function FindingPage({ params }: PageProps<"/findings/[findingId]">) {
  return (
    <Suspense>
      <Resolved params={params} />
    </Suspense>
  );
}

async function Resolved({ params }: { params: Promise<{ findingId: string }> }) {
  const { findingId } = await params;
  return <FindingView findingId={findingId} />;
}
