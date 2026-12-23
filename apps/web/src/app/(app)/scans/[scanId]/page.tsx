import { Suspense } from "react";

import { ScanView } from "./scan-view";

export default function ScanPage({ params }: PageProps<"/scans/[scanId]">) {
  return (
    <Suspense>
      <Resolved params={params} />
    </Suspense>
  );
}

async function Resolved({ params }: { params: Promise<{ scanId: string }> }) {
  const { scanId } = await params;
  return <ScanView scanId={scanId} />;
}
