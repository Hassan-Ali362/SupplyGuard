import { Suspense } from "react";

import { AnalystView } from "./analyst-view";

type Props = PageProps<"/scans/[scanId]/analyst">;

export default function AnalystPage(props: Props) {
  return (
    <Suspense>
      <Resolved {...props} />
    </Suspense>
  );
}

async function Resolved({ params, searchParams }: Props) {
  const { scanId } = await params;
  const { finding, simulation } = await searchParams;
  const one = (v: string | string[] | undefined) => (typeof v === "string" ? v : null);
  return <AnalystView scanId={scanId} findingId={one(finding)} simulationId={one(simulation)} />;
}
