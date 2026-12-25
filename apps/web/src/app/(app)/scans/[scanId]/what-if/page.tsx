import { Suspense } from "react";

import { WhatIfView } from "./what-if-view";

type Props = PageProps<"/scans/[scanId]/what-if">;

export default function WhatIfPage(props: Props) {
  return (
    <Suspense>
      <Resolved {...props} />
    </Suspense>
  );
}

async function Resolved({ params, searchParams }: Props) {
  const { scanId } = await params;
  const { package: chosen } = await searchParams;
  return <WhatIfView scanId={scanId} initialPackage={typeof chosen === "string" ? chosen : null} />;
}
