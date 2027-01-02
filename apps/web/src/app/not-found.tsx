import type { Metadata } from "next";
import Link from "next/link";

import { Wordmark } from "@/components/brand";
import { Button } from "@/components/ui/button";

export const metadata: Metadata = { title: "Page not found" };

export default function NotFound() {
  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-4 px-4 text-center">
      <Wordmark className="text-lg" />
      <h1 className="text-2xl font-semibold tracking-tight">Page not found</h1>
      <p className="max-w-sm text-sm text-muted-foreground">
        This address doesn’t lead anywhere. The link may be old or mistyped.
      </p>
      <Button asChild size="sm">
        <Link href="/">Back to SupplyGuard</Link>
      </Button>
    </main>
  );
}
