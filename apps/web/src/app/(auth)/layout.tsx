import Link from "next/link";

import { Wordmark } from "@/components/brand";

export default function AuthLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="grid min-h-screen lg:grid-cols-[1fr_minmax(0,560px)]">
      <div className="flex flex-col px-8 py-8">
        <Link href="/login" className="w-fit text-foreground">
          <Wordmark />
        </Link>
        <div className="flex flex-1 items-center justify-center py-12">
          <div className="w-full max-w-sm">{children}</div>
        </div>
      </div>
      <aside className="hidden border-l bg-surface lg:flex lg:flex-col lg:justify-center lg:px-14">
        <p className="font-mono text-xs tracking-wide text-signal">SUPPLY CHAIN SECURITY</p>
        <h2 className="mt-3 text-2xl font-semibold leading-snug tracking-tight">
          Know what your software is built from, and what that exposes you to.
        </h2>
        <ul className="mt-8 space-y-4 text-sm text-muted-foreground">
          <li className="flex gap-3">
            <span className="mt-2 size-1.5 shrink-0 rounded-full bg-signal" />
            Import a repository from a ZIP archive or a public GitHub URL. Archives are unpacked
            defensively and repository code is never executed.
          </li>
          <li className="flex gap-3">
            <span className="mt-2 size-1.5 shrink-0 rounded-full bg-subtle" />
            Every scan is an immutable snapshot, with a step-by-step record of what it actually did.
          </li>
          <li className="flex gap-3">
            <span className="mt-2 size-1.5 shrink-0 rounded-full bg-subtle" />
            Findings come only from real scanners and advisory databases, never generated.
          </li>
        </ul>
      </aside>
    </div>
  );
}
