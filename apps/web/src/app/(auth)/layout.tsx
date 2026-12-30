import { Wordmark } from "@/components/brand";

const FACTS = [
  "Import a repository from a ZIP archive or a public GitHub URL. Archives are unpacked defensively and repository code is never executed.",
  "Every scan is an immutable snapshot, with a step-by-step record of what it actually did.",
  "Findings come only from real scanners and advisory databases, never generated.",
];

export default function AuthLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="dark auth-theme relative flex min-h-screen flex-col overflow-hidden bg-background text-foreground">
      {/* The landing page's planet, at the size it has there. */}
      <div
        aria-hidden
        className="pointer-events-none absolute top-0 left-1/2 aspect-[1.9/0.5] w-[clamp(700px,min(105vw,168vh),1500px)] -translate-x-1/2 bg-[url(/welcome/assets/horizon.webp)] bg-size-[100%_100%]"
      />
      <header className="relative mx-auto w-full max-w-6xl px-4 py-6 sm:px-6">
        <a href="/welcome" aria-label="SupplyGuard, home page" className="inline-block text-foreground">
          <Wordmark className="text-lg" />
        </a>
      </header>
      <main className="relative mx-auto grid w-full max-w-6xl flex-1 items-center gap-16 px-4 pt-24 pb-12 sm:px-6 lg:grid-cols-[minmax(0,1fr)_420px] lg:pt-44">
        <section className="hidden lg:block">
          <h2 className="max-w-lg text-5xl leading-[1.04] font-semibold tracking-[-0.035em] text-balance">
            Know what your software is <span className="text-[#9102ff]">built from.</span>
          </h2>
          <p className="mt-5 text-lg font-medium">And what that exposes you to.</p>
          <ul className="mt-8 max-w-lg space-y-4 text-sm leading-relaxed text-muted-foreground">
            {FACTS.map((fact) => (
              <li key={fact} className="flex gap-3">
                <span className="mt-2 size-1.5 shrink-0 rounded-full bg-signal" />
                {fact}
              </li>
            ))}
          </ul>
        </section>
        <div className="mx-auto w-full max-w-[420px] rounded-3xl border border-[#a64dff]/35 bg-surface p-6 shadow-[0_0_90px_-20px_rgb(137_4_254/45%)] sm:p-8">
          {children}
        </div>
      </main>
    </div>
  );
}
