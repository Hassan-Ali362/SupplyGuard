import { cn } from "@/lib/utils";

/** SupplyGuard mark: a dependency chain held inside a guard bracket. */
export function LogoMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" aria-hidden className={cn("size-5", className)}>
      <path
        d="M12 2.5 4 5.5v6.2c0 4.6 3.3 8.4 8 9.8 4.7-1.4 8-5.2 8-9.8V5.5l-8-3Z"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <circle cx="12" cy="8" r="1.6" fill="var(--signal)" />
      <circle cx="8.8" cy="13.4" r="1.4" fill="currentColor" />
      <circle cx="15.2" cy="13.4" r="1.4" fill="currentColor" />
      <path d="M11.2 9.4 9.5 12.1M12.8 9.4l1.7 2.7" stroke="currentColor" strokeWidth="1.2" />
    </svg>
  );
}

export function Wordmark({ className }: { className?: string }) {
  return (
    <span className={cn("flex items-center gap-2 font-semibold tracking-tight", className)}>
      <LogoMark />
      SupplyGuard
    </span>
  );
}
