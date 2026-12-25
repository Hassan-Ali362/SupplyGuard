"use client";

import { Bell, ChevronsUpDown, ClipboardCheck, FolderGit2, LayoutDashboard, LogOut, Monitor, Moon, Scale, ShieldAlert, Sun } from "lucide-react";
import Link from "next/link";
import { useTheme } from "next-themes";
import { usePathname, useRouter } from "next/navigation";
import { Suspense, useEffect } from "react";

import { Wordmark } from "@/components/brand";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Skeleton } from "@/components/ui/skeleton";
import { ApiError } from "@/lib/api";
import { useOrgStore } from "@/lib/org-store";
import { useCurrentOrg, useLogout, useMe, useNotifications, useOrgId } from "@/lib/queries";
import { cn } from "@/lib/utils";

const NAV = [
  { href: "/", label: "Overview", icon: LayoutDashboard },
  { href: "/repositories", label: "Repositories", icon: FolderGit2 },
  { href: "/findings", label: "Findings", icon: ShieldAlert },
  { href: "/policies", label: "Policies", icon: ClipboardCheck },
  { href: "/licences", label: "Licence policy", icon: Scale },
  { href: "/notifications", label: "Notifications", icon: Bell },
];

const THEMES = [
  { value: "light", label: "Light", icon: Sun },
  { value: "dark", label: "Dark", icon: Moon },
  { value: "system", label: "Same as system", icon: Monitor },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const me = useMe();
  const unauthenticated = me.error instanceof ApiError && me.error.status === 401;

  useEffect(() => {
    if (unauthenticated) {
      const next = window.location.pathname + window.location.search;
      router.replace(next === "/" ? "/login" : `/login?next=${encodeURIComponent(next)}`);
    }
  }, [unauthenticated, router]);

  if (me.isPending || unauthenticated) {
    return (
      <div className="flex h-screen items-center justify-center">
        <Skeleton className="h-4 w-32" />
      </div>
    );
  }

  if (me.isError) {
    return (
      <div className="flex h-screen flex-col items-center justify-center gap-3 text-sm">
        <p className="text-muted-foreground">SupplyGuard can’t reach its API right now.</p>
        <button className="text-signal hover:underline" onClick={() => me.refetch()}>
          Try again
        </button>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 flex h-screen w-60 shrink-0 flex-col border-r border-sidebar-border bg-sidebar">
        <div className="flex h-14 items-center px-4">
          <Link href="/" className="text-foreground">
            <Wordmark className="text-[15px]" />
          </Link>
        </div>
        <div className="px-3">
          <OrgSwitcher />
        </div>
        <nav className="mt-4 flex flex-col gap-0.5 px-3" aria-label="Main">
          <Suspense fallback={<NavLinks active={null} />}>
            <ActiveNavLinks />
          </Suspense>
        </nav>
        <div className="mt-auto border-t border-sidebar-border p-3">
          <UserMenu />
        </div>
      </aside>
      <main className="min-w-0 flex-1">
        <div className="mx-auto max-w-6xl px-8 py-8">{children}</div>
      </main>
    </div>
  );
}

function ActiveNavLinks() {
  return <NavLinks active={usePathname()} />;
}

function NavLinks({ active }: { active: string | null }) {
  const unread = useNotifications(useOrgId()).data?.unread ?? 0;
  return NAV.map(({ href, label, icon: Icon }) => {
    const isActive =
      active !== null &&
      (href === "/" ? active === "/" : active === href || active.startsWith(`${href}/`));
    return (
      <Link
        key={href}
        href={href}
        aria-current={isActive ? "page" : undefined}
        className={cn(
          "flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm text-sidebar-foreground transition-colors hover:bg-sidebar-accent hover:text-foreground",
          isActive && "bg-sidebar-accent text-foreground",
        )}
      >
        <Icon className={cn("size-4", isActive ? "text-signal" : "text-subtle")} aria-hidden />
        {label}
        {href === "/notifications" && unread ? (
          <span className="tnum ml-auto rounded bg-signal/15 px-1.5 text-xs text-signal">
            {unread > 99 ? "99+" : unread}
            <span className="sr-only"> unread</span>
          </span>
        ) : null}
      </Link>
    );
  });
}

function OrgSwitcher() {
  const { data: me } = useMe();
  const current = useCurrentOrg();
  const setOrgId = useOrgStore((s) => s.setOrgId);
  if (!current || !me) return null;

  const label = (
    <div className="min-w-0 text-left">
      <div className="truncate text-sm font-medium text-foreground">{current.org.name}</div>
      <div className="text-xs capitalize text-subtle">{current.role}</div>
    </div>
  );
  if (me.memberships.length < 2) {
    return <div className="rounded-md border border-sidebar-border px-2.5 py-2">{label}</div>;
  }
  return (
    <DropdownMenu>
      <DropdownMenuTrigger className="flex w-full items-center justify-between gap-2 rounded-md border border-sidebar-border px-2.5 py-2 hover:bg-sidebar-accent">
        {label}
        <ChevronsUpDown className="size-4 text-subtle" aria-hidden />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="w-56">
        <DropdownMenuLabel>Organizations</DropdownMenuLabel>
        {me.memberships.map((m) => (
          <DropdownMenuItem key={m.organization.id} onSelect={() => setOrgId(m.organization.id)}>
            {m.organization.name}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function UserMenu() {
  const router = useRouter();
  const { data: me } = useMe();
  const logout = useLogout();
  const { theme, setTheme } = useTheme();
  if (!me) return null;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger className="flex w-full items-center gap-2.5 rounded-md px-2 py-1.5 text-left hover:bg-sidebar-accent">
        <span className="flex size-7 items-center justify-center rounded-full bg-surface-raised text-xs font-medium">
          {me.user.display_name.slice(0, 1).toUpperCase()}
        </span>
        <span className="min-w-0">
          <span className="block truncate text-sm text-foreground">{me.user.display_name}</span>
          <span className="block truncate text-xs text-subtle">{me.user.email}</span>
        </span>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" side="top" className="w-56">
        <DropdownMenuLabel className="text-xs font-normal text-subtle">Theme</DropdownMenuLabel>
        <DropdownMenuRadioGroup value={theme} onValueChange={setTheme}>
          {THEMES.map(({ value, label, icon: Icon }) => (
            <DropdownMenuRadioItem key={value} value={value}>
              <Icon className="size-4" aria-hidden /> {label}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
        <DropdownMenuSeparator />
        <DropdownMenuItem
          onSelect={() => logout.mutate(undefined, { onSettled: () => router.replace("/login") })}
        >
          <LogOut className="size-4" aria-hidden /> Sign out
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuLabel className="text-xs font-normal text-subtle">
          SupplyGuard 0.1 · local
        </DropdownMenuLabel>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
