"use client";

import {
  BookOpen,
  Building2,
  ClipboardCheck,
  FolderKanban,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  Users,
  X,
  type LucideIcon,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { useAuth } from "./AuthProvider";
import { Logo } from "./Logo";
import { FeedbackProvider, useNavigationGuard } from "./feedback";
import { Spinner } from "./ui";
import { GLOBAL_ROLE_LABEL } from "@/lib/constants";

interface NavItem {
  href: string;
  label: string;
  icon: LucideIcon;
}

const NAV: NavItem[] = [
  { href: "/", label: "Dashboard", icon: LayoutDashboard },
  { href: "/projects", label: "Projects", icon: FolderKanban },
  { href: "/findings", label: "Remediation tracker", icon: ClipboardCheck },
  { href: "/library", label: "Findings library", icon: BookOpen },
  { href: "/checklists", label: "Checklists", icon: ListChecks },
];

const CLIENTS_NAV: NavItem = { href: "/clients", label: "Clients", icon: Building2 };

const ADMIN_NAV: NavItem[] = [
  { href: "/admin/users", label: "Users", icon: Users },
  { href: "/admin/settings", label: "Settings", icon: Settings },
];

const COLLAPSE_KEY = "penrep.sidebar.collapsed";

function NavLink({ item, collapsed, onNavigate }: { item: NavItem; collapsed: boolean; onNavigate?: () => void }) {
  const pathname = usePathname();
  const active = item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
  const Icon = item.icon;
  return (
    <Link
      href={item.href}
      onClick={onNavigate}
      title={collapsed ? item.label : undefined}
      aria-current={active ? "page" : undefined}
      className={`flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition ${collapsed ? "justify-center px-2" : ""} ${
        active ? "bg-white/10 text-white" : "text-ink-300 hover:bg-white/[0.06] hover:text-white"
      }`}
    >
      <Icon className="h-[18px] w-[18px] shrink-0" aria-hidden />
      {!collapsed && <span className="truncate">{item.label}</span>}
      {collapsed && <span className="sr-only">{item.label}</span>}
    </Link>
  );
}

function Sidebar({ collapsed, onToggle, onNavigate }: { collapsed: boolean; onToggle?: () => void; onNavigate?: () => void }) {
  const { user, logout } = useAuth();
  const guard = useNavigationGuard();
  if (!user) return null;
  const items = NAV.filter((n) => user.role !== "developer" || !["/library", "/checklists"].includes(n.href));
  if (user.role === "admin" || user.role === "manager") items.push(CLIENTS_NAV);
  const initials = user.full_name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase())
    .join("");

  return (
    <div className="flex h-full flex-col bg-ink-950 px-3 py-4">
      <div className={`mb-6 flex items-center ${collapsed ? "justify-center" : "justify-between px-2"}`}>
        <Link href="/" onClick={onNavigate} className="flex items-center gap-2" aria-label="PenRep home">
          <Logo size={32} />
          {!collapsed && (
            <span>
              <span className="block text-base font-bold leading-tight tracking-tight text-white">PenRep</span>
              <span className="block text-[11px] leading-tight text-ink-400">Security testing hub</span>
            </span>
          )}
        </Link>
      </div>
      <nav className="flex flex-1 flex-col gap-1 overflow-y-auto" aria-label="Main">
        {items.map((n) => (
          <NavLink key={n.href} item={n} collapsed={collapsed} onNavigate={onNavigate} />
        ))}
        {user.role === "admin" && (
          <>
            {collapsed ? (
              <div className="mx-2 my-3 border-t border-white/10" />
            ) : (
              <div className="mt-6 px-3 pb-1 text-xs font-medium text-ink-400">Administration</div>
            )}
            {ADMIN_NAV.map((n) => (
              <NavLink key={n.href} item={n} collapsed={collapsed} onNavigate={onNavigate} />
            ))}
          </>
        )}
      </nav>
      <div className="space-y-1 border-t border-white/10 pt-3">
        <Link
          href="/account"
          onClick={onNavigate}
          title={collapsed ? `${user.full_name} – account` : undefined}
          className={`flex items-center gap-3 rounded-md px-2 py-2 hover:bg-white/10 ${collapsed ? "justify-center" : ""}`}
        >
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-ink-700 text-xs font-semibold text-white">{initials || "?"}</span>
          {!collapsed && (
            <span className="min-w-0">
              <span className="block truncate text-sm font-medium text-white">{user.full_name}</span>
              <span className="block truncate text-xs text-ink-400">{GLOBAL_ROLE_LABEL[user.role ?? "pentester"]}</span>
            </span>
          )}
        </Link>
        <button
          className={`flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-sm text-ink-300 hover:bg-white/[0.06] hover:text-white ${collapsed ? "justify-center px-2" : ""}`}
          onClick={() => void guard(() => void logout())}
          title={collapsed ? "Sign out" : undefined}
        >
          <LogOut className="h-[18px] w-[18px]" aria-hidden />
          {collapsed ? <span className="sr-only">Sign out</span> : "Sign out"}
        </button>
        {onToggle && (
          <button
            className={`hidden w-full items-center gap-3 rounded-md px-3 py-2 text-left text-sm text-ink-400 hover:bg-white/[0.06] hover:text-white lg:flex ${collapsed ? "justify-center px-2" : ""}`}
            onClick={onToggle}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            title={collapsed ? "Expand sidebar" : undefined}
          >
            {collapsed ? <PanelLeftOpen className="h-[18px] w-[18px]" aria-hidden /> : <PanelLeftClose className="h-[18px] w-[18px]" aria-hidden />}
            {!collapsed && "Collapse"}
          </button>
        )}
      </div>
    </div>
  );
}

function Shell({ children }: { children: React.ReactNode }) {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const pathname = usePathname();

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- read persisted preference after hydration
    setCollapsed(localStorage.getItem(COLLAPSE_KEY) === "1");
  }, []);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- close the drawer on navigation
    setMobileOpen(false);
  }, [pathname]);

  const toggle = () =>
    setCollapsed((c) => {
      localStorage.setItem(COLLAPSE_KEY, c ? "0" : "1");
      return !c;
    });

  return (
    <div className="flex min-h-screen">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-[70] focus:rounded focus:bg-white focus:px-3 focus:py-2 focus:shadow">
        Skip to content
      </a>
      <aside className={`sticky top-0 hidden h-screen shrink-0 transition-[width] lg:block print:hidden ${collapsed ? "w-16" : "w-60"}`}>
        <Sidebar collapsed={collapsed} onToggle={toggle} />
      </aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden print:hidden" role="dialog" aria-modal="true" aria-label="Navigation">
          <div className="absolute inset-0 bg-slate-900/50" onClick={() => setMobileOpen(false)} />
          <div className="relative h-full w-64">
            <Sidebar collapsed={false} onNavigate={() => setMobileOpen(false)} />
            <button className="absolute right-2 top-4 rounded p-1 text-white/80 hover:bg-white/10" onClick={() => setMobileOpen(false)} aria-label="Close navigation">
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-slate-200 bg-white px-4 py-2 lg:hidden print:hidden">
          <button className="rounded p-1.5 text-slate-600 hover:bg-slate-100" onClick={() => setMobileOpen(true)} aria-label="Open navigation">
            <Menu className="h-5 w-5" />
          </button>
          <span className="font-semibold text-slate-900">PenRep</span>
        </header>
        <main id="main" className="min-w-0 flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {children}
        </main>
      </div>
    </div>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth();
  const router = useRouter();
  const pathname = usePathname();

  useEffect(() => {
    if (!loading && !user) router.replace(`/login?next=${encodeURIComponent(pathname)}`);
  }, [loading, user, router, pathname]);

  if (loading || !user) return <Spinner />;

  return (
    <FeedbackProvider>
      <Shell>{children}</Shell>
    </FeedbackProvider>
  );
}
