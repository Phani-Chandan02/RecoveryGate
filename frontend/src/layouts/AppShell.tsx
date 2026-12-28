import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  Boxes,
  FileCheck2,
  FileCode2,
  GitFork,
  HardDriveDownload,
  LayoutDashboard,
  LogOut,
  Menu,
  Settings,
  ShieldCheck,
  X,
} from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { fetchApiHealth } from "../services/apiClient";
import { AuthLoginView } from "../components/AuthLoginView";

const navItems = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/applications", label: "Applications", icon: Boxes },
  { to: "/dependencies", label: "Dependency Graph", icon: GitFork },
  { to: "/contracts", label: "Recovery Contracts", icon: FileCode2 },
  { to: "/recovery-points", label: "Recovery Points", icon: HardDriveDownload },
  { to: "/drills", label: "Recovery Drills", icon: Activity },
  { to: "/incidents", label: "Incident Workspace", icon: AlertTriangle },
  { to: "/assurance", label: "Security & Forensics", icon: ShieldCheck },
  { to: "/reports", label: "Evidence Reports", icon: FileCheck2 },
  { to: "/settings", label: "Audit & Settings", icon: Settings },
];

export function AppShell() {
  const { user, isLoading, logout } = useAuth();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const healthQuery = useQuery({
    queryKey: ["api-health"],
    queryFn: fetchApiHealth,
    refetchInterval: 30_000,
    retry: 1,
  });

  if (isLoading) {
    return (
      <div className="min-h-[100svh] rg-ambient-canvas flex items-center justify-center p-6">
        <div className="rg-glass-surface rounded-2xl px-6 py-4 text-sm text-slate-300">
          Restoring RecoveryGate control-plane session...
        </div>
      </div>
    );
  }

  if (!user) {
    return <AuthLoginView />;
  }

  const renderNavLinks = (onSelect?: () => void) => (
    <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto" aria-label="Main navigation">
      {navItems.map(({ to, label, icon: Icon }) => (
        <NavLink
          key={to}
          to={to}
          end={to === "/"}
          onClick={onSelect}
          className={({ isActive }) =>
            `rg-focus-ring flex items-center gap-3 px-3.5 py-2.5 text-sm font-medium rounded-xl transition-all duration-200 ease-spring ${
              isActive
                ? "bg-teal-400/15 text-teal-100 shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_0_0_1px_rgba(45,212,191,0.32)]"
                : "text-slate-300 hover:bg-slate-800/50 hover:text-white"
            }`
          }
        >
          <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span className="truncate">{label}</span>
        </NavLink>
      ))}
    </nav>
  );

  return (
    <div className="flex min-h-[100svh] rg-ambient-canvas text-slate-100 overflow-x-hidden">
      {/* Desktop glass sidebar */}
      <aside className="hidden lg:flex w-64 shrink-0 flex-col bg-slate-950/65 backdrop-blur-xl border-r border-slate-800/80">
        <div className="px-5 py-5 border-b border-slate-800/80 flex items-center gap-3">
          <div className="h-9 w-9 rounded-xl bg-teal-400/15 border border-teal-300/35 flex items-center justify-center">
            <ShieldCheck className="h-5 w-5 text-teal-300" aria-hidden="true" />
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight text-white">RecoveryGate</h1>
            <p className="text-[11px] text-slate-400">Cyber Recovery Assurance</p>
          </div>
        </div>

        {renderNavLinks()}

        <div className="p-4 border-t border-slate-800/80 space-y-2.5">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-400">API Status</span>
            {healthQuery.data?.status === "ok" ? (
              <span className="inline-flex items-center gap-1.5 text-emerald-300 font-medium">
                <span className="h-2 w-2 rounded-full bg-emerald-400" />
                Live
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 text-rose-300 font-medium">
                <span className="h-2 w-2 rounded-full bg-rose-400" />
                Offline
              </span>
            )}
          </div>
          <div className="rounded-xl bg-slate-900/65 border border-slate-800 px-3 py-2">
            <p className="text-xs font-medium text-slate-200 truncate">{user.full_name}</p>
            <p className="text-[11px] font-mono-tech text-teal-300 uppercase mt-0.5">
              {user.role}
            </p>
          </div>
          <button
            type="button"
            onClick={logout}
            className="rg-focus-ring w-full inline-flex items-center justify-center gap-2 rounded-xl px-3 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800/70 hover:text-white transition-colors"
          >
            <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      {/* Mobile slide-over drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/75 backdrop-blur-sm"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-50 w-72 max-w-[85vw] flex flex-col bg-slate-950/95 border-r border-slate-800">
            <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <ShieldCheck className="h-5 w-5 text-teal-300" aria-hidden="true" />
                <span className="font-bold text-white">RecoveryGate</span>
              </div>
              <button
                type="button"
                aria-label="Close navigation menu"
                onClick={() => setMobileNavOpen(false)}
                className="rg-focus-ring rounded-lg p-1.5 text-slate-400 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            {renderNavLinks(() => setMobileNavOpen(false))}
            <div className="p-4 border-t border-slate-800 flex items-center justify-between">
              <div>
                <p className="text-xs font-medium text-slate-200">{user.email}</p>
                <p className="text-[11px] font-mono-tech text-teal-300">{user.role}</p>
              </div>
              <button
                type="button"
                onClick={logout}
                aria-label="Sign out"
                className="rg-focus-ring rounded-lg p-2 text-slate-300 hover:bg-slate-800"
              >
                <LogOut className="h-4 w-4" />
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main workspace column */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-30 bg-slate-950/60 backdrop-blur-xl border-b border-slate-800/80 px-4 sm:px-8 py-3.5 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="rg-focus-ring lg:hidden rounded-xl p-2 bg-slate-900/70 border border-slate-700/70 text-slate-200"
            >
              <Menu className="h-5 w-5" />
            </button>
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 truncate">
              Disposable Kubernetes Lab &middot; Contract-Driven Assurance
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <span className="hidden sm:inline-flex items-center px-2.5 py-1 rounded-full text-[11px] font-mono-tech bg-sky-400/10 text-sky-200 border border-sky-400/30">
              RBAC: {user.role}
            </span>
          </div>
        </header>

        <main className="flex-1 min-w-0 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
