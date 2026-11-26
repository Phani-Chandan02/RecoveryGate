import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Boxes,
  FileCheck2,
  FileCode2,
  GitFork,
  HardDriveDownload,
  LayoutDashboard,
  Settings,
  ShieldCheck,
} from "lucide-react";

const navItems = [
  { to: "/", label: "Executive Overview", icon: LayoutDashboard },
  { to: "/applications", label: "Application Inventory", icon: Boxes },
  { to: "/dependencies", label: "Dependency Explorer", icon: GitFork },
  { to: "/contracts", label: "Recovery Contract Studio", icon: FileCode2 },
  { to: "/recovery-points", label: "Backup & Recovery Points", icon: HardDriveDownload },
  { to: "/drills", label: "Recovery Drill Centre", icon: Activity },
  { to: "/incidents", label: "Incident Workspace", icon: AlertTriangle },
  { to: "/assurance", label: "Recovery Assurance", icon: ShieldCheck },
  { to: "/reports", label: "Evidence & Reports", icon: FileCheck2 },
  { to: "/settings", label: "Audit & Settings", icon: Settings },
];

export function AppShell() {
  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900">
      <aside className="w-64 shrink-0 bg-navy-900 text-slate-200 flex flex-col border-r border-slate-800">
        <div className="px-5 py-5 border-b border-slate-800">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-6 w-6 text-teal-400" />
            <div>
              <h1 className="text-base font-semibold tracking-tight text-white">
                RecoveryGate
              </h1>
              <p className="text-xs text-slate-400">Cyber Recovery Assurance</p>
            </div>
          </div>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1" aria-label="Main navigation">
          {navItems.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2 text-sm font-medium rounded border-l-2 transition-colors ${
                  isActive
                    ? "bg-navy-800 text-white border-teal-400"
                    : "text-slate-300 border-transparent hover:bg-navy-800/60 hover:text-white"
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="px-5 py-3 border-t border-slate-800 text-xs text-slate-400">
          Environment: Disposable Lab
        </div>
      </aside>

      <main className="flex-1 min-w-0">
        <header className="bg-white border-b border-slate-200 px-8 py-4 flex items-center justify-between">
          <span className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Dependency-Aware Recovery Readiness &amp; Assurance
          </span>
          <span className="text-xs px-2.5 py-1 bg-slate-100 text-slate-700 border border-slate-200 rounded font-mono">
            Foundation Phase
          </span>
        </header>
        <div className="p-8">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
