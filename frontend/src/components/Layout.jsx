import { NavLink, Outlet } from "react-router-dom";
import {
  ShieldCheck,
  LayoutDashboard,
  Crosshair,
  Code2,
  FileText,
  Bluetooth,
} from "lucide-react";

const NAV = [
  { to: "/", icon: LayoutDashboard, label: "Dashboard" },
  { to: "/assessment", icon: Crosshair, label: "New Assessment" },
  { to: "/analysis", icon: Code2, label: "Source Analysis" },
  { to: "/reports", icon: FileText, label: "Reports" },
];

export default function Layout() {
  return (
    <div className="flex h-screen overflow-hidden">
      {/* Sidebar */}
      <aside className="flex w-60 shrink-0 flex-col border-r border-slate-700/50 bg-slate-950">
        {/* Brand */}
        <div className="flex items-center gap-3 border-b border-slate-700/50 px-5 py-5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-blue-600">
            <ShieldCheck className="h-5 w-5 text-white" />
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight text-white">
              FLUORIDEX
            </h1>
            <p className="text-[10px] font-medium uppercase tracking-widest text-slate-500">
              BT Security
            </p>
          </div>
        </div>

        {/* Nav */}
        <nav className="flex-1 space-y-0.5 px-3 py-4">
          {NAV.map(({ to, icon: Icon, label }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
                  isActive
                    ? "bg-blue-600/20 text-blue-400"
                    : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                }`
              }
            >
              <Icon className="h-4 w-4" />
              {label}
            </NavLink>
          ))}
        </nav>

        {/* Footer */}
        <div className="border-t border-slate-700/50 px-5 py-4">
          <div className="flex items-center gap-2 text-xs text-slate-600">
            <Bluetooth className="h-3.5 w-3.5" />
            <span>Fluoride Stack Research</span>
          </div>
          <p className="mt-1 text-[10px] text-slate-700">
            CVE-2023-40129 / CVE-2023-35673
          </p>
        </div>
      </aside>

      {/* Main content */}
      <main className="flex-1 overflow-y-auto bg-slate-900 p-6">
        <Outlet />
      </main>
    </div>
  );
}
