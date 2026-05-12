import React, { useEffect } from "react";
import { NavLink } from "react-router-dom";

const NAV_MAIN = [
  { to: "/dashboard", icon: "dashboard", label: "Dashboard" },
  { to: "/scan", icon: "monitoring", label: "Process Monitor" },
  { to: "/dump", icon: "memory_alt", label: "Memory Dumps" },
  { to: "/forensics", icon: "lab_profile", label: "DFIR Agent" },
  { to: "/verdict", icon: "rule", label: "Verdict Engine" },
];

const ANALYSTS = ["Zaid Ahmed", "Moaaz Nadeem"];

export default function Layout({ children }: { children: React.ReactNode }) {
  useEffect(() => {
    document.body.dataset.theme = "dark";
  }, []);

  return (
    <div className="app-shell flex min-h-screen">

      <aside className="app-sidebar">
        <div className="app-brand">
          <div className="sidebar-brand-row">
            <div className="brand-mark">
              <img
                src="/spectra-logo.png"
                alt="Spectra logo"
                className="h-11 w-11 object-contain"
              />
            </div>
            <div className="min-w-0">
              <div className="brand-title">SPECTRA</div>
              <div className="brand-subtitle">Analyst Workbench</div>
            </div>
          </div>
        </div>

        <nav className="sidebar-nav">
          {NAV_MAIN.map(({ to, icon, label }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                `sidebar-link ${isActive ? "active" : ""}`
              }
            >
              <span className="sidebar-link__icon material-symbols-outlined">
                {icon}
              </span>
              <span className="sidebar-link__label text-sm font-medium">{label}</span>
            </NavLink>
          ))}
        </nav>

        {/* User — dynamic names */}
        <div className="sidebar-footer">
          <div className="sidebar-user">
            <div className="sidebar-user__avatar">
              <span className="material-symbols-outlined">groups</span>
            </div>
            <div className="min-w-0">
              <p className="text-[0.72rem] uppercase tracking-[0.2em] text-slate-500">
                Active Analysts
              </p>
              <div className="space-y-1 pt-1">
                {ANALYSTS.map((analyst) => (
                  <p key={analyst} className="truncate text-sm font-semibold text-slate-100">
                    {analyst}
                  </p>
                ))}
              </div>
            </div>
          </div>
        </div>

      </aside>

      {/* Main */}
      <main className="sidebar-rail">{children}</main>
    </div>
  );
}
