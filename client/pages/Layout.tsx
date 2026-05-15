import React from "react";
import { NavLink } from "react-router-dom";

const NAV_ITEMS = [
  {
    to: "/dashboard",
    label: "Dashboard",
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" width="18" height="18">
        <rect x="3" y="3" width="8" height="8" rx="1.5" />
        <rect x="13" y="3" width="8" height="8" rx="1.5" />
        <rect x="3" y="13" width="8" height="8" rx="1.5" />
        <rect x="13" y="13" width="8" height="8" rx="1.5" />
      </svg>
    ),
  },
  {
    to: "/scan",
    label: "Process Monitor",
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" width="18" height="18">
        <polyline points="2,12 5,12 7,6 9,18 11,10 13,14 15,8 17,16 19,12 22,12" />
      </svg>
    ),
  },
  {
    to: "/dump",
    label: "Memory Dumps",
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" width="18" height="18">
        <path d="M12 2L2 7l10 5 10-5-10-5z" />
        <path d="M2 12l10 5 10-5" />
        <path d="M2 17l10 5 10-5" />
      </svg>
    ),
  },
  {
    to: "/forensics",
    label: "DFIR Agent",
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" width="18" height="18">
        <circle cx="11" cy="11" r="7" />
        <line x1="21" y1="21" x2="16.65" y2="16.65" />
        <line x1="8.5" y1="11" x2="13.5" y2="11" />
        <line x1="11" y1="8.5" x2="11" y2="13.5" />
      </svg>
    ),
  },
  {
    to: "/verdict",
    label: "Verdict Engine",
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" width="18" height="18">
        <path d="M12 2l8.66 5v10L12 22l-8.66-5V7L12 2z" />
        <polyline points="8.5,12 11,14.5 15.5,9.5" />
      </svg>
    ),
  },
];

const ANALYSTS = [
  { name: "Zaid Ahmed",   initials: "ZA", role: "Lead Analyst",  colorA: "#00c6ff", colorB: "#0072ff" },
  { name: "Moaaz Nadeem", initials: "MN", role: "Co-Analyst",    colorA: "#0096c7", colorB: "#03045e" },
];

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <div className="app-wrapper">
      {/* Background layers */}
      <div className="mesh-bg" />
      <div className="hex-overlay" />
      <div className="scanline" />
      <div className="ambient-glow" />

      <div className="app-layout">
        {/* ── Sidebar ── */}
        <aside className="sidebar">
          {/* Logo */}
          <div className="sidebar-logo">
            <div className="shield-container">
              <svg style={{ position: "absolute", inset: 0, width: "100%", height: "100%" }} viewBox="0 0 120 120">
                <circle cx="60" cy="60" r="56" fill="none" stroke="rgba(6,182,212,0.25)" strokeWidth="1.5" strokeDasharray="7 5" className="ring-rotate" />
                <circle cx="60" cy="60" r="52" fill="none" stroke="rgba(6,182,212,0.1)" strokeWidth="4" strokeDasharray="1.5 14" className="ring-counter-rotate" />
              </svg>
              <img
                src="/spectra-logo.png"
                alt="Spectra"
                style={{
                  width: "72px",
                  height: "72px",
                  objectFit: "contain",
                  position: "relative",
                  zIndex: 1,
                  filter: "drop-shadow(0 0 14px rgba(6,182,212,0.65)) drop-shadow(0 0 28px rgba(6,182,212,0.35))",
                }}
              />
            </div>
            <div className="sidebar-brand-text">SPECTRA</div>
            <div className="sidebar-brand-sub">Analyst Workbench</div>
          </div>

          {/* Nav */}
          <nav className="sidebar-nav-list">
            {NAV_ITEMS.map(({ to, label, icon }) => (
              <NavLink
                key={to}
                to={to}
                className={({ isActive }) => `nav-item${isActive ? " active" : ""}`}
              >
                <span className="nav-accent" />
                <span className="nav-icon">{icon}</span>
                <span className="nav-label">{label}</span>
              </NavLink>
            ))}
          </nav>

          {/* Analysts */}
          <div className="sidebar-footer">
            <p className="analysts-header">
              <span className="analysts-online-dot" />
              Active Analysts
            </p>
            <div className="analysts-list">
              {ANALYSTS.map((a) => (
                <div key={a.name} className="analyst-card">
                  <div
                    className="analyst-avatar"
                    style={{ background: `linear-gradient(135deg, ${a.colorA}, ${a.colorB})` }}
                  >
                    {a.initials}
                    <div className="analyst-online-dot-sm" />
                  </div>
                  <div style={{ minWidth: 0 }}>
                    <p className="analyst-name">{a.name}</p>
                    <p className="analyst-role">{a.role}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </aside>

        {/* ── Main content ── */}
        <main className="dashboard-main">{children}</main>
      </div>
    </div>
  );
}
