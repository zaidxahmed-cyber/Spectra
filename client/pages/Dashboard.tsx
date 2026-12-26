import React, { useMemo } from "react";
import { useScanContext } from "../lib/ScanContext";

// ── Circuit icon (exact reference SVG) ──────────────────────────────────────
function CircuitIcon() {
  return (
    <svg width="170" height="64" viewBox="0 0 170 64" fill="none" className="circuit-icon">
      <circle cx="85" cy="32" r="12" stroke="#22d3ee" strokeWidth="1.5" fill="rgba(6,182,212,0.1)" />
      <circle cx="85" cy="32" r="5" fill="#22d3ee" opacity="0.7" />
      <line x1="73" y1="32" x2="42" y2="32" stroke="#22d3ee" strokeWidth="1.2" opacity="0.6" />
      <circle cx="42" cy="32" r="6" stroke="#22d3ee" strokeWidth="1" fill="rgba(6,182,212,0.08)" />
      <circle cx="42" cy="32" r="2.5" fill="#22d3ee" opacity="0.5" />
      <line x1="36" y1="32" x2="16" y2="14" stroke="#22d3ee" strokeWidth="0.8" opacity="0.5" />
      <circle cx="16" cy="14" r="3.5" fill="#22d3ee" opacity="0.4" />
      <line x1="36" y1="32" x2="16" y2="50" stroke="#22d3ee" strokeWidth="0.8" opacity="0.5" />
      <circle cx="16" cy="50" r="3.5" fill="#22d3ee" opacity="0.4" />
      <line x1="12.5" y1="14" x2="4" y2="14" stroke="#22d3ee" strokeWidth="0.5" opacity="0.3" />
      <line x1="12.5" y1="50" x2="4" y2="50" stroke="#22d3ee" strokeWidth="0.5" opacity="0.3" />
      <line x1="97" y1="32" x2="128" y2="32" stroke="#22d3ee" strokeWidth="1.2" opacity="0.6" />
      <circle cx="128" cy="32" r="6" stroke="#22d3ee" strokeWidth="1" fill="rgba(6,182,212,0.08)" />
      <circle cx="128" cy="32" r="2.5" fill="#22d3ee" opacity="0.5" />
      <line x1="134" y1="32" x2="154" y2="14" stroke="#22d3ee" strokeWidth="0.8" opacity="0.5" />
      <circle cx="154" cy="14" r="3.5" fill="#22d3ee" opacity="0.4" />
      <line x1="134" y1="32" x2="154" y2="50" stroke="#22d3ee" strokeWidth="0.8" opacity="0.5" />
      <circle cx="154" cy="50" r="3.5" fill="#22d3ee" opacity="0.4" />
      <line x1="157.5" y1="14" x2="166" y2="14" stroke="#22d3ee" strokeWidth="0.5" opacity="0.3" />
      <line x1="157.5" y1="50" x2="166" y2="50" stroke="#22d3ee" strokeWidth="0.5" opacity="0.3" />
    </svg>
  );
}

// ── Progress ring (exact reference SVG) ─────────────────────────────────────
function ProgressRing({ id, count, pct, label }: { id: string; count: number; pct: number; label: string }) {
  const s = 290;
  const cx = s / 2, cy = s / 2;
  const r1 = 132, r2 = 115, r3 = 98, r4 = 78;
  const circ2 = 2 * Math.PI * r2;
  const clampedPct = Math.min(Math.max(pct, 0), 100);

  return (
    <div className="progress-ring-container">
      <svg width={s} height={s} viewBox={`0 0 ${s} ${s}`}>
        <defs>
          <linearGradient id={`g-${id}`} x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#22d3ee" />
            <stop offset="50%" stopColor="#06b6d4" />
            <stop offset="100%" stopColor="#3b82f6" />
          </linearGradient>
          <filter id={`gl-${id}`}>
            <feGaussianBlur stdDeviation="4" result="b" />
            <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
          </filter>
        </defs>
        {/* Outermost thin ring */}
        <circle cx={cx} cy={cy} r={r1 + 6} fill="none" stroke="rgba(6,182,212,0.05)" strokeWidth="1" />
        {/* Outer dashed spinning ring */}
        <circle cx={cx} cy={cy} r={r1} fill="none" stroke="rgba(6,182,212,0.25)" strokeWidth="1.5" strokeDasharray="7 5" className="ring-rotate" />
        <circle cx={cx} cy={cy} r={r1 + 4} fill="none" stroke="rgba(6,182,212,0.1)" strokeWidth="4" strokeDasharray="1.5 14" className="ring-counter-rotate" />
        {/* Main track */}
        <circle cx={cx} cy={cy} r={r2} fill="none" stroke="rgba(6,182,212,0.12)" strokeWidth="14" strokeLinecap="round" />
        {/* Actual progress arc */}
        {clampedPct > 0 && (
          <circle
            cx={cx} cy={cy} r={r2} fill="none"
            stroke={`url(#g-${id})`} strokeWidth="14" strokeLinecap="round"
            strokeDasharray={circ2}
            strokeDashoffset={circ2 * (1 - clampedPct / 100)}
            transform={`rotate(-90 ${cx} ${cy})`}
            filter={`url(#gl-${id})`}
          />
        )}
        {/* Inner counter-spinning ring */}
        <circle cx={cx} cy={cy} r={r3} fill="none" stroke="rgba(99,102,241,0.22)" strokeWidth="2" strokeDasharray="6 9" className="ring-counter-rotate" />
        <circle cx={cx} cy={cy} r={r3 - 8} fill="none" stroke="rgba(6,182,212,0.06)" strokeWidth="0.8" />
        {/* Center disc */}
        <circle cx={cx} cy={cy} r={r4} fill="rgba(4,12,28,0.85)" stroke="rgba(6,182,212,0.15)" strokeWidth="1.5" />
      </svg>
      <div className="ring-center">
        <span className="ring-count">{count}</span>
        <span className="ring-label">{label}</span>
      </div>
    </div>
  );
}

// ── Metric card ──────────────────────────────────────────────────────────────
function MetricCard({ id, title, count, pct, label, live }: { id: string; title: string; count: number; pct: number; label: string; live: boolean }) {
  return (
    <div className="dash-metric-card">
      <div className="metric-header">
        <span className="metric-title">{title}</span>
        {live && <span className="live-dot" />}
      </div>
      <ProgressRing id={id} count={count} pct={pct} label={label} />
    </div>
  );
}

// ── Floating particles ───────────────────────────────────────────────────────
function Particles() {
  const particles = useMemo(() =>
    Array.from({ length: 25 }, (_, i) => ({
      id: i,
      left: `${5 + Math.floor(i * 3.8) % 90}%`,
      top: `${10 + Math.floor(i * 7.3) % 80}%`,
      duration: 2.5 + (i % 5) * 0.4,
      delay: (i % 7) * 0.3,
    })),
  []);

  return (
    <>
      {particles.map((p) => (
        <div
          key={p.id}
          style={{
            position: "absolute",
            left: p.left,
            top: p.top,
            width: 3,
            height: 3,
            borderRadius: "50%",
            background: "rgba(6,182,212,0.8)",
            boxShadow: "0 0 6px rgba(6,182,212,0.7)",
            animation: `particleDrift ${p.duration}s ${p.delay}s ease-out infinite`,
            pointerEvents: "none",
            zIndex: 1,
          }}
        />
      ))}
    </>
  );
}

// ── Main dashboard ───────────────────────────────────────────────────────────
export default function Dashboard() {
  const { timeline, metrics, dumps, scanning, serverError } = useScanContext();

  // The rings show shares: flagged of all running processes, and dumped of all listed processes.
  const share = (part: number, whole: number) => (whole ? (part / whole) * 100 : 0);
  const dumped = new Set(dumps.map((d) => d.pid)).size;

  return (
    <div className="dash-content">
      {/* Hero Banner */}
      <div className="hero-banner">
        <Particles />
        <div className="hero-scanline" />
        <div style={{ position: "absolute", top: 0, left: 0, right: 0, height: 2, background: "linear-gradient(90deg, transparent, rgba(6,182,212,0.9) 30%, rgba(34,211,238,1) 50%, rgba(6,182,212,0.9) 70%, transparent)", zIndex: 4 }} />
        <h1 className="hero-title">SPECTRA</h1>
      </div>

      {/* Metrics row */}
      <div className="dash-metrics-row">
        <MetricCard id="processes" title="Running processes" count={metrics.processes} pct={scanning ? 100 : 0} label="Processes" live={scanning} />
        <MetricCard id="flagged" title="Flagged by triage" count={metrics.flagged} pct={share(metrics.flagged, metrics.processes)} label="Flagged" live={scanning} />
        <MetricCard id="dumps" title="Memory dumps" count={metrics.dumps} pct={share(dumped, metrics.processes)} label="Dumps" live={scanning} />
      </div>

      {/* Pipeline panel */}
      <div className="pipeline-panel">
        <div className="pipeline-header">
          <div className="pipeline-title">Pipeline</div>
          <div className="pipeline-underline" />
        </div>

        {timeline.length === 0 ? (
          <div className="pipeline-idle">
            <CircuitIcon />
            <p className="pipeline-cursor">{serverError || "Awaiting pipeline activity"}</p>
          </div>
        ) : (
          <div className="pipeline-timeline">
            {[...timeline].reverse().map((event, i) => (
              <div key={i} className="timeline-item">
                <span className="timeline-time">
                  {event.time}
                </span>
                <div className="timeline-dot" style={{ background: event.color, boxShadow: `0 0 6px ${event.color}` }} />
                <div className="timeline-content">
                  <div className="timeline-title">{event.title}</div>
                  <div className="timeline-detail">{event.detail}</div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
