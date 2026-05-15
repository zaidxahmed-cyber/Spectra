import React, { useCallback, useEffect, useState, useMemo } from "react";
import { scanAPI, API_BASE_URL } from "../lib/api";
import { useScanContext } from "../lib/ScanContext";

interface Process {
  pid: number;
  name: string;
  path: string;
  cpuUsage: number;
  memoryUsage: number;
  suspicionScore: number;
  label: string;
  classification: string;
  owner?: string;
  ppid?: number;
  commandLine?: string;
}

const btnStop: React.CSSProperties = {
  display: "flex", alignItems: "center", gap: 8, padding: "8px 18px", borderRadius: 10,
  border: "1px solid rgba(239,68,68,0.4)",
  background: "linear-gradient(135deg,rgba(239,68,68,0.18),rgba(220,38,38,0.12))",
  color: "#f87171", fontSize: 12, fontWeight: 700, letterSpacing: "0.12em",
  fontFamily: "'Rajdhani',sans-serif", cursor: "pointer", textTransform: "uppercase",
  transition: "all 0.2s",
};

const thStyle: React.CSSProperties = {
  padding: "12px 16px", textAlign: "left",
  fontSize: 10, fontFamily: "monospace", letterSpacing: "0.14em",
  textTransform: "uppercase", color: "rgba(6,182,212,0.7)",
  borderBottom: "1px solid rgba(6,182,212,0.12)", fontWeight: 600,
  background: "rgba(4,12,28,0.85)", position: "sticky", top: 0, zIndex: 2,
  backdropFilter: "blur(8px)",
};
const tdStyle: React.CSSProperties = {
  padding: "10px 16px", fontSize: 12, borderBottom: "1px solid rgba(6,182,212,0.05)",
};

export default function Monitoring() {
  const { processes, metrics, scanning, addTimeline, setUserStopped } = useScanContext();
  const [statusMsg, setStatusMsg] = useState("Initializing live telemetry...");
  const [stopping, setStopping] = useState(false);

  // Auto-start on mount (no userStopped gate — scan should always be live on this page)
  useEffect(() => {
    handleStartScan();
  }, []);

  // Periodically snapshot the process list to SpectraAnalysis/Processes
  useEffect(() => {
    const interval = setInterval(() => {
      fetch(`${API_BASE_URL}/api/processes/snapshot`, { method: "POST" }).catch(() => undefined);
    }, 60_000);
    return () => clearInterval(interval);
  }, []);

  async function handleStartScan() {
    try {
      setStopping(false);
      setUserStopped(false);
      const result: any = await scanAPI.start();
      addTimeline?.({
        time: new Date().toLocaleTimeString(),
        color: "#22c55e",
        title: result?.status === "already_running" ? "Scan State Re-Synced" : "WMI Monitor Synchronized",
        detail: `Live telemetry active — ${result?.processCount ?? 0} processes enumerated.`,
      });
      setStatusMsg("Scan active");
    } catch (err: any) {
      if (err?.message?.toLowerCase?.().includes("already running")) {
        setStatusMsg("Scan active (re-synced)");
        return;
      }
      setStatusMsg(`Error: ${err.message}`);
    }
  }

  const handleStopScan = useCallback(async () => {
    setStopping(true);
    setUserStopped(true);
    try {
      await scanAPI.stop();
      setStatusMsg("Scan stopped");
    } catch (err: any) {
      setStatusMsg(`Error: ${err.message}`);
    } finally {
      setStopping(false);
    }
  }, [setUserStopped]);

  const sortedProcesses = useMemo(() => [...processes].sort((a, b) => {
    const at = new Date((a as any).firstSeenAt || (a as any).timestamp || (a as any).createTime || 0).getTime();
    const bt = new Date((b as any).firstSeenAt || (b as any).timestamp || (b as any).createTime || 0).getTime();
    if (at !== bt) return bt - at;
    return ((b as any).suspicionScore ?? 0) - ((a as any).suspicionScore ?? 0);
  }), [processes]);

  return (
    <div className="dash-content">
      {/* ── Single Process Panel ── */}
      <div className="pipeline-panel" style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column", padding: 0 }}>
        <div style={{ flexShrink: 0, padding: "16px 22px", display: "flex", alignItems: "center", justifyContent: "space-between", borderBottom: "1px solid rgba(6,182,212,0.08)", background: "rgba(4,12,28,0.4)" }}>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <h1 style={{ fontFamily: "'Orbitron', sans-serif", fontSize: 18, fontWeight: 700, color: "#e2f4ff", letterSpacing: "0.22em", margin: 0 }}>
                PROCESS MONITOR
              </h1>
              <span className="live-dot" />
            </div>
            <p style={{ margin: "4px 0 0", fontSize: 11, color: "rgba(148,163,184,0.55)", fontFamily: "'Rajdhani', sans-serif", letterSpacing: "0.14em", textTransform: "uppercase" }}>
              {sortedProcesses.length} processes observed · {statusMsg}
            </p>
          </div>
          {scanning && (
            <button style={btnStop} onClick={handleStopScan} disabled={stopping}>
              <svg viewBox="0 0 24 24" fill="currentColor" width={14} height={14}><rect x="6" y="6" width="12" height="12" rx="2" /></svg>
              {stopping ? "Stopping…" : "Stop Scan"}
            </button>
          )}
        </div>

        {sortedProcesses.length === 0 ? (
          <div className="pipeline-idle" style={{ flex: 1 }}>
            <svg viewBox="0 0 24 24" fill="none" stroke="rgba(6,182,212,0.4)" strokeWidth="1.2" width={56} height={56} style={{ marginBottom: 14, animation: "ringPulse 2s ease-in-out infinite" }}>
              <circle cx="12" cy="12" r="10" /><path d="M12 8v4l3 3" />
            </svg>
            <p style={{ color: "rgba(148,163,184,0.5)", fontSize: 13, fontFamily: "'Rajdhani', sans-serif", letterSpacing: "0.14em", textTransform: "uppercase" }}>
              Initializing telemetry stream…
            </p>
          </div>
        ) : (
          <div style={{ overflowY: "auto", flex: 1 }}>
            <table style={{ width: "100%", borderCollapse: "collapse" }}>
              <thead>
                <tr>
                  <th style={thStyle}>PID</th>
                  <th style={thStyle}>PPID</th>
                  <th style={thStyle}>Process Name</th>
                  <th style={thStyle}>Owner</th>
                  <th style={thStyle}>Execution Path</th>
                  <th style={{ ...thStyle, textAlign: "right" }}>CPU</th>
                  <th style={{ ...thStyle, textAlign: "right" }}>Memory</th>
                </tr>
              </thead>
              <tbody>
                {sortedProcesses.map((p) => (
                  <tr
                    key={p.pid}
                    style={{ transition: "background 0.15s" }}
                    onMouseEnter={e => (e.currentTarget.style.background = "rgba(6,182,212,0.04)")}
                    onMouseLeave={e => (e.currentTarget.style.background = "transparent")}
                  >
                    <td style={{ ...tdStyle, color: "#22d3ee", fontFamily: "monospace", fontWeight: 700 }}>{p.pid}</td>
                    <td style={{ ...tdStyle, color: "#475569", fontFamily: "monospace" }}>{p.ppid ?? "—"}</td>
                    <td style={{ ...tdStyle, color: "#e2f4ff", fontWeight: 600, letterSpacing: "0.04em" }}>{p.name}</td>
                    <td style={{ ...tdStyle, color: "#94a3b8", fontFamily: "monospace", fontSize: 11 }}>{p.owner || "—"}</td>
                    <td style={{ ...tdStyle, color: "#64748b", fontSize: 11, fontFamily: "monospace", maxWidth: 380, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={p.path}>
                      {p.path || "—"}
                    </td>
                    <td style={{ ...tdStyle, textAlign: "right", color: "#94a3b8", fontFamily: "monospace" }}>{(p.cpuUsage ?? 0).toFixed(1)}%</td>
                    <td style={{ ...tdStyle, textAlign: "right", color: "#94a3b8", fontFamily: "monospace" }}>{Math.round(p.memoryUsage ?? 0)} MB</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
