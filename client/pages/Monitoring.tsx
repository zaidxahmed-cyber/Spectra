import React, { useMemo, useState } from "react";
import { useScanContext } from "../lib/ScanContext";
import { bandStyle } from "../lib/pipeline";

const button = (color: string): React.CSSProperties => ({
  display: "flex", alignItems: "center", gap: 8, padding: "8px 18px", borderRadius: 10,
  border: `1px solid ${color}66`, background: `${color}22`, color, fontSize: 12, fontWeight: 700,
  letterSpacing: "0.12em", fontFamily: "'Rajdhani',sans-serif", cursor: "pointer", textTransform: "uppercase",
});

const thStyle: React.CSSProperties = {
  padding: "12px 12px", textAlign: "left",
  fontSize: 10, fontFamily: "monospace", letterSpacing: "0.08em",
  textTransform: "uppercase", color: "rgba(6,182,212,0.7)",
  borderBottom: "1px solid rgba(6,182,212,0.12)", fontWeight: 600,
  background: "rgba(4,12,28,0.85)", position: "sticky", top: 0, zIndex: 2,
  backdropFilter: "blur(8px)",
};
const tdStyle: React.CSSProperties = {
  padding: "10px 12px", fontSize: 12, borderBottom: "1px solid rgba(6,182,212,0.05)",
};

type SortKey = "risk" | "newest" | "name" | "cpu" | "memory";

export default function Monitoring() {
  const { processes, metrics, scanning, autoDump, serverError, startScan, stopScan, setAutoDump } = useScanContext();
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<SortKey>("risk");

  const act = async (step: () => Promise<void>) => {
    setBusy(true);
    await step();
    setBusy(false);
  };

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    const newest = (a: any, b: any) => (b.firstSeenAt || "").localeCompare(a.firstSeenAt || "");
    const order: Record<SortKey, (a: any, b: any) => number> = {
      risk: (a, b) => b.suspicionScore - a.suspicionScore || newest(a, b),
      newest,
      name: (a, b) => a.name.localeCompare(b.name) || a.pid - b.pid,
      cpu: (a, b) => b.cpuUsage - a.cpuUsage,
      memory: (a, b) => b.memoryUsage - a.memoryUsage,
    };
    return processes
      .filter((p) => !q || p.name.toLowerCase().includes(q) || String(p.pid).includes(q) || p.path.toLowerCase().includes(q))
      .sort(order[sort]);
  }, [processes, query, sort]);

  const field: React.CSSProperties = {
    background: "rgba(4,12,28,0.85)", border: "1px solid rgba(6,182,212,0.25)", borderRadius: 10, color: "#e2f4ff",
    fontSize: 12, padding: "8px 12px", outline: "none",
  };

  return (
    <div className="dash-content">
      <div className="pipeline-panel" style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column", padding: 0 }}>
        <div style={{ flexShrink: 0, padding: "16px 22px", display: "flex", flexWrap: "wrap", gap: 12, alignItems: "center", justifyContent: "space-between", borderBottom: "1px solid rgba(6,182,212,0.08)", background: "rgba(4,12,28,0.4)" }}>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <h1 style={{ fontFamily: "'Orbitron', sans-serif", fontSize: 18, fontWeight: 700, color: "#e2f4ff", letterSpacing: "0.22em", margin: 0 }}>
                PROCESS MONITOR
              </h1>
              {scanning && <span className="live-dot" />}
            </div>
            <p role="status" style={{ margin: "4px 0 0", fontSize: 12, color: serverError ? "#f87171" : "#94a3b8", fontFamily: "'Rajdhani', sans-serif", letterSpacing: "0.06em" }}>
              {serverError || `${metrics.processes} running, ${metrics.flagged} flagged. Scan ${scanning ? "active" : "stopped, nothing new is collected"}.`}
            </p>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, color: "#94a3b8", cursor: "pointer" }}
              title="Dumps each process that is rated suspicious or higher, once per program name. Dumps can be large.">
              <input type="checkbox" checked={autoDump} onChange={(e) => setAutoDump(e.target.checked)} />
              Auto-dump suspicious
            </label>
            <input aria-label="Filter processes" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter by name, PID or path" style={{ ...field, width: 210 }} />
            <select aria-label="Sort processes" value={sort} onChange={(e) => setSort(e.target.value as SortKey)} style={field}>
              <option value="risk">Highest risk first</option>
              <option value="newest">Newest first</option>
              <option value="name">Name</option>
              <option value="cpu">CPU</option>
              <option value="memory">Memory</option>
            </select>
            <button style={button(scanning ? "#f87171" : "#34d399")} disabled={busy} onClick={() => act(scanning ? stopScan : startScan)}>
              {busy ? "Working" : scanning ? "Stop Scan" : "Start Scan"}
            </button>
          </div>
        </div>

        {shown.length === 0 ? (
          <div className="pipeline-idle" style={{ flex: 1 }}>
            <p style={{ color: "#94a3b8", fontSize: 14 }}>
              {query ? "No process matches the filter." : scanning ? "Reading the process list." : "The scan is stopped."}
            </p>
          </div>
        ) : (
          <div style={{ overflow: "auto", flex: 1 }}>
            <table style={{ width: "100%", borderCollapse: "collapse" }}>
              <thead>
                <tr>
                  <th style={thStyle}>PID</th>
                  <th style={thStyle}>PPID</th>
                  <th style={thStyle}>Process Name</th>
                  <th style={thStyle}>Risk</th>
                  <th style={thStyle}>Signature</th>
                  <th style={thStyle}>Owner</th>
                  <th style={thStyle}>Execution Path</th>
                  <th style={{ ...thStyle, textAlign: "right" }}>Net</th>
                  <th style={{ ...thStyle, textAlign: "right" }}>CPU</th>
                  <th style={{ ...thStyle, textAlign: "right" }}>Memory</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((p) => {
                  const band = bandStyle(p.classification);
                  return (
                    <tr key={p.pid} className="process-row" style={{ opacity: p.status === "exited" ? 0.5 : 1 }}>
                      <td style={{ ...tdStyle, color: "#22d3ee", fontFamily: "monospace", fontWeight: 700 }}>{p.pid}</td>
                      <td style={{ ...tdStyle, color: "#7c8ba1", fontFamily: "monospace" }} title={p.parentName}>{p.ppid || "n/a"}</td>
                      <td style={{ ...tdStyle, color: "#e2f4ff", fontWeight: 600, letterSpacing: "0.04em" }} title={p.commandLine}>
                        {p.name}
                        {p.status === "exited" && <span style={{ color: "#94a3b8", fontWeight: 400 }}> (ended)</span>}
                        {p.isSpectra && <span title="Part of SPECTRA itself, so it is not scored" style={{ marginLeft: 6, fontSize: 10, color: "#94a3b8", border: "1px solid rgba(148,163,184,0.4)", borderRadius: 4, padding: "1px 4px" }}>SPECTRA</span>}
                        {p.isNewProcess && p.status === "running" && <span style={{ marginLeft: 6, fontSize: 10, color: "#22d3ee", border: "1px solid rgba(6,182,212,0.4)", borderRadius: 4, padding: "1px 4px" }}>NEW</span>}
                      </td>
                      <td style={{ ...tdStyle, whiteSpace: "nowrap" }} title={p.triggeredCriteria.join(", ") || "No criterion is met"}>
                        <span style={{ fontFamily: "monospace", fontWeight: 700, color: band.color }}>{p.suspicionScore}</span>
                        <span style={{ marginLeft: 6, fontSize: 11, color: band.color }}>{band.label}</span>
                      </td>
                      <td style={{ ...tdStyle, fontSize: 11, color: p.digitalSignature === "Signed" ? "#34d399" : p.digitalSignature === "Unknown" ? "#7c8ba1" : "#fbbf24" }}>{p.digitalSignature}</td>
                      <td style={{ ...tdStyle, color: "#94a3b8", fontFamily: "monospace", fontSize: 11 }}>{p.owner || "n/a"}</td>
                      <td style={{ ...tdStyle, color: "#7c8ba1", fontSize: 11, fontFamily: "monospace", maxWidth: 190, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={p.path}>
                        {p.path || "n/a"}
                      </td>
                      <td style={{ ...tdStyle, textAlign: "right", color: "#94a3b8", fontFamily: "monospace" }} title={p.networkConnections.map((c) => c.remote).filter(Boolean).join("\n")}>{p.networkConnections.length}</td>
                      <td style={{ ...tdStyle, textAlign: "right", color: "#94a3b8", fontFamily: "monospace" }}>{p.cpuUsage.toFixed(1)}%</td>
                      <td style={{ ...tdStyle, textAlign: "right", color: "#94a3b8", fontFamily: "monospace" }}>{Math.round(p.memoryUsage)} MB</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
