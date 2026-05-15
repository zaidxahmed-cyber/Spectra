import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useScanContext } from "../lib/ScanContext";
import { API_BASE_URL } from "@/lib/api";

const btnPrimary: React.CSSProperties = {
  display: "flex", alignItems: "center", gap: 8, padding: "9px 18px", borderRadius: 10,
  border: "1px solid rgba(6,182,212,0.5)",
  background: "linear-gradient(135deg,rgba(6,182,212,0.25),rgba(59,130,246,0.2))",
  color: "#22d3ee", fontSize: 12, fontWeight: 700, letterSpacing: "0.12em",
  fontFamily: "'Rajdhani',sans-serif", cursor: "pointer", textTransform: "uppercase",
  transition: "all 0.2s",
};
const btnDisabled: React.CSSProperties = {
  ...btnPrimary,
  background: "rgba(15,23,42,0.4)", borderColor: "rgba(100,116,139,0.2)",
  color: "#475569", cursor: "not-allowed",
};

function fmtBytes(b?: number) {
  if (!b || b === 0) return "—";
  if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
  if (b < 1024 * 1024 * 1024) return (b / (1024 * 1024)).toFixed(1) + " MB";
  return (b / (1024 * 1024 * 1024)).toFixed(2) + " GB";
}

const labelStyle: React.CSSProperties = {
  fontSize: 10, fontFamily: "monospace", letterSpacing: "0.14em",
  textTransform: "uppercase", color: "rgba(6,182,212,0.65)", display: "block",
  marginBottom: 4,
};
const metaValueStyle: React.CSSProperties = {
  fontFamily: "monospace", fontSize: 12, color: "#cbd5e1",
};

export default function DumpsCollected() {
  const { processes, dumps, setDumps, addTimeline } = useScanContext();
  const [selectedPid, setSelectedPid] = useState<number | "">("");
  const [dumping, setDumping] = useState(false);
  const [statusMsg, setStatusMsg] = useState("");

  const sortedProcesses = useMemo(() =>
    [...processes].sort((a, b) => a.name === b.name ? a.pid - b.pid : a.name.localeCompare(b.name)),
  [processes]);

  const selectedProcess = useMemo(
    () => sortedProcesses.find((p) => p.pid === selectedPid),
    [sortedProcesses, selectedPid]
  );

  const handleTakeDump = useCallback(async () => {
    if (!selectedProcess || dumping) return;
    setDumping(true);
    setStatusMsg("");
    try {
      const response = await fetch(`${API_BASE_URL}/api/memory/dump`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pid: selectedProcess.pid }),
      });
      if (response.ok) {
        const result = await response.json().catch(() => ({}));
        const newDump = {
          pid: selectedProcess.pid,
          name: selectedProcess.name,
          dump_path: result.dump_path || result.path || "",
          status: "success",
          method: result.method || "procdump",
          timestamp: new Date().toISOString(),
          size: result.size || 0,
          sha256: result.sha256 || "",
          architecture: result.architecture || "",
          loaded_modules: result.loaded_modules || [],
          path: selectedProcess.path || "",
          ppid: selectedProcess.ppid,
          commandLine: selectedProcess.commandLine || "",
          isNewDump: true,
          source: "manual",
        };
        setDumps(prev => {
          const filtered = prev.filter(d => !(d.pid === newDump.pid && d.dump_path === newDump.dump_path));
          return [newDump, ...filtered];
        });
        setStatusMsg(`Captured ${selectedProcess.name} (PID ${selectedProcess.pid})`);
        addTimeline?.({
          time: new Date().toLocaleTimeString(),
          color: "#3b82f6",
          title: "Memory Dump Captured",
          detail: `Process ${selectedProcess.name} (${selectedProcess.pid}) — dump complete`,
        });
      } else {
        const err = await response.text();
        setStatusMsg(`Failed: ${err}`);
      }
    } catch (err: any) {
      setStatusMsg(`Failed: ${err.message ?? err}`);
    } finally {
      setDumping(false);
    }
  }, [selectedProcess, dumping, addTimeline, setDumps]);

  // Typeahead state
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const [highlight, setHighlight] = useState(0);
  const wrapRef = useRef<HTMLDivElement | null>(null);

  // Close dropdown on outside click
  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, []);

  // Filter as user types — match name OR pid
  const matches = useMemo(() => {
    if (!query.trim()) return sortedProcesses.slice(0, 50);
    const q = query.toLowerCase();
    return sortedProcesses
      .filter(p => p.name.toLowerCase().includes(q) || String(p.pid).includes(q))
      .slice(0, 50);
  }, [sortedProcesses, query]);

  // Keep highlight in range
  useEffect(() => { if (highlight >= matches.length) setHighlight(0); }, [matches, highlight]);

  const pickProcess = (pid: number) => {
    setSelectedPid(pid);
    const p = sortedProcesses.find(x => x.pid === pid);
    if (p) setQuery(p.name + " (PID " + p.pid + ")");
    setOpen(false);
  };

  const inputStyle: React.CSSProperties = {
    background: "rgba(4,12,28,0.85)",
    border: "1px solid rgba(6,182,212,0.25)",
    borderRadius: 12,
    color: "#e2f4ff",
    fontSize: 13,
    padding: "10px 14px 10px 38px",
    fontFamily: "'Rajdhani', sans-serif",
    letterSpacing: "0.04em",
    outline: "none",
    width: 320,
    transition: "border-color 0.15s, box-shadow 0.15s",
  };

  return (
    <div className="dash-content">
      {/* ── Compact Header + Capture Bar ── */}
      <div className="pipeline-panel" style={{ flexShrink: 0, padding: "14px 22px" }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 16 }}>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <h1 style={{ fontFamily: "'Orbitron', sans-serif", fontSize: 16, fontWeight: 700, color: "#e2f4ff", letterSpacing: "0.2em", margin: 0 }}>
                MEMORY DUMPS
              </h1>
              <span className="live-dot" />
            </div>
            <p style={{ margin: "3px 0 0", fontSize: 10, color: "rgba(148,163,184,0.55)", fontFamily: "monospace", letterSpacing: "0.12em", textTransform: "uppercase" }}>
              {sortedProcesses.length} processes available · {dumps.length} dumps captured
            </p>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
            {/* Typeahead combobox */}
            <div ref={wrapRef} style={{ position: "relative" }}>
              <svg viewBox="0 0 24 24" fill="none" stroke="rgba(6,182,212,0.6)" strokeWidth="2" width={16} height={16} style={{ position: "absolute", left: 14, top: "50%", transform: "translateY(-50%)", pointerEvents: "none" }}>
                <circle cx="11" cy="11" r="7" />
                <line x1="21" y1="21" x2="16.65" y2="16.65" />
              </svg>
              <input
                type="text"
                value={query}
                placeholder="Type process name or PID…"
                style={inputStyle}
                onFocus={() => setOpen(true)}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setOpen(true);
                  setSelectedPid("");
                }}
                onKeyDown={(e) => {
                  if (e.key === "ArrowDown") { e.preventDefault(); setOpen(true); setHighlight(h => Math.min(h + 1, matches.length - 1)); }
                  else if (e.key === "ArrowUp") { e.preventDefault(); setHighlight(h => Math.max(h - 1, 0)); }
                  else if (e.key === "Enter") {
                    e.preventDefault();
                    if (open && matches[highlight]) pickProcess(matches[highlight].pid);
                  }
                  else if (e.key === "Escape") setOpen(false);
                }}
              />
              {query && (
                <button
                  type="button"
                  onClick={() => { setQuery(""); setSelectedPid(""); setOpen(true); }}
                  style={{ position: "absolute", right: 12, top: "50%", transform: "translateY(-50%)", background: "transparent", border: "none", color: "#64748b", cursor: "pointer", fontSize: 14, padding: 0, lineHeight: 1 }}
                  title="Clear"
                >×</button>
              )}

              {open && matches.length > 0 && (
                <div style={{
                  position: "absolute", top: "calc(100% + 6px)", left: 0, right: 0, zIndex: 50,
                  background: "linear-gradient(135deg, rgba(8,18,36,0.96), rgba(4,12,28,0.98))",
                  border: "1px solid rgba(6,182,212,0.25)", borderRadius: 14,
                  boxShadow: "0 12px 32px rgba(0,0,0,0.5), 0 1px 0 rgba(255,255,255,0.04) inset",
                  backdropFilter: "blur(20px) saturate(180%)",
                  maxHeight: 280, overflowY: "auto", padding: 4,
                }}>
                  {matches.map((p, i) => (
                    <div
                      key={p.pid}
                      onMouseDown={(e) => { e.preventDefault(); pickProcess(p.pid); }}
                      onMouseEnter={() => setHighlight(i)}
                      style={{
                        display: "flex", alignItems: "center", justifyContent: "space-between",
                        padding: "8px 12px", borderRadius: 10, cursor: "pointer",
                        background: i === highlight ? "rgba(6,182,212,0.12)" : "transparent",
                        border: i === highlight ? "1px solid rgba(6,182,212,0.25)" : "1px solid transparent",
                        transition: "background 0.1s, border-color 0.1s",
                      }}
                    >
                      <span style={{ fontFamily: "'Rajdhani', sans-serif", fontSize: 13, color: "#e2f4ff", fontWeight: 500 }}>
                        {p.name}
                      </span>
                      <span style={{ fontFamily: "monospace", fontSize: 11, color: "#22d3ee" }}>
                        PID {p.pid}
                      </span>
                    </div>
                  ))}
                </div>
              )}
              {open && matches.length === 0 && (
                <div style={{
                  position: "absolute", top: "calc(100% + 6px)", left: 0, right: 0, zIndex: 50,
                  background: "rgba(4,12,28,0.96)", border: "1px solid rgba(6,182,212,0.2)",
                  borderRadius: 14, padding: "12px 14px", fontSize: 12, color: "#64748b",
                  fontFamily: "'Rajdhani', sans-serif", letterSpacing: "0.04em",
                }}>
                  No matches for "{query}"
                </div>
              )}
            </div>

            <button
              onClick={handleTakeDump}
              disabled={!selectedProcess || dumping}
              style={!selectedProcess || dumping ? btnDisabled : btnPrimary}
            >
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" width={14} height={14}>
                <path d="M12 2v14M5 15l7 7 7-7" />
              </svg>
              {dumping ? "Capturing…" : "Take Dump"}
            </button>
          </div>
        </div>

        {statusMsg && (
          <div style={{ marginTop: 10, padding: "8px 12px", background: "rgba(6,182,212,0.05)", border: "1px solid rgba(6,182,212,0.15)", borderRadius: 8, fontSize: 11, fontFamily: "monospace", color: "#94a3b8" }}>
            {statusMsg}
          </div>
        )}
      </div>

      {/* ── Dump Records (occupies remaining space) ── */}
      <div className="pipeline-panel" style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column", padding: 0 }}>
        <div style={{ flexShrink: 0, padding: "14px 22px", borderBottom: "1px solid rgba(6,182,212,0.08)", background: "rgba(4,12,28,0.4)", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <div className="pipeline-title" style={{ marginBottom: 0 }}>Dump Records</div>
          <span style={{ fontSize: 10, fontFamily: "monospace", color: "#475569", letterSpacing: "0.12em" }}>
            SESSION TOTAL · {dumps.length}
          </span>
        </div>

        {dumps.length === 0 ? (
          <div className="pipeline-idle" style={{ flex: 1 }}>
            <svg viewBox="0 0 24 24" fill="none" stroke="rgba(6,182,212,0.4)" strokeWidth="1.2" width={56} height={56} style={{ marginBottom: 14 }}>
              <path d="M12 2L2 7l10 5 10-5-10-5z" />
              <path d="M2 12l10 5 10-5" />
              <path d="M2 17l10 5 10-5" />
            </svg>
            <p style={{ color: "rgba(148,163,184,0.5)", fontSize: 13, fontFamily: "'Rajdhani',sans-serif", letterSpacing: "0.14em", textTransform: "uppercase" }}>
              No dumps captured yet
            </p>
          </div>
        ) : (
          <div style={{ flex: 1, overflowY: "auto", padding: "16px 22px", display: "flex", flexDirection: "column", gap: 12 }}>
            {dumps.map((d, i) => (
              <div key={i} style={{ border: "1px solid rgba(6,182,212,0.12)", borderRadius: 12, padding: "14px 18px", background: "rgba(6,12,28,0.55)", backdropFilter: "blur(8px)" }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 12 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                    <span style={{ fontFamily: "'Orbitron', sans-serif", fontSize: 13, color: "#22d3ee", letterSpacing: "0.1em" }}>
                      {d.name}
                    </span>
                    <span style={{ fontFamily: "monospace", fontSize: 11, color: "#475569" }}>PID {d.pid}</span>
                  </div>
                  <span style={{
                    fontSize: 9, fontFamily: "monospace", letterSpacing: "0.1em", textTransform: "uppercase",
                    padding: "3px 9px", borderRadius: 999,
                    background: d.status === "success" ? "rgba(16,185,129,0.1)" : "rgba(245,158,11,0.1)",
                    border: `1px solid ${d.status === "success" ? "rgba(16,185,129,0.4)" : "rgba(245,158,11,0.4)"}`,
                    color: d.status === "success" ? "#34d399" : "#fbbf24",
                  }}>
                    {d.status}
                  </span>
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(4,1fr)", gap: 14 }}>
                  <div><span style={labelStyle}>Size</span><span style={metaValueStyle}>{fmtBytes(d.size)}</span></div>
                  <div><span style={labelStyle}>Method</span><span style={metaValueStyle}>{d.method || "—"}</span></div>
                  <div><span style={labelStyle}>Architecture</span><span style={metaValueStyle}>{d.architecture || "—"}</span></div>
                  <div><span style={labelStyle}>Captured</span><span style={metaValueStyle}>{d.timestamp ? new Date(d.timestamp).toLocaleTimeString() : "—"}</span></div>
                  <div style={{ gridColumn: "span 4" }}>
                    <span style={labelStyle}>Dump Path</span>
                    <span style={{ ...metaValueStyle, color: "#64748b", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", display: "block" }} title={d.dump_path}>
                      {d.dump_path || "—"}
                    </span>
                  </div>
                  {d.sha256 && (
                    <div style={{ gridColumn: "span 4" }}>
                      <span style={labelStyle}>SHA-256</span>
                      <span style={{ ...metaValueStyle, color: "#64748b", wordBreak: "break-all" }} title={d.sha256}>
                        {d.sha256}
                      </span>
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
