import React, { useCallback, useEffect, useState, useMemo } from "react";
import {
  EmptyState,
  MetricCard,
  PageHeader,
  PageShell,
  SectionCard,
  StatusChip,
} from "@/components/SocShell";
import { scanAPI } from "../lib/api";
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
  attack_stage?: string;
  timestamp?: string;
  createTime?: string | null;
  firstSeenAt?: string;
  networkConnections?: Array<{ local: string; remote: string; status: string }>;
  triggeredCriteria?: string[];
  unusualName?: boolean;
  highResourceUsage?: boolean;
  unusualNetworkActivity?: boolean;
}

/** Green check mark — criterion IS matched */
function TickIcon() {
  return (
    <span
      className="material-symbols-outlined"
      style={{ fontSize: 16, color: "#f59e0b", verticalAlign: "middle" }}
      title="Flagged"
    >
      check_circle
    </span>
  );
}

/** Dash — criterion not matched */
function EmptyMark() {
  return (
    <span style={{ color: "#334155", fontSize: 12, fontFamily: "monospace" }}>
      —
    </span>
  );
}

export default function Monitoring() {
  const { processes, metrics, features, scanning, addTimeline } = useScanContext();
  const [selectedPid, setSelectedPid] = useState<number | null>(null);
  const [statusMsg, setStatusMsg] = useState("");
  const [stopping, setStopping] = useState(false);
  const [expandedGroups, setExpandedGroups] = useState<string[]>([]);

  const groupedProcesses = useMemo(() => {
    const map = new Map<string, typeof processes>();
    processes.forEach(p => {
      const list = map.get(p.name) || [];
      list.push(p);
      map.set(p.name, list);
    });
    return Array.from(map.entries()).sort((a, b) => b[1].length - a[1].length);
  }, [processes]);

  // Auto-start scan on mount - Only if NOT already scanning
  useEffect(() => {
    if (!scanning && !stopping) {
      handleStartScan();
    }
  }, []);

  async function handleStartScan() {
    try {
      setStopping(false);
      const result: any = await scanAPI.start();
      addTimeline?.({
        time: new Date().toLocaleTimeString(),
        color: "#22c55e",
        title: result?.status === "already_running" ? "Scan State Re-Synced" : "WMI Monitor Synchronized",
        detail: `Live telemetry active — ${result?.processCount ?? 0} processes enumerated.`,
      });
      setStatusMsg("Scan active. All processes are being monitored.");
    } catch (err: any) {
      // If scan is already running, that's OK — the backend will re-emit the state
      if (err?.message?.toLowerCase?.().includes("already running")) {
        setStatusMsg("Scan already active — state re-synced.");
        return;
      }
      console.error("Failed to start scan", err);
      setStatusMsg(`Error: ${err.message}`);
    }
  }

  const handleStopScan = useCallback(async () => {
    setStopping(true);
    try {
      await scanAPI.stop();
      setStatusMsg("Scan stopped. Monitoring paused.");
    } catch (err: any) {
      setStatusMsg(`Error stopping: ${err.message}`);
    } finally {
      setStopping(false);
    }
  }, [scanAPI]);

  /* ── What to display in the table ── */
  const sortedProcesses = [...processes].sort((a, b) => {
    const aSeen = new Date(
      (a as any).firstSeenAt || (a as any).timestamp || (a as any).createTime || 0
    ).getTime();
    const bSeen = new Date(
      (b as any).firstSeenAt || (b as any).timestamp || (b as any).createTime || 0
    ).getTime();
    if (aSeen !== bSeen) return bSeen - aSeen;
    return ((b as any).suspicionScore ?? 0) - ((a as any).suspicionScore ?? 0);
  });

  const selected = sortedProcesses.find((p) => p.pid === selectedPid) ?? null;
  const [dumpingPids, setDumpingPids] = useState<Set<number>>(new Set());

  const handleDumpProcess = useCallback(async (process: Process) => {
    if (dumpingPids.has(process.pid)) return;

    setDumpingPids(prev => new Set(prev).add(process.pid));
    try {
      const response = await fetch(`${window.location.origin}/api/memory/dump`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pid: process.pid })
      });

      if (response.ok) {
        const result = await response.json();
        addTimeline?.({
          time: new Date().toLocaleTimeString(),
          color: "#3b82f6",
          title: `Memory Dump Queued`,
          detail: `Process ${process.name} (${process.pid}) queued for memory capture`
        });
      }
    } catch (err) {
      console.error("Dump failed:", err);
    } finally {
      setDumpingPids(prev => {
        const next = new Set(prev);
        next.delete(process.pid);
        return next;
      });
    }
  }, [dumpingPids, addTimeline]);

  return (
    <PageShell>
      <PageHeader
        icon="monitoring"
        title="Process Monitor"
        subtitle="Live telemetry & process lifecycle monitoring."
        actions={
          <div className="flex items-center gap-3">
            {scanning ? (
              <button
                className="soc-btn soc-btn--danger !min-h-[42px]"
                onClick={handleStopScan}
                disabled={stopping}
              >
                <span className="material-symbols-outlined text-[20px]">
                  {stopping ? "hourglass_top" : "stop_circle"}
                </span>
                {stopping ? "Stopping..." : "Stop Scan"}
              </button>
            ) : (
                <button
                  className="soc-btn soc-btn--success !min-h-[42px]"
                  onClick={handleStartScan}
                >
                  <span className="material-symbols-outlined text-[20px]">play_circle</span>
                  Start Scan
                </button>
            )}
          </div>
        }
      />

      <div className="page-content space-y-6">
        {/* Metric Headline Card */}
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <MetricCard 
            label="Total Processes Monitored" 
            value={metrics.processes} 
            icon="analytics" 
            tone="info"
            className="md:col-span-2"
            detail={<span className="text-[10px] uppercase tracking-tighter opacity-50">Live telemetry stream active</span>}
          />
        </div>

        <SectionCard
          title="Process Inventory"
          subtitle="Real-time resource attribution and execution context."
          bodyClassName="p-0"
        >
          <div className="table-wrap max-h-[calc(100vh-28rem)]">
            {sortedProcesses.length === 0 ? (
              <EmptyState
                icon="radar"
                title="Initializing collection..."
                description="Live telemetry stream is empty. Processes will appear here as they are detected."
              />
            ) : (
              <table className="soc-table">
                <thead className="sticky top-0 z-20">
                  <tr>
                    <th className="w-24">PID</th>
                    <th className="w-24">PPID</th>
                    <th>Process Name</th>
                    <th>Execution Path</th>
                    <th className="text-right">CPU</th>
                    <th className="text-right">Memory</th>
                    <th className="w-20">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {sortedProcesses.map((p) => (
                    <tr 
                      key={p.pid}
                      className="hover:bg-slate-800/40 group transition-colors"
                    >
                      <td className="mono text-cyan-400 font-bold">{p.pid}</td>
                      <td className="mono text-slate-500">{p.ppid || "—"}</td>
                      <td>
                        <div className="font-bold text-slate-100 uppercase tracking-tight">
                          {p.name}
                        </div>
                      </td>
                      <td className="text-xs text-slate-500 truncate max-w-[400px]" title={p.path}>
                        {p.path}
                      </td>
                      <td className="text-right mono text-slate-400">
                        {p.cpuUsage.toFixed(1)}%
                      </td>
                      <td className="text-right mono text-slate-400">
                        {Math.round(p.memoryUsage)} MB
                      </td>
                      <td className="text-center">
                        <button
                          onClick={() => handleDumpProcess(p)}
                          disabled={dumpingPids.has(p.pid)}
                          className="soc-btn soc-btn--sm soc-btn--ghost !px-2 !py-1 !min-h-auto text-xs"
                          title="Capture memory dump"
                        >
                          <span className="material-symbols-outlined text-[16px]">
                            {dumpingPids.has(p.pid) ? 'hourglass_top' : 'memory_alt'}
                          </span>
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </SectionCard>
      </div>
    </PageShell>
  );
}
