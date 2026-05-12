import React, { useCallback, useMemo, useState } from "react";
import {
  EmptyState,
  PageHeader,
  PageShell,
  SectionCard,
  StatusChip,
} from "@/components/SocShell";
import { useScanContext } from "../lib/ScanContext";

interface Process {
  pid: number;
  name: string;
  ppid?: number;
  path: string;
  memoryUsage?: number;
  suspicionScore?: number;
  label?: string;
  classification?: string;
  owner?: string;
  commandLine?: string;
  timestamp?: string;
  createTime?: string | null;
  firstSeenAt?: string;
}

function formatBytes(bytes: number): string {
  if (!bytes) return "-";
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GB`;
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${bytes} B`;
}

export default function DumpsCollected() {
  const { processes, addTimeline } = useScanContext();
  const [dumpingPids, setDumpingPids] = useState<Set<number>>(new Set());
  const [completedDumps, setCompletedDumps] = useState<Set<number>>(new Set());

  const sortedProcesses = useMemo(() => {
    return [...processes].sort((a, b) => {
      const aSeen = new Date(
        (a as any).firstSeenAt || (a as any).timestamp || (a as any).createTime || 0
      ).getTime();
      const bSeen = new Date(
        (b as any).firstSeenAt || (b as any).timestamp || (b as any).createTime || 0
      ).getTime();
      if (aSeen !== bSeen) return bSeen - aSeen;
      return ((b as any).suspicionScore ?? 0) - ((a as any).suspicionScore ?? 0);
    });
  }, [processes]);

  const handleDumpProcess = useCallback(async (process: Process) => {
    if (dumpingPids.has(process.pid) || completedDumps.has(process.pid)) return;

    setDumpingPids(prev => new Set(prev).add(process.pid));
    try {
      const response = await fetch(`${window.location.origin}/api/memory/dump`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pid: process.pid })
      });

      if (response.ok) {
        const result = await response.json();
        setCompletedDumps(prev => new Set(prev).add(process.pid));
        addTimeline?.({
          time: new Date().toLocaleTimeString(),
          color: "#3b82f6",
          title: `Memory Dump Captured`,
          detail: `Process ${process.name} (${process.pid}) memory dump completed`
        });
      } else {
        console.error("Dump failed:", await response.text());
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
  }, [dumpingPids, completedDumps, addTimeline]);

  return (
    <PageShell>
      <PageHeader
        icon="memory_alt"
        title="Memory Dumps"
        subtitle="Select processes for memory capture. Dumps staged for forensic analyst review."
        actions={<></>}
      />

      <div className="page-content space-y-6">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="soc-card">
            <div className="soc-card__body">
              <p className="detail-label">Scanned Processes</p>
              <div className="mt-3 flex items-center justify-between">
                <div className="text-4xl font-bold text-white">{sortedProcesses.length}</div>
                <StatusChip tone="info">Live inventory</StatusChip>
              </div>
            </div>
          </div>
          <div className="soc-card">
            <div className="soc-card__body">
              <p className="detail-label">Dumps Captured</p>
              <div className="mt-3 flex items-center justify-between">
                <div className="text-4xl font-bold text-white">{completedDumps.size}</div>
                <StatusChip tone="success">Complete</StatusChip>
              </div>
            </div>
          </div>
        </div>

        <SectionCard
          title="Process Dump Selection"
          subtitle="Select processes to capture memory dumps for forensic analysis."
          bodyClassName="p-0"
        >
          <div className="table-wrap max-h-[calc(100vh-20rem)]">
            {sortedProcesses.length === 0 ? (
              <EmptyState
                icon="memory"
                title="No processes available"
                description="Start a scan to populate the process list. Once processes are collected, select them for memory capture."
              />
            ) : (
              <table className="soc-table">
                <thead className="sticky top-0 z-10">
                  <tr>
                    <th className="w-24">PID</th>
                    <th className="w-24">PPID</th>
                    <th>Process Name</th>
                    <th>Execution Path</th>
                    <th className="text-right w-24">Memory</th>
                    <th className="text-center w-28">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {sortedProcesses.map((proc) => (
                    <tr
                      key={proc.pid}
                      className="hover:bg-slate-800/40 group transition-colors"
                    >
                      <td className="mono text-cyan-400 font-bold">{proc.pid}</td>
                      <td className="mono text-slate-500">{proc.ppid || "—"}</td>
                      <td>
                        <div className="font-bold text-slate-100 uppercase tracking-tight">
                          {proc.name}
                        </div>
                      </td>
                      <td className="text-xs text-slate-500 truncate max-w-[300px]" title={proc.path}>
                        {proc.path}
                      </td>
                      <td className="text-right mono text-slate-400">
                        {proc.memoryUsage ? `${Math.round(proc.memoryUsage)} MB` : "—"}
                      </td>
                      <td className="text-center">
                        <button
                          onClick={() => handleDumpProcess(proc)}
                          disabled={dumpingPids.has(proc.pid) || completedDumps.has(proc.pid)}
                          className={`soc-btn soc-btn--sm !px-3 !py-1.5 !min-h-auto text-xs transition-all ${
                            completedDumps.has(proc.pid)
                              ? 'soc-btn--success'
                              : dumpingPids.has(proc.pid)
                              ? 'soc-btn--ghost opacity-60'
                              : 'soc-btn--ghost'
                          }`}
                          title={completedDumps.has(proc.pid) ? "Dump complete" : "Capture memory dump"}
                        >
                          <span className="material-symbols-outlined text-[16px]">
                            {completedDumps.has(proc.pid) ? 'check_circle' : dumpingPids.has(proc.pid) ? 'hourglass_top' : 'memory_alt'}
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
