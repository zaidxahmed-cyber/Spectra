import React, { useCallback, useMemo, useState } from "react";
import {
  PageHeader,
  PageShell,
  SectionCard,
  StatusChip,
} from "@/components/SocShell";
import { useScanContext } from "../lib/ScanContext";

export default function DumpsCollected() {
  const { processes, addTimeline } = useScanContext();
  const [selectedPid, setSelectedPid] = useState<number | "">("");
  const [dumping, setDumping] = useState(false);
  const [dumpCount, setDumpCount] = useState(0);
  const [statusMsg, setStatusMsg] = useState("");

  const sortedProcesses = useMemo(() => {
    return [...processes].sort((a, b) => {
      if (a.name === b.name) return a.pid - b.pid;
      return a.name.localeCompare(b.name);
    });
  }, [processes]);

  const selectedProcess = useMemo(
    () => sortedProcesses.find((p) => p.pid === selectedPid),
    [sortedProcesses, selectedPid]
  );

  const handleTakeDump = useCallback(async () => {
    if (!selectedProcess || dumping) return;
    setDumping(true);
    setStatusMsg("");
    try {
      const response = await fetch(`${window.location.origin}/api/memory/dump`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pid: selectedProcess.pid }),
      });

      if (response.ok) {
        setDumpCount((prev) => prev + 1);
        setStatusMsg(`Memory dump captured for ${selectedProcess.name} (PID ${selectedProcess.pid}).`);
        addTimeline?.({
          time: new Date().toLocaleTimeString(),
          color: "#3b82f6",
          title: "Memory Dump Captured",
          detail: `Process ${selectedProcess.name} (${selectedProcess.pid}) — dump complete`,
        });
      } else {
        const err = await response.text();
        setStatusMsg(`Dump failed: ${err}`);
      }
    } catch (err: any) {
      setStatusMsg(`Dump failed: ${err.message ?? err}`);
    } finally {
      setDumping(false);
    }
  }, [selectedProcess, dumping, addTimeline]);

  return (
    <PageShell>
      <PageHeader
        icon="memory_alt"
        title="Memory Dumps"
        subtitle="Select a process and capture its memory for forensic analysis."
        actions={<></>}
      />

      <div className="page-content space-y-6">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="soc-card">
            <div className="soc-card__body">
              <p className="detail-label">Available Processes</p>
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
                <div className="text-4xl font-bold text-white">{dumpCount}</div>
                <StatusChip tone="success">Complete</StatusChip>
              </div>
            </div>
          </div>
        </div>

        <SectionCard
          title="Capture Memory Dump"
          subtitle="Pick a process from the live inventory and capture its memory."
        >
          <div className="flex flex-col gap-4 md:flex-row md:items-end">
            <div className="flex-1">
              <label className="detail-label mb-2 block">Process</label>
              <select
                value={selectedPid}
                onChange={(e) => setSelectedPid(e.target.value ? Number(e.target.value) : "")}
                className="w-full bg-slate-950/80 border border-slate-700 text-slate-200 text-sm rounded px-3 py-2 focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/40"
              >
                <option value="">— Select a process —</option>
                {sortedProcesses.map((p) => (
                  <option key={p.pid} value={p.pid}>
                    {p.name} (PID {p.pid})
                  </option>
                ))}
              </select>
            </div>
            <button
              onClick={handleTakeDump}
              disabled={!selectedProcess || dumping}
              className="soc-btn soc-btn--primary !min-h-[42px] md:min-w-[180px]"
            >
              <span className="material-symbols-outlined text-[20px]">
                {dumping ? "hourglass_top" : "memory_alt"}
              </span>
              {dumping ? "Capturing..." : "Take Dump"}
            </button>
          </div>

          {selectedProcess && (
            <div className="mt-4 grid grid-cols-2 gap-3 md:grid-cols-4 text-xs">
              <div>
                <p className="detail-label">PID</p>
                <p className="mono text-cyan-400 font-bold">{selectedProcess.pid}</p>
              </div>
              <div>
                <p className="detail-label">PPID</p>
                <p className="mono text-slate-300">{selectedProcess.ppid ?? "—"}</p>
              </div>
              <div>
                <p className="detail-label">Memory</p>
                <p className="mono text-slate-300">
                  {selectedProcess.memoryUsage ? `${Math.round(selectedProcess.memoryUsage)} MB` : "—"}
                </p>
              </div>
              <div className="col-span-2 md:col-span-1">
                <p className="detail-label">Path</p>
                <p className="mono text-slate-400 truncate" title={selectedProcess.path}>
                  {selectedProcess.path || "—"}
                </p>
              </div>
            </div>
          )}

          {statusMsg && (
            <div className="mt-4 text-xs font-mono text-slate-300 bg-slate-900/60 border border-slate-700 rounded px-3 py-2">
              {statusMsg}
            </div>
          )}
        </SectionCard>
      </div>
    </PageShell>
  );
}
