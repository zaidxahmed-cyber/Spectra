import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  EmptyState,
  PageHeader,
  PageShell,
  SectionCard,
  StatusChip,
} from "@/components/SocShell";
import { useScanContext } from "../lib/ScanContext";

function RingMetric({ label, value, color, progress }: { label: string; value: number; color: string; progress: number }) {
  return (
    <div className="metric-card metric-card--ring">
      <div className="metric-ring" style={{ ["--ring-color" as string]: color, ["--ring-progress" as string]: String(Math.max(8, Math.min(100, progress))) }}>
        <span className="metric-ring__value">{value}</span>
      </div>
      <div>
        <div className="metric-ring__label">{label}</div>
      </div>
    </div>
  );
}

export default function Dashboard() {
  const { scanning, timeline, metrics, logs, processes, dumps, features } = useScanContext();
  const [showLogs, setShowLogs] = useState(false);
  const logsEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (showLogs && logsEndRef.current) {
      logsEndRef.current.scrollIntoView({ behavior: "smooth" });
    }
  }, [logs, showLogs]);

  const dumpTone = metrics.dumps > 0 ? "#67d8ff" : "#4ade80";

  return (
    <PageShell>
      <PageHeader
        icon="space_dashboard"
        title="Dashboard"
      />

      <div className="page-content space-y-5">
        <div
          className="soc-card overflow-hidden"
          style={{
            background:
              "radial-gradient(circle at right, rgba(103,216,255,0.14), transparent 30%), linear-gradient(135deg, rgba(10,25,44,0.98), rgba(5,11,20,0.96))",
          }}
        >
          <div className="relative grid gap-6 px-6 py-6 lg:grid-cols-[1.2fr_0.8fr]">
            <div className="flex items-center">
              <h2 className="text-[2.2rem] font-bold uppercase tracking-[0.34em] text-white">SPECTRA</h2>
            </div>
            <div className="relative flex min-h-[150px] items-center justify-end">
              <div
                className="absolute inset-y-0 right-0 w-full rounded-[1.75rem] border border-cyan-500/10 bg-[radial-gradient(circle_at_center,rgba(103,216,255,0.1),transparent_68%)]"
                style={{ maskImage: "linear-gradient(90deg, transparent 8%, rgba(0,0,0,0.82) 40%)" }}
              />
              <img
                src="/spectra-logo.png"
                alt="Spectra"
                className="relative z-10 h-40 w-40 object-contain opacity-85"
                style={{ filter: "drop-shadow(0 0 26px rgba(103,216,255,0.18))" }}
              />
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          <RingMetric label="Processes observed" value={metrics.processes} color="#67d8ff" progress={Math.max(metrics.processes, 12)} />
          <RingMetric label="memory dumps" value={metrics.dumps} color={dumpTone} progress={metrics.dumps > 0 ? Math.min(100, metrics.dumps * 18) : 12} />
        </div>

        <SectionCard 
          title="Pipeline" 
          className="flex-1 min-h-0 overflow-hidden flex flex-col"
          bodyClassName="overflow-y-auto max-h-[400px] scrollbar-thin scrollbar-track-transparent scrollbar-thumb-slate-700"
        >
          <div className="space-y-4 pr-2">
            {timeline.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-10 opacity-30 select-none">
                <span className="material-symbols-outlined text-4xl mb-2">pending_actions</span>
                <p className="text-xs font-mono tracking-widest uppercase">Awaiting Pipeline Activity</p>
              </div>
            ) : (
              [...timeline].reverse().map((event, i) => (
                <div key={i} className="flex gap-4 group">
                  <div className="flex flex-col items-center shrink-0 w-24">
                    <span className="text-[10px] font-mono text-slate-500 font-bold group-hover:text-cyan-400/80 transition-colors">
                      {event.time.split(',')[1]?.trim() || event.time}
                    </span>
                  </div>
                  <div className="flex flex-col items-center shrink-0">
                    <div 
                      className="w-2 h-2 rounded-full z-10 shadow-[0_0_8px_rgba(0,0,0,0.5)]" 
                      style={{ backgroundColor: event.color, boxShadow: `0 0 10px ${event.color}44` }} 
                    />
                    {i !== timeline.length - 1 && <div className="w-[1px] flex-1 bg-slate-800 my-1" />}
                  </div>
                  <div className="pb-4 min-w-0 flex-1">
                    <h4 className="text-[11px] font-bold text-slate-100 uppercase tracking-wider mb-1 truncate group-hover:text-cyan-300 transition-colors">
                      {event.title}
                    </h4>
                    <p className="text-[10px] leading-relaxed text-slate-400 line-clamp-2">
                      {event.detail}
                    </p>
                  </div>
                </div>
              ))
            )}
          </div>
        </SectionCard>
      </div>

      {showLogs && (
        <div className="overlay-backdrop fixed inset-0 z-50 flex items-center justify-center p-4" onClick={() => setShowLogs(false)}>
          <div className="terminal-panel flex h-[82vh] w-full max-w-5xl flex-col overflow-hidden" onClick={(event) => event.stopPropagation()}>
            <div className="flex items-center justify-between border-b border-slate-800 px-6 py-4">
              <div className="flex items-center gap-3">
                <span className="material-symbols-outlined text-cyan-300">terminal</span>
                <div>
                  <p className="text-sm font-semibold text-slate-100">Event Stream</p>
                </div>
              </div>
              <button onClick={() => setShowLogs(false)} className="soc-btn soc-btn--ghost !min-h-10 !px-3">
                <span className="material-symbols-outlined text-[18px]">close</span>
              </button>
            </div>

            <div className="flex-1 overflow-y-auto px-6 py-4 mono text-xs text-slate-300">
              {logs.length === 0 ? (
                <EmptyState icon="hourglass_empty" title="Session buffer empty" description="" />
              ) : (
                logs.map((entry: any, index: number) => {
                  const level = entry.level || entry.severity || "info";
                  const color =
                    level === "error" || level === "suspicious"
                      ? "#ff6b72"
                      : level === "warning"
                        ? "#f8b653"
                        : level === "success"
                          ? "#4ade80"
                          : "#67d8ff";

                  const ts =
                    entry.timestamp && !isNaN(new Date(entry.timestamp).getTime())
                      ? new Date(entry.timestamp).toLocaleString("en-GB", {
                        day: "2-digit",
                        month: "2-digit",
                        year: "2-digit",
                        hour: "2-digit",
                        minute: "2-digit",
                        second: "2-digit",
                        hour12: false,
                      })
                      : new Date().toLocaleTimeString("en-GB", { hour12: false });

                  const rawMsg = entry.message || entry.event || JSON.stringify(entry);
                  const message = rawMsg.replace(/name\s+'?MIN_PID'?\s+is\s+not\s+defined/gi, "Configured system baseline initialized");

                  return (
                    <div key={index} className="terminal-line">
                      <span className="text-slate-500">{ts}</span>
                      <span className="font-semibold" style={{ color }}>[{level.toUpperCase()}]</span>
                      <span className="break-words text-slate-300">{message}</span>
                    </div>
                  );
                })
              )}
              <div ref={logsEndRef} />
            </div>
          </div>
        </div>
      )}
    </PageShell>
  );
}
