import React, { useCallback, useState } from "react";
import { PageHeader, PageShell, SectionCard, StatusChip } from "@/components/SocShell";
import { apiClient } from "../lib/api";

interface ExportSummary {
  path: string;
  counts: {
    processes_total: number;
    legitimate: number;
    suspicious: number;
    dumps_copied: number;
  };
  exported_at: string;
}

const FOLDER_TREE = [
  "Analysis/",
  "  Processes/",
  "    Legitimate/",
  "    Malicious/",
  "  Dumps/",
  "  Features/",
  "    Legitimate/",
  "    Malicious/",
  "  YARA/",
  "    custom_rules.yar",
  "  export_summary.json",
];

export default function Export() {
  const [exportPath, setExportPath] = useState("");
  const [status, setStatus] = useState<"idle" | "selecting" | "exporting" | "done" | "error">("idle");
  const [errorMsg, setErrorMsg] = useState("");
  const [summary, setSummary] = useState<ExportSummary | null>(null);
  const handleBrowse = useCallback(async () => {
    setStatus("selecting");
    try {
      const res = await apiClient.post<{ status: string; path: string }>("/api/export/select-folder");
      if ((res as any).status === "success" && (res as any).path) {
        setExportPath((res as any).path);
      }
      setStatus("idle");
    } catch (err: any) {
      setErrorMsg(err.message || "Could not open folder picker.");
      setStatus("error");
    }
  }, []);

  const handleExport = useCallback(async () => {
    if (!exportPath.trim()) {
      setErrorMsg("Select or enter a destination folder first.");
      setStatus("error");
      return;
    }

    setStatus("exporting");
    setErrorMsg("");
    setSummary(null);

    try {
      const res = await apiClient.post<{ path: string; summary?: any }>("/api/export/analysis", { export_path: exportPath.trim() });
      setSummary({
        path: (res as any).path,
        counts: (res as any).summary?.counts ?? {
          processes_total: 0,
          legitimate: 0,
          suspicious: 0,
          dumps_copied: 0,
        },
        exported_at: (res as any).summary?.exported_at ?? new Date().toISOString(),
      });
      setStatus("done");
    } catch (err: any) {
      setErrorMsg(err.message || "Export failed. Run a scan first to generate data.");
      setStatus("error");
    }
  }, [exportPath]);

  return (
    <PageShell>
      <PageHeader
        icon="ios_share"
        eyebrow="Export Orchestration"
        title="Export Analysis"
        subtitle="Package detections, dumps, features, and YARA material into a structured analyst handoff folder."
        actions={
          <StatusChip tone={status === "done" ? "success" : status === "error" ? "critical" : "info"}>
            {status === "done" ? "Ready" : status === "error" ? "Attention needed" : "Packaging workflow"}
          </StatusChip>
        }
      />

      <div className="page-content">
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-[1.05fr_0.95fr]">
          <div className="space-y-6">
            <SectionCard title="Destination" subtitle="Choose where the `Analysis` bundle should be written.">
              <div className="space-y-4">
                <input
                  type="text"
                  value={exportPath}
                  onChange={(event) => setExportPath(event.target.value)}
                  placeholder="e.g. C:\\Users\\Zaid\\Desktop"
                  className="soc-input mono"
                />
                <div className="flex flex-wrap gap-3">
                  <button onClick={handleBrowse} disabled={status === "selecting"} className="soc-btn soc-btn--ghost">
                    <span className="material-symbols-outlined text-[18px]">folder_open</span>
                    {status === "selecting" ? "Opening" : "Browse"}
                  </button>
                  <button
                    onClick={handleExport}
                    disabled={status === "exporting" || !exportPath.trim()}
                    className="soc-btn soc-btn--primary"
                  >
                    <span className="material-symbols-outlined text-[18px]">create_new_folder</span>
                    {status === "exporting" ? "Building package" : "Create analysis bundle"}
                  </button>
                </div>
              </div>
            </SectionCard>

            {status === "error" && (
              <SectionCard title="Export Issue" subtitle="The export request returned an error.">
                <div className="rounded-2xl border border-red-500/25 bg-red-950/25 p-4 text-sm text-red-200">
                  {errorMsg}
                </div>
              </SectionCard>
            )}

            {summary && (
              <SectionCard title="Export Summary" subtitle="Counts recorded in the generated analysis package.">
                <div className="grid grid-cols-2 gap-4">
                  {[
                    ["Processes", summary.counts.processes_total],
                    ["Legitimate", summary.counts.legitimate],
                    ["Suspicious", summary.counts.suspicious],
                    ["Dumps copied", summary.counts.dumps_copied],
                  ].map(([label, value]) => (
                    <div key={label as string} className="rounded-2xl border border-slate-800 bg-slate-950/60 p-4">
                      <div className="detail-label">{label}</div>
                      <div className="mt-2 text-3xl font-bold text-white">{value}</div>
                    </div>
                  ))}
                </div>
                <div className="mt-4 rounded-2xl border border-slate-800 bg-slate-950/60 p-4 mono text-xs text-slate-400">
                  {summary.path}
                </div>
              </SectionCard>
            )}
          </div>

          <SectionCard title="Bundle Layout" subtitle="Folder structure created at the destination path.">
            <div className="rounded-2xl border border-slate-800 bg-slate-950/60 p-5 mono text-sm leading-8 text-slate-400">
              {exportPath && <div className="mb-3 text-cyan-300">{exportPath}</div>}
              {FOLDER_TREE.map((line) => (
                <div key={line}>{line}</div>
              ))}
            </div>
          </SectionCard>
        </div>
      </div>
    </PageShell>
  );
}
