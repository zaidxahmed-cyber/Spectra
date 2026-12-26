import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Eye, EyeOff, Loader2, AlertCircle, Copy, CheckCheck, ChevronDown, ArrowRight, CheckCircle2, XCircle, Clock } from 'lucide-react';
import { useScanContext, ProcessInfo, DumpInfo } from '@/lib/ScanContext';
import { API_BASE_URL } from '@/lib/api';
import { assessmentStyles, readEvents, sourceLabel } from '@/lib/pipeline';
import ModelSettings from '@/components/ModelSettings';

// ─────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────
interface Agent1Result {
  case_summary?: string;
  preliminary_assessment?: string;
  observed_facts?: string[];
  suspicious_indicators?: { indicator: string; evidence: string; why_it_matters: string; confidence: string }[];
  recommended_plugins?: string[];
  plugin_details?: { plugin: string; priority: number; why_run: string; expected_findings: string; hypothesis_tested: string }[];
  unknowns?: string[];
  [key: string]: any;
}

type PluginStatus = 'pending' | 'running' | 'done' | 'error' | 'skipped';
interface PluginExecEntry {
  name: string;
  status: PluginStatus;
  returncode?: number;
  duration_s?: number;
  output?: string;
  error?: string;
  command?: string;
  source?: string | null;
  proxy?: boolean;
}

// ─────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────
function fmtBytes(b?: number) {
  if (!b || b === 0) return '—';
  if (b < 1024 * 1024) return (b / 1024).toFixed(1) + ' KB';
  if (b < 1024 * 1024 * 1024) return (b / (1024 * 1024)).toFixed(1) + ' MB';
  return (b / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
}

function JSONViewer({ data }: { data: object }) {
  const lines = JSON.stringify(data, null, 2).split('\n');
  const colorToken = (token: string): React.ReactNode => {
    const stripped = token.replace(/,$/, '').trim();
    const comma = token.endsWith(',') ? ',' : '';
    if (stripped === 'null' || stripped === 'true' || stripped === 'false')
      return <><span className="text-purple-300">{stripped}</span>{comma}</>;
    if (/^-?\d+(\.\d+)?$/.test(stripped))
      return <><span className="text-orange-300">{stripped}</span>{comma}</>;
    if (stripped.startsWith('"')) {
      const inner = stripped.slice(1, -1).toUpperCase();
      let cls = 'text-emerald-300';
      if (['POTENTIALLY MALICIOUS', 'HIGH'].some(v => inner.includes(v))) cls = 'text-red-400 font-semibold';
      else if (['SUSPICIOUS', 'MEDIUM'].some(v => inner.includes(v))) cls = 'text-amber-400 font-semibold';
      return <><span className={cls}>{stripped}</span>{comma}</>;
    }
    return <span className="text-slate-300">{token}</span>;
  };
  return (
    <pre className="text-xs leading-relaxed font-mono whitespace-pre-wrap break-all select-text">
      {lines.map((line, i) => {
        const indent = line.match(/^(\s*)/)?.[1] || '';
        const body = line.slice(indent.length);
        const kvMatch = body.match(/^("[\s\S]+?")\s*:\s*([\s\S]+)$/);
        if (kvMatch) return (
          <div key={i}>{indent}<span className="text-red-400">{kvMatch[1]}</span><span className="text-slate-500">: </span>{colorToken(kvMatch[2])}</div>
        );
        if (body && body !== '{' && body !== '}' && body !== '[' && body !== ']' && body !== '},' && body !== '],')
          return <div key={i}>{indent}{colorToken(body)}</div>;
        return <div key={i} className="text-slate-500">{line}</div>;
      })}
    </pre>
  );
}

// ─────────────────────────────────────────────────────────────
// Main Component
// ─────────────────────────────────────────────────────────────
export default function ForensicsAgent() {
  const { processes, dumps, features, forensicsState, setForensicsState, setVerdictState, addTimeline } = useScanContext();
  const navigate = useNavigate();

  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [isRunningPlugins, setIsRunningPlugins] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);
  const [pluginExecLog, setPluginExecLog] = useState<PluginExecEntry[]>([]);
  const [pluginsDone, setPluginsDone] = useState(false);
  const [activeTab, setActiveTab] = useState<'report' | 'plugins' | 'json'>('report');
  const [imageNote, setImageNote] = useState('');
  const [winpmemStatus, setWinpmemStatus] = useState({
    available: false,
    acquiring: false,
    message: '',
    tool_name: 'Memory Capturer',
    progress: '',
    existing_images: [] as any[]
  });


  // State mapped from context
  const selectedPid = forensicsState.selectedPid;
  const setSelectedPid = (pid: number | null) => setForensicsState(s => ({ ...s, selectedPid: pid }));
  const volPlugins = forensicsState.plugins || '';
  const setVolPlugins = (v: string) => setForensicsState(s => ({ ...s, plugins: v }));
  const jsonResult: Agent1Result | null = forensicsState.jsonResult;
  const setJsonResult = (v: any) => setForensicsState(s => ({ ...s, jsonResult: v }));
  const rawStream = forensicsState.rawStream;
  const setRawStream = (v: string) => setForensicsState(s => ({ ...s, rawStream: v }));

  // Auto-filled fields
  const [procName, setProcName] = useState('');
  const [pid, setPid] = useState('');
  const [ppid, setPpid] = useState('');
  const [parentName, setParentName] = useState('');
  const [exePath, setExePath] = useState('');
  const [cmdLine, setCmdLine] = useState('');
  const [cpuUsage, setCpuUsage] = useState('');
  const [memUsage, setMemUsage] = useState('');
  const [owner, setOwner] = useState('');
  const [suspScore, setSuspScore] = useState('');
  const [dumpPath, setDumpPath] = useState('');
  const [dumpSize, setDumpSize] = useState('');
  const [dllList, setDllList] = useState('');

  useEffect(() => {
    // RAM acquisition status
    fetch(`${API_BASE_URL}/api/memory/winpmem-status`)
      .then(r => r.json())
      .then(data => setWinpmemStatus(prev => ({
        ...prev,
        available: data.winpmem_available,
        message: data.message,
        tool_name: data.tool_name || 'Memory Capturer',
        existing_images: data.existing_images || []
      })))
      .catch(() => undefined);
  }, []);

  const { socket } = useScanContext();

  useEffect(() => {
    if (!socket) return;

    socket.on('ram_acquisition_started', (data: any) => {
      setWinpmemStatus(prev => ({ ...prev, acquiring: true, progress: 'Initializing...' }));
      addTimeline({
        time: new Date().toLocaleTimeString(),
        color: '#3b82f6',
        title: 'Memory Capture Started',
        detail: `Output: ${data.output_file}`
      });
    });

    socket.on('ram_acquisition_progress', (data: any) => {
      setWinpmemStatus(prev => ({ ...prev, progress: data.line || 'In progress...' }));
    });

    socket.on('ram_acquisition_complete', (data: any) => {
      setWinpmemStatus(prev => ({ 
        ...prev, 
        acquiring: false, 
        progress: 'Complete',
        existing_images: [data, ...prev.existing_images]
      }));
      addTimeline({
        time: new Date().toLocaleTimeString(),
        color: '#10b981',
        title: 'Memory Capture Success',
        detail: `Image ${data.name} acquired successfully.`
      });
    });

    socket.on('ram_acquisition_failed', (data: any) => {
      setWinpmemStatus(prev => ({ ...prev, acquiring: false, progress: 'Failed' }));
      setError(`Memory capture failed: ${data.message}`);
    });

    return () => {
      socket.off('ram_acquisition_started');
      socket.off('ram_acquisition_progress');
      socket.off('ram_acquisition_complete');
      socket.off('ram_acquisition_failed');
    };
  }, [socket, addTimeline]);


  useEffect(() => {
    setVolPlugins('');
    setJsonResult(null);
    setRawStream('');
    setPluginExecLog([]);
    setPluginsDone(false);
    setImageNote('');
  }, [selectedPid]);

  const dumpedPids = useMemo(() => new Set(dumps.map(d => d.pid)), [dumps]);
  const sortedProcesses = useMemo(() => [...processes].filter(p => dumpedPids.has(p.pid)), [processes, dumpedPids]);

  useEffect(() => {
    if (selectedPid === null) return;
    const proc = processes.find(p => p.pid === selectedPid);
    const dump = dumps.find(d => d.pid === selectedPid);
    const feature = features.find(f => f.pid === selectedPid);
    if (!proc) return;

    setProcName(proc.name || '');
    setPid(String(proc.pid));
    setPpid(String(proc.ppid ?? ''));
    const parent = processes.find(p => p.pid === proc.ppid);
    setParentName(parent ? parent.name : (proc.ppid ? `PID ${proc.ppid}` : ''));
    setExePath(proc.path || '');
    setCmdLine(proc.commandLine || '');
    setCpuUsage(proc.cpuUsage != null ? `${proc.cpuUsage}%` : '');
    setMemUsage(proc.memoryUsage != null ? `${proc.memoryUsage} MB` : '');
    setOwner(proc.owner || '');
    setSuspScore(`${proc.suspicionScore ?? 0} / 100  (${proc.classification ?? proc.label ?? '—'})`);

    if (dump) {
      setDumpPath(dump.dump_path || '');
      setDumpSize(dump.size ? fmtBytes(dump.size) : '—');
      const mods = dump.loaded_modules || [];
      setDllList(Array.isArray(mods) ? mods.join(', ') : '');
    } else {
      setDumpPath(''); setDumpSize('No dump available'); setDllList('');
    }
  }, [selectedPid, processes, dumps, features]);

  const runAnalysis = async () => {
    if (!selectedPid) { setError('Select a process from the dropdown first.'); return; }
    setIsAnalyzing(true);
    setError('');
    setJsonResult(null);
    setRawStream('');
    setPluginExecLog([]);
    setPluginsDone(false);
    setImageNote('');
    setActiveTab('report');
    addTimeline({
      time: new Date().toLocaleString('en-GB', { day: '2-digit', month: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }),
      color: '#c084fc',
      title: 'DFIR Agent Started',
      detail: `Process ${procName || 'unknown'} (PID ${pid || '-'}) selected for live memory-forensics triage`,
    });

    try {
      const response = await fetch(`${API_BASE_URL}/api/forensics/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pid: selectedPid }),
      });
      let text = '';
      let outcome: any = null;
      await readEvents(response, (event) => {
        if (event.content) { text += event.content; setRawStream(text); }
        if (event.type === 'result') outcome = event;
      });
      if (!outcome) throw new Error('Agent 1 stopped before it finished');

      const { agent1, case_id: caseId } = outcome;
      setImageNote(outcome.memory_image.usable
        ? 'Checks read the full memory image.'
        : `Checks read the live system, because ${outcome.memory_image.problem}. Injection and hollowing are only proxies then.`);
      if (agent1.error) setError(`Agent 1 gave no readable report, so all six checks run. ${agent1.error}`);
      setJsonResult(agent1.report);
      setVolPlugins(agent1.checks_to_run.join(', '));
      setActiveTab('plugins');
      await runPlugins(caseId, agent1);
    } catch (err: any) {
      setError('Error: ' + err.message);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const runPlugins = async (caseId: string, agent1: { report: Agent1Result; checks_to_run: string[] }) => {
    setIsRunningPlugins(true);
    setPluginExecLog(agent1.checks_to_run.map(name => ({ name, status: 'pending' })));
    const update = (name: string, change: Partial<PluginExecEntry>) =>
      setPluginExecLog(prev => prev.map(e => (e.name === name ? { ...e, ...change } : e)));
    try {
      const response = await fetch(`${API_BASE_URL}/api/forensics/run-plugins/stream`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ case_id: caseId }),
      });
      await readEvents(response, (event) => {
        if (event.type === 'plugin-start') update(event.plugin, { status: 'running' });
        if (event.type === 'plugin-complete') {
          update(event.plugin, {
            status: event.status, output: event.output, error: event.error, returncode: event.returncode,
            duration_s: event.duration_s, source: event.source, proxy: event.proxy, command: event.command,
          });
        }
      });
      setVerdictState(prev => ({
        ...prev,
        caseId,
        selectedPid,
        procInfo: `${procName} (PID: ${pid}, PPID: ${ppid})`,
        dfirReport: JSON.stringify(agent1.report, null, 2),
        result: null,
        rawStream: '',
        autoRunSequence: true,
      }));
      setPluginsDone(true);
    } finally {
      setIsRunningPlugins(false);
    }
  };

  const goToVerdict = () => navigate('/verdict');
  const copyJSON = () => {
    const text = jsonResult ? JSON.stringify(jsonResult, null, 2) : rawStream;
    navigator.clipboard.writeText(text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1800); });
  };
  const assessment = jsonResult?.preliminary_assessment;
  const { label: assessLabel, bg: assessBg, border: assessBorder, text: assessText } = assessmentStyles(assessment);
  const readonlyInput = "!bg-[rgba(4,12,28,0.7)] !border-[rgba(6,182,212,0.12)] !text-slate-300 !text-xs !cursor-default !focus:ring-0 !rounded-lg";
  const editableInput = "!bg-[rgba(4,12,28,0.8)] !border-[rgba(6,182,212,0.18)] !text-slate-200 !text-xs focus:!border-cyan-500 focus:!ring-1 focus:!ring-cyan-500/40 !rounded-lg";

  const secHdr: React.CSSProperties = { fontSize: 9, fontFamily: "monospace", color: "rgba(6,182,212,0.55)", textTransform: "uppercase", letterSpacing: "0.12em", marginBottom: 8, paddingBottom: 6, borderBottom: "1px solid rgba(6,182,212,0.1)", display: "flex", justifyContent: "space-between" };
  const selStyle: React.CSSProperties = { width: "100%", background: "rgba(4,12,28,0.85)", border: "1px solid rgba(6,182,212,0.2)", borderRadius: 6, color: "#e2f4ff", fontSize: 12, padding: "7px 28px 7px 10px", fontFamily: "'Rajdhani',sans-serif", outline: "none", cursor: "pointer", appearance: "none" };
  const cardS: React.CSSProperties = { background: "rgba(6,12,28,0.7)", border: "1px solid rgba(6,182,212,0.1)", borderRadius: 8, overflow: "hidden" };
  const cardHdr = (color = "rgba(6,182,212,0.65)"): React.CSSProperties => ({ background: "rgba(4,10,22,0.55)", padding: "8px 14px", borderBottom: "1px solid rgba(6,182,212,0.08)", fontSize: 10, fontFamily: "monospace", letterSpacing: "0.12em", textTransform: "uppercase", color });

  return (
    <div className="dash-content" style={{ flexDirection: "row", padding: 24, gap: 18, overflow: "hidden" }}>

      {/* ── Sidebar (process selector) ── */}
      <div className="pipeline-panel" style={{ width: 320, flexShrink: 0, display: "flex", flexDirection: "column", padding: 0, overflow: "hidden" }}>

        {/* Sidebar header */}
        <div style={{ padding: "14px 18px", borderBottom: "1px solid rgba(6,182,212,0.1)", background: "rgba(4,12,28,0.5)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <h1 style={{ fontFamily: "'Orbitron', sans-serif", fontSize: 14, fontWeight: 700, color: "#e2f4ff", letterSpacing: "0.22em", margin: 0 }}>DFIR AGENT</h1>
            {(isAnalyzing || isRunningPlugins) && <span className="live-dot" />}
          </div>
          <p style={{ margin: "3px 0 0", fontSize: 9, color: "rgba(148,163,184,0.5)", fontFamily: "monospace", letterSpacing: "0.14em", textTransform: "uppercase" }}>
            Process Selector
          </p>
        </div>

        {/* Body */}
        <div style={{ flex: 1, overflowY: "auto", padding: 16, display: "flex", flexDirection: "column", gap: 16 }}>

          <div>
            <div style={secHdr}>Language Model</div>
            <ModelSettings />
          </div>

          {/* Target Process */}
          <div>
            <div style={secHdr}><span>Target Process</span><span style={{ color: "#475569", fontWeight: 400 }}>({processes.length})</span></div>
            <div style={{ position: "relative" }}>
              <select value={selectedPid ?? ''} onChange={e => setSelectedPid(e.target.value ? Number(e.target.value) : null)} style={selStyle}>
                <option value="">Select a process to investigate</option>
                {sortedProcesses.map(p => <option key={p.pid} value={p.pid}>{p.name} (PID: {p.pid})</option>)}
              </select>
              <ChevronDown size={11} style={{ position: "absolute", right: 10, top: "50%", transform: "translateY(-50%)", color: "#475569", pointerEvents: "none" }} />
            </div>
          </div>

          {selectedPid && (<>
            {/* Process Information */}
            <div>
              <div style={secHdr}>Process Information</div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
                <Input readOnly value={pid ? `${pid}` : ''} className={readonlyInput} placeholder="PID" />
                <Input readOnly value={ppid ? `${ppid}` : ''} className={readonlyInput} placeholder="PPID" />
                <Input readOnly value={procName} className={readonlyInput} placeholder="Name" />
                <Input readOnly value={exePath} className={readonlyInput} placeholder="Path" title={exePath} />
                <Input readOnly value={exePath ? exePath.split('\\').slice(0, -1).join('\\') : ''} className={readonlyInput} placeholder="Location" title={exePath} />
                <Input readOnly value={memUsage} className={readonlyInput} placeholder="Size" />
              </div>
            </div>

            {/* Dump Information */}
            <div>
              <div style={secHdr}>Dump Information</div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
                <Input readOnly value={dumpPath} className={readonlyInput} placeholder="Dump Path" title={dumpPath} />
                <Input readOnly value={dumpSize} className={readonlyInput} placeholder="Size" />
                {(() => { const d = dumps.find(x => x.pid === selectedPid); return d?.sha256 ? <Input readOnly value={d.sha256.slice(0,16)+'…'} className={readonlyInput} placeholder="SHA-256" title={d.sha256} /> : <Input readOnly value="—" className={readonlyInput} placeholder="SHA-256" />; })()}
                {(() => { const d = dumps.find(x => x.pid === selectedPid); return <Input readOnly value={d?.architecture || '—'} className={readonlyInput} placeholder="Architecture" />; })()}
              </div>
            </div>

            {/* Memory Capture — themed interactive */}
            <div>
              <div style={secHdr}>Memory Capture</div>

              {/* Tool status pill */}
              <div style={{ marginBottom: 10, padding: "8px 12px", borderRadius: 10, background: "rgba(4,12,28,0.6)", border: "1px solid rgba(6,182,212,0.1)", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span style={{ width: 8, height: 8, borderRadius: "50%", background: winpmemStatus.available ? "#34d399" : "#f87171", boxShadow: `0 0 6px ${winpmemStatus.available ? "#34d399" : "#f87171"}` }} />
                  <span style={{ fontSize: 10, fontFamily: "'Rajdhani',sans-serif", color: "#cbd5e1", letterSpacing: "0.06em" }}>
                    {winpmemStatus.available ? `${winpmemStatus.tool_name}` : 'No Capturer'}
                  </span>
                </div>
                <span style={{ fontSize: 8, fontFamily: "monospace", color: winpmemStatus.available ? "#34d399" : "#f87171", textTransform: "uppercase", letterSpacing: "0.14em" }}>
                  {winpmemStatus.available ? "Ready" : "Missing"}
                </span>
              </div>

              {winpmemStatus.existing_images.length > 0 && (
                <div style={{ marginBottom: 10, borderRadius: 10, border: "1px solid rgba(16,185,129,0.3)", background: "linear-gradient(135deg,rgba(16,185,129,0.08),rgba(5,150,105,0.04))", padding: "8px 12px", fontSize: 10, fontFamily: "monospace", color: "#34d399" }}>
                  ✓ {winpmemStatus.existing_images.length} image{winpmemStatus.existing_images.length > 1 ? 's' : ''} ready
                  <div style={{ fontSize: 9, color: "rgba(52,211,153,0.6)", marginTop: 2, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={winpmemStatus.existing_images[0]?.name}>
                    {winpmemStatus.existing_images[0]?.name}
                  </div>
                </div>
              )}

              <button
                disabled={!winpmemStatus.available || winpmemStatus.acquiring}
                onClick={async () => { setWinpmemStatus(p => ({ ...p, acquiring: true, progress: 'Starting...' })); try { await fetch(`${API_BASE_URL}/api/memory/acquire-ram`, { method: 'POST' }); } catch (e: any) { setWinpmemStatus(p => ({ ...p, acquiring: false, progress: '' })); setError('Failed: ' + e.message); } }}
                style={{
                  width: "100%", padding: "11px 14px", fontSize: 11, fontFamily: "'Rajdhani',sans-serif",
                  letterSpacing: "0.18em", textTransform: "uppercase", fontWeight: 700,
                  borderRadius: 12, border: "1px solid", position: "relative", overflow: "hidden",
                  cursor: !winpmemStatus.available ? "not-allowed" : winpmemStatus.acquiring ? "wait" : "pointer",
                  borderColor: !winpmemStatus.available ? "rgba(100,116,139,0.2)" : winpmemStatus.acquiring ? "rgba(245,158,11,0.5)" : "rgba(6,182,212,0.45)",
                  background: !winpmemStatus.available ? "rgba(15,23,42,0.3)" :
                              winpmemStatus.acquiring ? "linear-gradient(135deg,rgba(245,158,11,0.18),rgba(217,119,6,0.1))" :
                              "linear-gradient(135deg,rgba(6,182,212,0.22),rgba(59,130,246,0.16))",
                  color: !winpmemStatus.available ? "#475569" : winpmemStatus.acquiring ? "#fbbf24" : "#22d3ee",
                  boxShadow: !winpmemStatus.available ? "none" : winpmemStatus.acquiring ? "0 0 18px rgba(245,158,11,0.18)" : "0 0 18px rgba(6,182,212,0.2)",
                  transition: "all 0.25s ease",
                  display: "flex", alignItems: "center", justifyContent: "center", gap: 10,
                }}
              >
                {winpmemStatus.acquiring ? (
                  <>
                    <Loader2 size={14} className="animate-spin" />
                    <span>{winpmemStatus.progress || 'Capturing...'}</span>
                  </>
                ) : (
                  <>
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" width={14} height={14}>
                      <path d="M13 2L3 14h7l-1 8 10-12h-7l1-8z" />
                    </svg>
                    <span>Capture Memory</span>
                  </>
                )}
              </button>
            </div>
          </>)}
        </div>

        <div style={{ flexShrink: 0, padding: 12, borderTop: "1px solid rgba(6,182,212,0.1)" }}>
          <Button onClick={runAnalysis} disabled={isAnalyzing || isRunningPlugins} className="w-full bg-[linear-gradient(135deg,#00cfff,#4c8fff)] hover:brightness-110 text-[#02111d] border border-cyan-400/30 shadow-[0_0_15px_rgba(0,207,255,0.2)] font-black uppercase tracking-[0.2em] text-xs h-12">
            {isAnalyzing ? <><Loader2 className="mr-2 h-4 w-4 animate-spin" /> Analyzing...</> : isRunningPlugins ? <><Loader2 className="mr-2 h-4 w-4 animate-spin" /> Running Plugins...</> : <>Run Forensic Triage</>}
          </Button>
        </div>
      </div>

      {/* ── Main Results Panel (large) ── */}
      <div className="pipeline-panel" style={{ flex: 1, display: "flex", flexDirection: "column", padding: 0, overflow: "hidden" }}>

        {/* Results header */}
        <div style={{ flexShrink: 0, padding: "12px 20px", borderBottom: "1px solid rgba(6,182,212,0.1)", background: "rgba(4,12,28,0.5)", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <span style={{ fontFamily: "'Orbitron',sans-serif", fontSize: 13, fontWeight: 700, color: "#22d3ee", letterSpacing: "0.22em" }}>RESULTS</span>
            <div style={{ display: "flex", alignItems: "center", gap: 8, border: `1px solid ${isAnalyzing || isRunningPlugins ? "rgba(245,158,11,0.4)" : "rgba(6,182,212,0.2)"}`, background: isAnalyzing || isRunningPlugins ? "rgba(245,158,11,0.06)" : "rgba(6,182,212,0.05)", padding: "4px 10px", borderRadius: 999 }}>
              <span style={{ width: 6, height: 6, borderRadius: "50%", display: "inline-block", background: isAnalyzing || isRunningPlugins ? "#fbbf24" : "#22d3ee", boxShadow: `0 0 6px ${isAnalyzing || isRunningPlugins ? "#fbbf24" : "#22d3ee"}` }} />
              <span style={{ fontSize: 9, fontFamily: "monospace", letterSpacing: "0.14em", color: isAnalyzing || isRunningPlugins ? "#fbbf24" : "#22d3ee" }}>
                {isAnalyzing ? "ANALYZING" : isRunningPlugins ? "RUNNING PLUGINS" : "READY"}
              </span>
            </div>
          </div>
          {pluginsDone && (
            <button onClick={goToVerdict} style={{ display: "flex", alignItems: "center", gap: 8, padding: "7px 16px", background: "linear-gradient(135deg,rgba(16,185,129,0.22),rgba(5,150,105,0.12))", border: "1px solid rgba(16,185,129,0.45)", borderRadius: 10, color: "#34d399", fontSize: 11, fontFamily: "'Rajdhani',sans-serif", fontWeight: 700, letterSpacing: "0.12em", textTransform: "uppercase", cursor: "pointer" }}>
              Open Verdict Agent <ArrowRight size={12} />
            </button>
          )}
        </div>

        {/* Tab bar */}
        <div style={{ flexShrink: 0, display: "flex", alignItems: "center", borderBottom: "1px solid rgba(6,182,212,0.1)", background: "rgba(4,12,28,0.3)" }}>
          {[{ id: 'report', label: 'Assessment Report' }, { id: 'plugins', label: `Plugin Execution${pluginExecLog.length > 0 ? ` (${pluginExecLog.length})` : ''}` }, { id: 'json', label: 'JSON Output' }].map(tab => (
            <button key={tab.id} onClick={() => setActiveTab(tab.id as any)} style={{ fontSize: 10, fontFamily: "monospace", letterSpacing: "0.12em", textTransform: "uppercase", padding: "12px 20px", borderBottom: "2px solid", marginBottom: -1, transition: "all 0.2s", background: "transparent", cursor: "pointer", borderBottomColor: activeTab === tab.id ? "#22d3ee" : "transparent", color: activeTab === tab.id ? "#22d3ee" : "rgba(148,163,184,0.45)" }}>
              {tab.label}
            </button>
          ))}
          <div style={{ marginLeft: "auto", padding: "0 14px" }}>
            {(jsonResult || rawStream) && (
              <button onClick={copyJSON} style={{ display: "flex", gap: 6, alignItems: "center", padding: "4px 10px", background: "rgba(4,12,28,0.6)", border: "1px solid rgba(6,182,212,0.15)", borderRadius: 4, fontSize: 9, fontFamily: "monospace", letterSpacing: "0.1em", textTransform: "uppercase", color: "#94a3b8", cursor: "pointer" }}>
                {copied ? <CheckCheck size={11} /> : <Copy size={11} />} {copied ? 'COPIED' : 'COPY JSON'}
              </button>
            )}
          </div>
        </div>

        {/* Content */}
        <div style={{ flex: 1, overflowY: "auto", padding: 20 }}>

          {!isAnalyzing && !isRunningPlugins && !rawStream && !error && (
            <div className="pipeline-idle">
              <svg viewBox="0 0 24 24" fill="none" stroke="rgba(6,182,212,0.25)" strokeWidth="1.2" width={52} height={52} style={{ marginBottom: 14 }}><path d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2" strokeLinecap="round" /></svg>
              <p style={{ color: "rgba(148,163,184,0.35)", fontSize: 12, fontFamily: "'Rajdhani',sans-serif", letterSpacing: "0.15em", textTransform: "uppercase" }}>Awaiting Evidence</p>
            </div>
          )}

          {error && !isAnalyzing && (
            <Alert variant="destructive" className="max-w-3xl mb-4 border-red-900/50 bg-red-900/10 text-red-400"><AlertCircle className="h-4 w-4" /><AlertDescription className="text-xs font-mono">{error}</AlertDescription></Alert>
          )}

          {/* Report tab */}
          {activeTab === 'report' && (rawStream || jsonResult) && (
            <div style={{ maxWidth: 900, display: "flex", flexDirection: "column", gap: 14 }}>
              {jsonResult && (
                <div className={`p-5 rounded-lg border ${assessBg} ${assessBorder}`}>
                  <div className={`text-sm font-bold tracking-widest uppercase font-mono mb-2 ${assessText}`}>{assessLabel}</div>
                  <p style={{ fontSize: 13, color: "#cbd5e1", lineHeight: 1.6 }}>{jsonResult.case_summary}</p>
                </div>
              )}
              {jsonResult?.observed_facts && jsonResult.observed_facts.length > 0 && (
                <div style={cardS}>
                  <div style={cardHdr()}>Observed Facts</div>
                  <div style={{ padding: "12px 16px", display: "flex", flexDirection: "column", gap: 6 }}>
                    {jsonResult.observed_facts.map((f, i) => <div key={i} style={{ display: "flex", gap: 10, fontSize: 12, color: "#cbd5e1" }}><span style={{ fontFamily: "monospace", color: "#3b82f6", flexShrink: 0 }}>{String(i+1).padStart(2,'0')}.</span><span>{f}</span></div>)}
                  </div>
                </div>
              )}
              {jsonResult?.suspicious_indicators && jsonResult.suspicious_indicators.length > 0 && (
                <div style={cardS}>
                  <div style={cardHdr("rgba(248,113,113,0.75)")}>Suspicious Indicators ({jsonResult.suspicious_indicators.length})</div>
                  <div style={{ padding: "12px 16px", display: "flex", flexDirection: "column", gap: 8 }}>
                    {jsonResult.suspicious_indicators.map((ind, i) => (
                      <div key={i} style={{ border: `1px solid ${ind.confidence==='HIGH'?'rgba(239,68,68,0.3)':ind.confidence==='MEDIUM'?'rgba(245,158,11,0.3)':'rgba(100,116,139,0.3)'}`, background: ind.confidence==='HIGH'?'rgba(239,68,68,0.04)':ind.confidence==='MEDIUM'?'rgba(245,158,11,0.04)':'rgba(30,41,59,0.3)', borderRadius: 6, padding: 10, fontSize: 12 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4 }}><span style={{ fontFamily: "monospace", fontWeight: 700, color: ind.confidence==='HIGH'?'#f87171':ind.confidence==='MEDIUM'?'#fbbf24':'#34d399' }}>[{ind.confidence}]</span><span style={{ fontWeight: 600, color: "#e2e8f0" }}>{ind.indicator}</span></div>
                        <div style={{ color: "#94a3b8", marginBottom: 2 }}><span style={{ color: "#64748b" }}>Evidence: </span>{ind.evidence}</div>
                        <div style={{ color: "#94a3b8" }}><span style={{ color: "#64748b" }}>Significance: </span>{ind.why_it_matters}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
              {jsonResult?.plugin_details && jsonResult.plugin_details.length > 0 && (
                <div style={cardS}>
                  <div style={cardHdr()}>Recommended checks, by priority</div>
                  <div style={{ padding: "12px 16px", display: "flex", flexDirection: "column", gap: 8 }}>
                    {[...jsonResult.plugin_details].sort((a,b) => a.priority - b.priority).map((p, i) => (
                      <div key={i} style={{ border: "1px solid rgba(6,182,212,0.1)", borderRadius: 6, padding: 10, background: "rgba(4,12,28,0.4)", fontSize: 12 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
                          <span style={{ fontFamily: "monospace", fontSize: 9, fontWeight: 700, padding: "2px 6px", borderRadius: 4, border: "1px solid", ...(p.priority===1?{background:"rgba(239,68,68,0.1)",borderColor:"rgba(239,68,68,0.4)",color:"#f87171"}:p.priority===2?{background:"rgba(245,158,11,0.1)",borderColor:"rgba(245,158,11,0.4)",color:"#fbbf24"}:{background:"rgba(59,130,246,0.1)",borderColor:"rgba(59,130,246,0.4)",color:"#60a5fa"}) }}>P{p.priority}</span>
                          <span style={{ fontFamily: "monospace", color: "#93c5fd", fontWeight: 600 }}>{p.plugin}</span>
                        </div>
                        <div style={{ color: "#94a3b8", marginBottom: 2 }}><span style={{ color: "#64748b" }}>Why: </span>{p.why_run}</div>
                        <div style={{ color: "#94a3b8" }}><span style={{ color: "#64748b" }}>Expects: </span>{p.expected_findings}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
              {isAnalyzing && !jsonResult && rawStream && (
                <div style={{ background: "rgba(4,12,28,0.8)", border: "1px solid rgba(6,182,212,0.1)", borderRadius: 8, padding: 16 }}>
                  <pre style={{ fontSize: 11, fontFamily: "monospace", color: "#cbd5e1", whiteSpace: "pre-wrap" }}>{rawStream}<span style={{ display: "inline-block", width: 6, height: 14, background: "#3b82f6", marginLeft: 4, verticalAlign: "text-bottom", animation: "pulseDot 1s infinite" }} /></pre>
                </div>
              )}
            </div>
          )}

          {/* Plugins tab */}
          {activeTab === 'plugins' && (
            <div style={{ height: "100%", display: "flex", flexDirection: "column" }}>
              {pluginExecLog.length === 0 ? (
                <div className="pipeline-idle">
                  <svg viewBox="0 0 24 24" fill="none" stroke="rgba(6,182,212,0.25)" strokeWidth="1.2" width={48} height={48} style={{ marginBottom: 12 }}><rect x="2" y="3" width="20" height="14" rx="2" /><path d="M8 21h8M12 17v4" /></svg>
                  <p style={{ fontSize: 12, fontFamily: "'Rajdhani',sans-serif", color: "rgba(148,163,184,0.4)", letterSpacing: "0.12em" }}>Plugins will run after Agent 1 completes</p>
                </div>
              ) : (
                <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
                  <div style={{ flexShrink: 0, marginBottom: 12, borderRadius: 8, border: "1px solid rgba(6,182,212,0.15)", background: "rgba(4,12,28,0.5)", padding: "10px 16px", fontSize: 10, fontFamily: "monospace", letterSpacing: "0.12em", textTransform: "uppercase", color: "#22d3ee", display: "flex", justifyContent: "space-between" }}>
                    <span>Checks · {pluginExecLog.filter(p => p.status === 'done').length}/{pluginExecLog.length} complete</span>
                    <span style={{ color: "#94a3b8", textTransform: "none", letterSpacing: 0, textAlign: "right", marginLeft: 16 }}>{imageNote}</span>
                  </div>
                  <div style={{ flex: 1, display: "grid", gridTemplateColumns: "repeat(3,1fr)", gap: 12, overflowY: "auto" }}>
                    {[...Array(Math.max(6, pluginExecLog.length))].map((_, i) => {
                      const entry = pluginExecLog[i];
                      if (!entry) return (
                        <div key={`empty-${i}`} style={{ borderRadius: 8, border: "1px dashed rgba(6,182,212,0.12)", background: "rgba(4,12,28,0.3)", height: 300, display: "flex", alignItems: "center", justifyContent: "center" }}>
                          <span style={{ fontSize: 10, fontFamily: "monospace", color: "rgba(71,85,105,0.5)", letterSpacing: "0.1em", textTransform: "uppercase" }}>Waiting for queue...</span>
                        </div>
                      );
                      return (
                        <div key={i} style={{ display: "flex", flexDirection: "column", borderRadius: 8, border: "1px solid rgba(6,182,212,0.12)", background: "rgba(4,12,28,0.6)", height: 300, overflow: "hidden" }}>
                          <div style={{ flexShrink: 0, display: "flex", flexWrap: "wrap", alignItems: "center", gap: "2px 8px", borderBottom: "1px solid rgba(6,182,212,0.1)", background: "rgba(4,12,28,0.7)", padding: "8px 12px" }}>
                            {entry.status === 'pending' && <Clock size={11} style={{ color: "#475569" }} />}
                            {entry.status === 'running' && <Loader2 size={11} className="animate-spin" style={{ color: "#60a5fa" }} />}
                            {entry.status === 'done' && <CheckCircle2 size={11} style={{ color: "#34d399" }} />}
                            {entry.status === 'error' && <XCircle size={11} style={{ color: "#f87171" }} />}
                            <span style={{ flex: "1 0 calc(100% - 19px)", width: 0, fontFamily: "monospace", fontSize: 10, textTransform: "uppercase", color: "#93c5fd", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={entry.name}>
                              {entry.name.includes('parentchild') ? 'Parent-Child' : entry.name.includes('execpath') ? 'Exec Path' : entry.name.includes('regmonitor') ? 'Registry Monitor' : entry.name.includes('codeinjection') ? 'Code Injection' : entry.name.includes('hollowing') ? 'Process Hollowing' : entry.name.includes('netactivity') ? 'Network Activity' : entry.name.split('.').pop() || entry.name}
                            </span>
                            {(entry.status === 'done' || entry.status === 'error') && <span title={entry.command} style={{ fontSize: 9, fontFamily: "monospace", color: entry.source === 'memory_image' ? "#34d399" : "#fbbf24", whiteSpace: "nowrap" }}>{sourceLabel(entry)} · {entry.duration_s?.toFixed(1)}s</span>}
                          </div>
                          <div style={{ flex: 1, background: "#020810", padding: 8, overflow: "hidden" }}>
                            <div style={{ height: "100%", overflowY: "auto" }}>
                              <pre style={{ fontSize: 10, fontFamily: "monospace", color: "#00ff88", whiteSpace: "pre-wrap", lineHeight: 1.4 }}>
                                {entry.output ? (() => { try { return JSON.stringify(JSON.parse(entry.output), null, 2); } catch { return entry.output; } })() : entry.error || 'executing'}
                              </pre>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* JSON tab */}
          {activeTab === 'json' && (
            <div style={{ maxWidth: 900 }}>
              <div style={{ background: "rgba(4,12,28,0.8)", border: "1px solid rgba(6,182,212,0.1)", borderRadius: 8, overflow: "hidden" }}>
                <div style={{ padding: 16, overflowX: "auto" }}>
                  {jsonResult ? <JSONViewer data={jsonResult} /> : rawStream ? <pre style={{ fontSize: 11, fontFamily: "monospace", color: "#cbd5e1", whiteSpace: "pre-wrap" }}>{rawStream}</pre> : <div style={{ fontSize: 12, color: "#475569", fontFamily: "monospace", fontStyle: "italic" }}>// Run analysis to see JSON output</div>}
                </div>
              </div>
            </div>
          )}

        </div>
      </div>
    </div>
  );
}
