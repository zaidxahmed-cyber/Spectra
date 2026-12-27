import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Loader2, AlertCircle, Copy, CheckCheck, ChevronDown, ArrowRight, CheckCircle2, XCircle, Clock } from 'lucide-react';
import { useScanContext } from '@/lib/ScanContext';
import { API_BASE_URL, MemoryImage, memoryAPI } from '@/lib/api';
import { CheckRecord, assessmentStyles, bandStyle, checksFor, findingColor, findingDetail, readEvents, riskText, sourceLabel } from '@/lib/pipeline';
import ModelSettings from '@/components/ModelSettings';

// ─────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────
interface Agent1Result {
  case_summary?: string;
  preliminary_assessment?: string;
  risk_score?: number;
  observed_facts?: string[];
  suspicious_indicators?: { indicator: string; evidence: string; why_it_matters: string; confidence: string }[];
  recommended_plugins?: string[];
  plugin_details?: { plugin: string; priority: number; why_run: string; expected_findings: string; hypothesis_tested: string }[];
  unknowns?: string[];
  [key: string]: any;
}

interface PluginExecEntry {
  name: string;
  chosen: boolean;
  status: 'pending' | 'running' | CheckRecord['status'];
  record?: CheckRecord;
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

function InfoList({ rows }: { rows: [string, string][] }) {
  return (
    <dl style={{ margin: 0, display: "grid", gridTemplateColumns: "74px minmax(0,1fr)", gap: "5px 8px", fontSize: 11 }}>
      {rows.map(([label, value]) => (
        <React.Fragment key={label}>
          <dt style={{ color: "#7c8ba1" }}>{label}</dt>
          <dd title={value} style={{ margin: 0, color: "#cbd5e1", fontFamily: "monospace", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{value}</dd>
        </React.Fragment>
      ))}
    </dl>
  );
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
  const { socket, processes, dumps, addTimeline, forensicsState, setForensicsState, setVerdictState } = useScanContext();
  const navigate = useNavigate();

  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [isRunningPlugins, setIsRunningPlugins] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);
  const [pluginExecLog, setPluginExecLog] = useState<PluginExecEntry[]>([]);
  const [pluginsDone, setPluginsDone] = useState(false);
  const [activeTab, setActiveTab] = useState<'report' | 'plugins' | 'json'>('report');
  const [imageNote, setImageNote] = useState('');
  const [step, setStep] = useState('');
  const [runAll, setRunAll] = useState(true);
  const [ram, setRam] = useState<{ tool: string; capturing: boolean; image: MemoryImage | null; progress: string }>(
    { tool: '', capturing: false, image: null, progress: '' });

  // State mapped from context
  const selectedPid = forensicsState.selectedPid;
  const jsonResult: Agent1Result | null = forensicsState.jsonResult;
  const setJsonResult = (v: any) => setForensicsState(s => ({ ...s, jsonResult: v }));
  const rawStream = forensicsState.rawStream;
  const setRawStream = (v: string) => setForensicsState(s => ({ ...s, rawStream: v }));

  useEffect(() => {
    memoryAPI.image().then(data => setRam(prev => ({ ...prev, ...data }))).catch((e) => setError(e.message));
  }, []);

  useEffect(() => {
    if (!socket) return;
    const onProgress = (data: { written: number; preparing?: boolean }) =>
      setRam(prev => ({ ...prev, capturing: true, progress: data.preparing ? 'Preparing the image' : `${fmtBytes(data.written)} written` }));
    const onComplete = (data: { image: MemoryImage }) => setRam(prev => ({ ...prev, capturing: false, progress: '', image: data.image }));
    const onFailed = (data: { error: string }) => {
      setRam(prev => ({ ...prev, capturing: false, progress: '' }));
      setError(`RAM capture failed. ${data.error}`);
    };
    socket.on('ram_progress', onProgress);
    socket.on('ram_complete', onComplete);
    socket.on('ram_failed', onFailed);
    return () => {
      socket.off('ram_progress', onProgress);
      socket.off('ram_complete', onComplete);
      socket.off('ram_failed', onFailed);
    };
  }, [socket]);

  const captureRam = async () => {
    setError('');
    setRam(prev => ({ ...prev, capturing: true, progress: 'Starting' }));
    try {
      await memoryAPI.captureRam();
    } catch (e: any) {
      setRam(prev => ({ ...prev, capturing: false, progress: '' }));
      setError(e.message);
    }
  };

  const selectProcess = (pid: number | null) => {
    setForensicsState({ selectedPid: pid, jsonResult: null, rawStream: '' });
    setPluginExecLog([]);
    setPluginsDone(false);
    setImageNote('');
    setError('');
  };

  // Dumped processes first, then by risk. Any process can be analysed.
  const choices = useMemo(() => {
    const dumped = new Set(dumps.map(d => d.pid));
    return processes
      .filter(p => !p.isSpectra)
      .map(p => ({ ...p, dumped: dumped.has(p.pid) }))
      .sort((a, b) => Number(b.dumped) - Number(a.dumped) || b.suspicionScore - a.suspicionScore || a.name.localeCompare(b.name));
  }, [processes, dumps]);

  const proc = processes.find(p => p.pid === selectedPid);
  const dump = dumps.find(d => d.pid === selectedPid);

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
    addTimeline('#c084fc', 'DFIR agent started', `${proc?.name || 'Process'} (PID ${selectedPid})`);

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
        if (event.type === 'status') setStep(event.text);
        if (event.type === 'result') outcome = event;
      });
      if (!outcome) throw new Error('Agent 1 stopped before it finished');

      const { agent1, case_id: caseId } = outcome;
      setImageNote(outcome.memory_image.usable
        ? 'The checks read the full memory image.'
        : outcome.dump.path
          ? 'Injection and hollowing read the memory of this process. The other checks read the running system.'
          : `No memory could be read, so injection and hollowing are only stand-ins. ${outcome.dump.error || ''}`);
      if (agent1.error) setError(`Agent 1 gave no readable report, so all six checks run. ${agent1.error}`);
      setJsonResult(agent1.report);
      setActiveTab('plugins');
      await runPlugins(caseId, agent1);
    } catch (err: any) {
      setError('Error: ' + err.message);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const runPlugins = async (caseId: string, agent1: { report: Agent1Result; checks_selected: string[]; checks_to_run: string[] }) => {
    setIsRunningPlugins(true);
    setPluginExecLog(checksFor(agent1.checks_to_run, runAll).map(name => ({ name, status: 'pending', chosen: agent1.checks_selected.includes(name) })));
    const update = (name: string, change: Partial<PluginExecEntry>) =>
      setPluginExecLog(prev => prev.map(e => (e.name === name ? { ...e, ...change } : e)));
    try {
      const response = await fetch(`${API_BASE_URL}/api/forensics/run-plugins/stream`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ case_id: caseId, all: runAll }),
      });
      await readEvents(response, (event) => {
        if (event.type === 'plugin-start') update(event.plugin, { status: 'running' });
        if (event.type === 'plugin-complete') {
          update(event.plugin, { status: event.record.status, record: event.record });
        }
      });
      setVerdictState(prev => ({
        ...prev,
        caseId,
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

  const secHdr: React.CSSProperties = { fontSize: 10, fontFamily: "monospace", color: "rgba(34,211,238,0.85)", textTransform: "uppercase", letterSpacing: "0.12em", marginBottom: 8, paddingBottom: 6, borderBottom: "1px solid rgba(6,182,212,0.1)", display: "flex", justifyContent: "space-between" };
  const selStyle: React.CSSProperties = { width: "100%", background: "rgba(4,12,28,0.85)", border: "1px solid rgba(6,182,212,0.2)", borderRadius: 6, color: "#e2f4ff", fontSize: 12, padding: "7px 28px 7px 10px", fontFamily: "'Rajdhani',sans-serif", outline: "none", cursor: "pointer", appearance: "none" };
  const cardS: React.CSSProperties = { background: "rgba(6,12,28,0.7)", border: "1px solid rgba(6,182,212,0.1)", borderRadius: 8, overflow: "hidden" };
  const cardHdr = (color = "rgba(6,182,212,0.65)"): React.CSSProperties => ({ background: "rgba(4,10,22,0.55)", padding: "8px 14px", borderBottom: "1px solid rgba(6,182,212,0.08)", fontSize: 10, fontFamily: "monospace", letterSpacing: "0.12em", textTransform: "uppercase", color });

  return (
    <div className="dash-content" style={{ flexDirection: "row", padding: 24, gap: 18, overflow: "hidden" }}>

      {/* ── Sidebar (process selector) ── */}
      <div className="pipeline-panel" style={{ flex: "0 0 340px", display: "flex", flexDirection: "column", padding: 0, overflow: "hidden" }}>

        {/* Sidebar header */}
        <div style={{ padding: "14px 18px", borderBottom: "1px solid rgba(6,182,212,0.1)", background: "rgba(4,12,28,0.5)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <h1 style={{ fontFamily: "'Orbitron', sans-serif", fontSize: 14, fontWeight: 700, color: "#e2f4ff", letterSpacing: "0.22em", margin: 0 }}>DFIR AGENT</h1>
            {(isAnalyzing || isRunningPlugins) && <span className="live-dot" />}
          </div>
          <p style={{ margin: "3px 0 0", fontSize: 10, color: "rgba(148,163,184,0.85)", fontFamily: "monospace", letterSpacing: "0.14em", textTransform: "uppercase" }}>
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
            <div style={secHdr}><span>Target Process</span><span style={{ color: "#8494a9", fontWeight: 400 }}>({processes.length})</span></div>
            <div style={{ position: "relative" }}>
              <select aria-label="Target process" disabled={isAnalyzing || isRunningPlugins} value={selectedPid ?? ''} onChange={e => selectProcess(e.target.value ? Number(e.target.value) : null)} style={selStyle}>
                <option value="">Select a process to investigate</option>
                {choices.map(p => <option key={p.pid} value={p.pid}>{p.name} (PID {p.pid}, risk {p.suspicionScore}{p.dumped ? ', dumped' : ''}{p.status === 'exited' ? ', ended' : ''})</option>)}
              </select>
              <ChevronDown size={11} style={{ position: "absolute", right: 10, top: "50%", transform: "translateY(-50%)", color: "#8494a9", pointerEvents: "none" }} />
            </div>
          </div>

          {proc && (
            <div>
              <div style={secHdr}>Process Information</div>
              <InfoList rows={[
                ['Name', proc.name],
                ['PID', String(proc.pid)],
                ['Parent', proc.ppid ? `${proc.parentName || 'ended'} (${proc.ppid})` : 'n/a'],
                ['Path', proc.path || 'n/a'],
                ['Command', proc.commandLine || 'n/a'],
                ['User', proc.owner || 'n/a'],
                ['Signature', proc.digitalSignature],
                ['Triage', `${proc.suspicionScore} / 100, ${bandStyle(proc.classification).label}`],
                ['Criteria', proc.triggeredCriteria.join(', ') || 'none'],
                ['Dump', dump ? `${fmtBytes(dump.size)}, ${dump.path}` : 'none'],
              ]} />
            </div>
          )}

          <div>
            <div style={secHdr}>RAM Image</div>
            <p style={{ margin: "0 0 8px", fontSize: 11, lineHeight: 1.5, color: ram.image ? "#34d399" : "#94a3b8" }}>
              {ram.capturing ? 'This takes some minutes. Keep SPECTRA open.' : ram.image
                ? `${fmtBytes(ram.image.size)}${ram.image.started_at ? `, captured ${new Date(ram.image.started_at).toLocaleString()}` : ''}`
                : ram.tool ? `Optional. Without it, SPECTRA reads the memory of the chosen process only. With it, Volatility reads all of RAM. Windows asks for permission. Tool: ${ram.tool}.` : 'No capture tool found in the tools folder.'}
            </p>
            <button disabled={!ram.tool || ram.capturing} onClick={captureRam}
              style={{ width: "100%", padding: "10px 14px", fontSize: 12, fontWeight: 700, letterSpacing: "0.1em", borderRadius: 10, fontFamily: "'Rajdhani',sans-serif", display: "flex", alignItems: "center", justifyContent: "center", gap: 8, border: "1px solid rgba(6,182,212,0.45)", background: "rgba(6,182,212,0.14)", color: ram.capturing ? "#fbbf24" : "#22d3ee", opacity: ram.tool ? 1 : 0.4, cursor: ram.tool && !ram.capturing ? "pointer" : "not-allowed" }}>
              {ram.capturing ? <><Loader2 size={14} className="animate-spin" /> {ram.progress || 'Capturing'}</> : ram.image ? 'Capture RAM again' : 'Capture RAM'}
            </button>
          </div>
        </div>

        <div style={{ flexShrink: 0, padding: 12, borderTop: "1px solid rgba(6,182,212,0.1)" }}>
          <label style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 10, fontSize: 11, color: "#cbd5e1", cursor: "pointer" }}>
            <input type="checkbox" checked={runAll} disabled={isAnalyzing || isRunningPlugins} onChange={e => setRunAll(e.target.checked)} />
            Run all six checks, not only the memory checks and Agent 1's picks
          </label>
          <Button onClick={runAnalysis} disabled={isAnalyzing || isRunningPlugins} className="w-full bg-[linear-gradient(135deg,#00cfff,#4c8fff)] hover:brightness-110 text-[#02111d] border border-cyan-400/30 shadow-[0_0_15px_rgba(0,207,255,0.2)] font-black uppercase tracking-[0.2em] text-xs h-12">
            {isAnalyzing ? <><Loader2 className="mr-2 h-4 w-4 animate-spin" /> {step || 'Analyzing...'}</> : isRunningPlugins ? <><Loader2 className="mr-2 h-4 w-4 animate-spin" /> Running Plugins...</> : <>Run Forensic Triage</>}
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
              <span style={{ fontSize: 10, fontFamily: "monospace", letterSpacing: "0.14em", color: isAnalyzing || isRunningPlugins ? "#fbbf24" : "#22d3ee" }}>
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
            <button key={tab.id} onClick={() => setActiveTab(tab.id as any)} style={{ fontSize: 10, fontFamily: "monospace", letterSpacing: "0.12em", textTransform: "uppercase", padding: "12px 20px", borderBottom: "2px solid", marginBottom: -1, transition: "all 0.2s", background: "transparent", cursor: "pointer", borderBottomColor: activeTab === tab.id ? "#22d3ee" : "transparent", color: activeTab === tab.id ? "#22d3ee" : "rgba(148,163,184,0.85)" }}>
              {tab.label}
            </button>
          ))}
          <div style={{ marginLeft: "auto", padding: "0 14px" }}>
            {(jsonResult || rawStream) && (
              <button onClick={copyJSON} style={{ display: "flex", gap: 6, alignItems: "center", padding: "4px 10px", background: "rgba(4,12,28,0.6)", border: "1px solid rgba(6,182,212,0.15)", borderRadius: 4, fontSize: 10, fontFamily: "monospace", letterSpacing: "0.1em", textTransform: "uppercase", color: "#94a3b8", cursor: "pointer" }}>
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
              <p style={{ color: "rgba(148,163,184,0.85)", fontSize: 12, fontFamily: "'Rajdhani',sans-serif", letterSpacing: "0.15em", textTransform: "uppercase" }}>Awaiting Evidence</p>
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
                  <div className={`text-sm font-bold tracking-widest uppercase font-mono mb-2 ${assessText}`}>{assessLabel} · {riskText(jsonResult.risk_score)}</div>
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
                        <div style={{ color: "#94a3b8", marginBottom: 2 }}><span style={{ color: "#8494a9" }}>Evidence: </span>{ind.evidence}</div>
                        <div style={{ color: "#94a3b8" }}><span style={{ color: "#8494a9" }}>Significance: </span>{ind.why_it_matters}</div>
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
                          <span style={{ fontFamily: "monospace", fontSize: 10, fontWeight: 700, padding: "2px 6px", borderRadius: 4, border: "1px solid", ...(p.priority===1?{background:"rgba(239,68,68,0.1)",borderColor:"rgba(239,68,68,0.4)",color:"#f87171"}:p.priority===2?{background:"rgba(245,158,11,0.1)",borderColor:"rgba(245,158,11,0.4)",color:"#fbbf24"}:{background:"rgba(59,130,246,0.1)",borderColor:"rgba(59,130,246,0.4)",color:"#60a5fa"}) }}>P{p.priority}</span>
                          <span style={{ fontFamily: "monospace", color: "#93c5fd", fontWeight: 600 }}>{p.plugin}</span>
                        </div>
                        <div style={{ color: "#94a3b8", marginBottom: 2 }}><span style={{ color: "#8494a9" }}>Why: </span>{p.why_run}</div>
                        <div style={{ color: "#94a3b8" }}><span style={{ color: "#8494a9" }}>Expects: </span>{p.expected_findings}</div>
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
                  <p style={{ fontSize: 12, fontFamily: "'Rajdhani',sans-serif", color: "rgba(148,163,184,0.85)", letterSpacing: "0.12em" }}>Plugins will run after Agent 1 completes</p>
                </div>
              ) : (
                <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
                  <div style={{ flexShrink: 0, marginBottom: 12, borderRadius: 8, border: "1px solid rgba(6,182,212,0.15)", background: "rgba(4,12,28,0.5)", padding: "10px 16px", fontSize: 10, fontFamily: "monospace", letterSpacing: "0.12em", textTransform: "uppercase", color: "#22d3ee", display: "flex", justifyContent: "space-between" }}>
                    <span style={{ whiteSpace: "nowrap" }}>Checks · {pluginExecLog.filter(p => p.record).length}/{pluginExecLog.length} finished</span>
                    <span style={{ color: "#94a3b8", textTransform: "none", letterSpacing: 0, textAlign: "right", marginLeft: 16 }}>{imageNote}</span>
                  </div>
                  <div style={{ flex: 1, display: "grid", gridTemplateColumns: "repeat(3,1fr)", gap: 12, overflowY: "auto" }}>
                    {[...Array(Math.max(6, pluginExecLog.length))].map((_, i) => {
                      const entry = pluginExecLog[i];
                      if (!entry) return (
                        <div key={`empty-${i}`} style={{ borderRadius: 8, border: "1px dashed rgba(6,182,212,0.12)", background: "rgba(4,12,28,0.3)", height: 300, display: "flex", alignItems: "center", justifyContent: "center" }}>
                          <span style={{ fontSize: 10, fontFamily: "monospace", color: "#8494a9", letterSpacing: "0.1em", textTransform: "uppercase" }}>Not chosen by Agent 1</span>
                        </div>
                      );
                      return (
                        <div key={i} style={{ display: "flex", flexDirection: "column", borderRadius: 8, border: "1px solid rgba(6,182,212,0.12)", background: "rgba(4,12,28,0.6)", height: 300, overflow: "hidden" }}>
                          <div style={{ flexShrink: 0, display: "flex", flexWrap: "wrap", alignItems: "center", gap: "2px 8px", borderBottom: "1px solid rgba(6,182,212,0.1)", background: "rgba(4,12,28,0.7)", padding: "8px 12px" }}>
                            {entry.status === 'pending' && <Clock size={11} style={{ color: "#8494a9" }} />}
                            {entry.status === 'running' && <Loader2 size={11} className="animate-spin" style={{ color: "#60a5fa" }} />}
                            {entry.status === 'ok' && <CheckCircle2 size={11} style={{ color: "#34d399" }} />}
                            {(entry.status === 'failed' || entry.status === 'not_run') && <XCircle size={11} style={{ color: "#f87171" }} />}
                            <span style={{ flex: "1 0 calc(100% - 19px)", width: 0, fontFamily: "monospace", fontSize: 10, textTransform: "uppercase", color: "#93c5fd", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={entry.name}>
                              {entry.record?.title || entry.name}
                            </span>
                            {entry.record && <span title={entry.record.command} style={{ fontSize: 10, fontFamily: "monospace", color: entry.record.proxy ? "#fbbf24" : entry.record.source === 'live_host' ? "#94a3b8" : "#34d399", whiteSpace: "nowrap" }}>{sourceLabel(entry.record)} · {entry.record.duration_s?.toFixed(1)}s</span>}
                            {entry.chosen && <span style={{ fontSize: 10, fontFamily: "monospace", color: "#c084fc", whiteSpace: "nowrap" }}>AGENT 1 PICK</span>}
                          </div>
                          <div style={{ flex: 1, background: "#020810", padding: 8, overflow: "hidden" }}>
                            <div style={{ height: "100%", overflowY: "auto" }}>
                              <div style={{ fontSize: 11, color: (entry.status === 'failed' || entry.status === 'not_run') ? "#f87171" : "#cbd5e1", lineHeight: 1.5 }}>
                                {entry.record ? (entry.record.error || entry.record.summary) : entry.status === 'running' ? 'Running' : 'Waiting'}
                              </div>
                              {entry.record?.fallback_reason && <div style={{ fontSize: 10, color: "#fbbf24", lineHeight: 1.5, marginTop: 4 }}>{entry.record.fallback_reason}</div>}
                              {!!entry.record?.findings?.length && (
                                <ul style={{ listStyle: "none", margin: "6px 0 0", padding: 0, fontSize: 10, fontFamily: "monospace", lineHeight: 1.45, wordBreak: "break-word", userSelect: "text" }}>
                                  {entry.record.findings.map((finding, n) => (
                                    <li key={n} style={{ marginBottom: 6, color: findingColor(finding.severity) }}>
                                      {finding.severity ? <>[{finding.severity}] {finding.reason}</> : JSON.stringify(finding)}
                                      {finding.severity && <div style={{ color: "#8494a9" }}>{findingDetail(finding)}</div>}
                                    </li>
                                  ))}
                                </ul>
                              )}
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
                  {jsonResult ? <JSONViewer data={jsonResult} /> : rawStream ? <pre style={{ fontSize: 11, fontFamily: "monospace", color: "#cbd5e1", whiteSpace: "pre-wrap" }}>{rawStream}</pre> : <div style={{ fontSize: 12, color: "#8494a9", fontFamily: "monospace", fontStyle: "italic" }}>// Run analysis to see JSON output</div>}
                </div>
              </div>
            </div>
          )}

        </div>
      </div>
    </div>
  );
}
