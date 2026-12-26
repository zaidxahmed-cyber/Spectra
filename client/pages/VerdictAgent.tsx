import React, { useState, useEffect } from 'react';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/textarea';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Loader2, AlertCircle, Copy, CheckCheck } from 'lucide-react';
import { useScanContext } from '@/lib/ScanContext';
import { API_BASE_URL, reportAPI } from '@/lib/api';
import { VerdictResult, labelStyles, readEvents, riskText } from '@/lib/pipeline';

// ─────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────
function sevStyles(sev?: string) {
  const up = (sev || '').toUpperCase();
  if (up === 'HIGH') return 'text-red-500 font-bold';
  if (up === 'MEDIUM') return 'text-amber-500 font-semibold';
  return 'text-emerald-500';
}

function iocBadgeColor(type?: string) {
  const up = (type || '').toUpperCase();
  switch (up) {
    case 'FILE': return 'bg-purple-900/20 border-purple-500/30 text-purple-400';
    case 'NETWORK': return 'bg-amber-900/20 border-amber-500/30 text-amber-500';
    case 'MEMORY': return 'bg-cyan-900/20 border-cyan-500/30 text-cyan-400';
    case 'REGISTRY': return 'bg-red-900/20 border-red-500/30 text-red-500';
    case 'PROCESS': return 'bg-emerald-900/20 border-emerald-500/30 text-emerald-500';
    case 'BEHAVIORAL': return 'bg-orange-900/20 border-orange-500/30 text-orange-400';
    default: return 'bg-slate-800/30 border-slate-500/30 text-slate-400';
  }
}

// ─────────────────────────────────────────────────────────────
// Raw JSON pretty-printer
// ─────────────────────────────────────────────────────────────
function JSONViewer({ rawStream }: { rawStream: string }) {
  const lines = rawStream.split('\n');
  const colorToken = (token: string, isKey: boolean): React.ReactNode => {
    if (isKey) return <span className="text-emerald-300">{token}</span>;
    const stripped = token.replace(/,$/, '').trim();
    const comma = token.endsWith(',') ? ',' : '';
    if (stripped === 'null' || stripped === 'true' || stripped === 'false')
      return <><span className="text-slate-400">{stripped}</span>{comma}</>;
    if (/^-?\d+(\.\d+)?$/.test(stripped))
      return <><span className="text-orange-400">{stripped}</span>{comma}</>;
    if (stripped.startsWith('"')) {
      const inner = stripped.slice(1, -1);
      const up = inner.toUpperCase();
      let cls = 'text-blue-300';
      if (['MALICIOUS', 'HIGH'].includes(up)) cls = 'text-red-400 font-semibold';
      else if (['SUSPICIOUS', 'MEDIUM'].includes(up)) cls = 'text-amber-400 font-semibold';
      else if (['BENIGN', 'LOW'].includes(up)) cls = 'text-emerald-400 font-semibold';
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
        if (kvMatch) {
          return <div key={i}>{indent}<span className="text-emerald-300">{kvMatch[1]}</span><span className="text-slate-500">: </span>{colorToken(kvMatch[2], false)}</div>;
        }
        if (body && !['{','}','[',']','},','],'].includes(body) && !body.startsWith('//')) {
          return <div key={i}>{indent}{colorToken(body, false)}</div>;
        }
        return <div key={i} className="text-slate-500">{line}</div>;
      })}
    </pre>
  );
}

// ─────────────────────────────────────────────────────────────
// Main Component
// ─────────────────────────────────────────────────────────────
export default function VerdictAgent() {
  const { verdictState, setVerdictState } = useScanContext();

  const [activeTab, setActiveTab] = useState<'overview'|'ioc'|'mitre'|'raw'>('overview');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);
  const [reportNote, setReportNote] = useState('');

  useEffect(() => {
    if (verdictState.autoRunSequence) {
      setVerdictState(s => ({ ...s, autoRunSequence: false }));
      runDetect();
    }
  }, [verdictState.autoRunSequence, setVerdictState]);

  const setField = (field: keyof typeof verdictState, value: any) => {
    setVerdictState(s => ({ ...s, [field]: value }));
  };

  const runDetect = async () => {
    setIsAnalyzing(true);
    setError('');
    setField('result', null);
    setField('rawStream', '');
    setReportNote('');
    setActiveTab('raw');
    try {
      const response = await fetch(`${API_BASE_URL}/api/forensics/verdict`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ case_id: verdictState.caseId }),
      });
      let text = '';
      let outcome: VerdictResult | null = null;
      await readEvents(response, (event) => {
        if (event.content) { text += event.content; setField('rawStream', text); }
        if (event.type === 'result') outcome = event;
      });
      if (!outcome) throw new Error('Agent 2 stopped before it finished');
      setField('result', outcome);
      setActiveTab('overview');
    } catch (err: any) {
      setError('Error: ' + err.message);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const exportReport = async () => {
    try {
      const { path } = await reportAPI.export(result!.case_id);
      setReportNote(`Report saved to ${path}`);
    } catch (e: any) {
      setReportNote(e.message);
    }
  };

  const clearOutput = () => {
    setReportNote('');
    setField('result', null); setField('rawStream', ''); setError('');
  };

  const copyJSON = () => {
    const text = result ? JSON.stringify(result, null, 2) : verdictState.rawStream;
    navigator.clipboard.writeText(text).then(() => {
      setCopied(true); setTimeout(() => setCopied(false), 1800);
    });
  };

  const editableInput = "!bg-[rgba(4,12,28,0.8)] !border-[rgba(6,182,212,0.18)] !text-slate-200 !text-xs focus:!border-cyan-500 focus:!ring-1 focus:!ring-cyan-500/40 !rounded-xl";
  const result = verdictState.result;
  const jsonResult = result ? result.verdict : null;
  const styles = labelStyles(result?.decision.raw_label);
  const seconds = (value?: number) => (value === undefined ? 'n/a' : `${value.toFixed(2)} s`);
  const hidden = result ? Object.values(result.redacted).reduce((sum, n) => sum + n, 0) : 0;

  const secHdr: React.CSSProperties = { fontSize: 10, fontFamily: "monospace", color: "rgba(34,211,238,0.85)", textTransform: "uppercase", letterSpacing: "0.12em", marginBottom: 8, paddingBottom: 6, borderBottom: "1px solid rgba(6,182,212,0.1)" };
  const cardS: React.CSSProperties = { background: "rgba(6,12,28,0.7)", border: "1px solid rgba(6,182,212,0.1)", borderRadius: 8, overflow: "hidden" };
  const cardHdr = (color = "rgba(6,182,212,0.65)"): React.CSSProperties => ({ background: "rgba(4,10,22,0.55)", padding: "8px 14px", borderBottom: "1px solid rgba(6,182,212,0.08)", fontSize: 10, fontFamily: "monospace", letterSpacing: "0.12em", textTransform: "uppercase", color, display: "flex", alignItems: "center", gap: 8 });

  return (
    <div className="dash-content" style={{ flexDirection: "row", padding: 24, gap: 18, overflow: "hidden" }}>

      {/* ── Sidebar (Agent 1 input) ── */}
      <div className="pipeline-panel" style={{ flex: "0 0 340px", display: "flex", flexDirection: "column", padding: 0, overflow: "hidden" }}>

        <div style={{ padding: "14px 18px", borderBottom: "1px solid rgba(6,182,212,0.1)", background: "rgba(4,12,28,0.5)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <h1 style={{ fontFamily: "'Orbitron', sans-serif", fontSize: 14, fontWeight: 700, color: "#e2f4ff", letterSpacing: "0.22em", margin: 0 }}>VERDICT ENGINE</h1>
            {isAnalyzing && <span className="live-dot" />}
          </div>
          <p style={{ margin: "3px 0 0", fontSize: 10, color: "rgba(148,163,184,0.85)", fontFamily: "monospace", letterSpacing: "0.14em", textTransform: "uppercase" }}>
            Agent 1 Input
          </p>
        </div>

        <div style={{ flex: 1, overflowY: "auto", padding: 16, display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={secHdr}>Agent 1 JSON Output</div>
          <Textarea readOnly value={verdictState.dfirReport} className={`${editableInput} font-mono text-[10px] text-emerald-100/70`} style={{ flex: 1, minHeight: 260, resize: "none", borderRadius: 10 }} placeholder='{ "preliminary_assessment": ... }' />
        </div>
        <div style={{ flexShrink: 0, padding: 12, borderTop: "1px solid rgba(6,182,212,0.1)" }}>
          <Button onClick={runDetect} disabled={isAnalyzing || !verdictState.caseId} className="w-full bg-[linear-gradient(135deg,#00cfff,#4c8fff)] hover:brightness-110 text-[#02111d] border border-cyan-400/30 shadow-[0_0_15px_rgba(0,207,255,0.2)] font-black uppercase tracking-[0.2em] text-xs h-12 rounded-xl">
            {isAnalyzing ? <><Loader2 className="mr-2 h-4 w-4 animate-spin text-[#02111d]" /> Detecting...</> : <>Run Verdict Analysis</>}
          </Button>
        </div>
      </div>

      {/* ── Main Results Panel ── */}
      <div className="pipeline-panel" style={{ flex: 1, display: "flex", flexDirection: "column", padding: 0, overflow: "hidden" }}>

        {/* Results header */}
        <div style={{ flexShrink: 0, padding: "12px 20px", borderBottom: "1px solid rgba(6,182,212,0.1)", background: "rgba(4,12,28,0.5)", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <span style={{ fontFamily: "'Orbitron',sans-serif", fontSize: 13, fontWeight: 700, color: "#22d3ee", letterSpacing: "0.22em" }}>VERDICT</span>
            <div style={{ display: "flex", alignItems: "center", gap: 8, border: `1px solid ${isAnalyzing ? "rgba(245,158,11,0.4)" : "rgba(6,182,212,0.2)"}`, background: isAnalyzing ? "rgba(245,158,11,0.06)" : "rgba(6,182,212,0.05)", padding: "4px 10px", borderRadius: 999 }}>
              <span style={{ width: 6, height: 6, borderRadius: "50%", display: "inline-block", background: isAnalyzing ? "#fbbf24" : "#22d3ee", boxShadow: `0 0 6px ${isAnalyzing ? "#fbbf24" : "#22d3ee"}` }} />
              <span style={{ fontSize: 10, fontFamily: "monospace", letterSpacing: "0.14em", color: isAnalyzing ? "#fbbf24" : "#22d3ee" }}>
                {isAnalyzing ? "ANALYZING" : "READY"}
              </span>
            </div>
            {result && <span className={`px-3 py-1 text-[10px] font-bold border rounded-full tracking-wide ${styles.bg} ${styles.border} ${styles.text}`} style={{ fontFamily: "'Rajdhani',sans-serif", letterSpacing: "0.14em" }}>{styles.label}</span>}
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            {result && <button onClick={exportReport} style={{ fontSize: 10, fontFamily: "'Rajdhani',sans-serif", fontWeight: 600, border: "1px solid rgba(6,182,212,0.2)", borderRadius: 8, padding: "5px 12px", color: "#22d3ee", background: "rgba(4,12,28,0.5)", cursor: "pointer", letterSpacing: "0.14em", textTransform: "uppercase" }}>Export report</button>}
            <button onClick={clearOutput} style={{ fontSize: 10, fontFamily: "'Rajdhani',sans-serif", fontWeight: 600, border: "1px solid rgba(6,182,212,0.2)", borderRadius: 8, padding: "5px 12px", color: "#94a3b8", background: "rgba(4,12,28,0.5)", cursor: "pointer", letterSpacing: "0.14em", textTransform: "uppercase" }}>Reset</button>
          </div>
        </div>

        {/* Tab bar */}
        <div style={{ flexShrink: 0, display: "flex", alignItems: "center", justifyContent: "space-between", borderBottom: "1px solid rgba(6,182,212,0.1)", background: "rgba(4,12,28,0.3)", padding: "0 16px" }}>
          <div style={{ display: "flex" }}>
            {[{ id: 'overview', label: 'Detection Report' }, { id: 'ioc', label: 'IOC Table' }, { id: 'mitre', label: 'MITRE ATT&CK' }, { id: 'raw', label: 'JSON Output' }].map(tab => (
              <button key={tab.id} onClick={() => setActiveTab(tab.id as any)} style={{ fontSize: 11, fontFamily: "'Orbitron',sans-serif", fontWeight: 600, letterSpacing: "0.18em", textTransform: "uppercase", padding: "12px 18px", borderBottom: "2px solid", marginBottom: -1, background: "transparent", cursor: "pointer", transition: "all 0.2s", borderBottomColor: activeTab === tab.id ? "#22d3ee" : "transparent", color: activeTab === tab.id ? "#22d3ee" : "rgba(148,163,184,0.85)" }}>
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        {reportNote && <div role="status" style={{ padding: "8px 20px", fontSize: 12, color: "#cbd5e1", borderBottom: "1px solid rgba(6,182,212,0.1)", wordBreak: "break-all" }}>{reportNote}</div>}

        {/* Content */}
        <div style={{ flex: 1, overflowY: "auto", padding: 20 }}>

          {!isAnalyzing && !jsonResult && !verdictState.rawStream && !error && (
            <div className="pipeline-idle">
              <svg viewBox="0 0 24 24" fill="none" stroke="rgba(6,182,212,0.25)" strokeWidth="1.2" width={52} height={52} style={{ marginBottom: 14 }}><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /></svg>
              <p style={{ fontSize: 12, fontFamily: "'Rajdhani',sans-serif", color: "rgba(148,163,184,0.85)", letterSpacing: "0.15em", textTransform: "uppercase" }}>Run the DFIR agent first</p>
            </div>
          )}

          {isAnalyzing && !verdictState.rawStream && (
            <div style={{ height: "100%", display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 20 }}>
              <div style={{ position: "relative", width: 56, height: 56 }}>
                <div style={{ position: "absolute", inset: 0, border: "2px solid transparent", borderTopColor: "#ff3c5a", borderRadius: "50%", animation: "spin 1s linear infinite" }} />
                <div style={{ position: "absolute", inset: 8, border: "2px solid transparent", borderTopColor: "#00cfff", borderRadius: "50%", animation: "spin 1.4s linear infinite reverse" }} />
                <div style={{ position: "absolute", inset: 16, border: "2px solid transparent", borderTopColor: "#f97316", borderRadius: "50%", animation: "spin 1.9s linear infinite" }} />
              </div>
              <p style={{ fontSize: 10, fontFamily: "monospace", color: "#22d3ee", letterSpacing: "0.15em", textTransform: "uppercase" }}>Waiting for the model...</p>
            </div>
          )}

          {error && !isAnalyzing && (
            <Alert variant="destructive" className="max-w-xl mb-4 bg-red-900/10 border-red-500/30 text-red-500 rounded"><AlertCircle className="h-4 w-4" /><AlertDescription className="text-xs font-mono">{error}</AlertDescription></Alert>
          )}

          {(jsonResult || verdictState.rawStream) && (
            <div style={{ maxWidth: 900 }}>

              {/* ── Overview ── */}
              {activeTab === 'overview' && jsonResult && (
                <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                  <div className={`p-4 rounded-lg border ${styles.bg} ${styles.border}`}>
                    <div className={`text-sm font-black tracking-widest uppercase font-mono mb-1 ${styles.text}`}>{styles.label}{jsonResult.confidence ? ` · ${jsonResult.confidence} confidence` : ''} · {riskText(result?.risk_score)}</div>
                    <p style={{ fontSize: 12, color: "#cbd5e1", lineHeight: 1.6 }}>{result?.error || jsonResult.verdict_summary || 'The model gave no summary.'}</p>
                  </div>

                  {result && (
                    <div style={cardS}>
                      <div style={cardHdr()}>How this verdict was made</div>
                      <div style={{ padding: "12px 16px", fontSize: 12, display: "grid", gridTemplateColumns: "1fr 1fr", gap: "4px 20px", color: "#cbd5e1" }}>
                        <div><span style={{ color: "#22d3ee" }}>Counts as: </span>{result.decision.lenient === 'NO_VERDICT' ? 'no verdict' : `${result.decision.lenient} (lenient rule), ${result.decision.strict} (strict rule)`}</div>
                        <div><span style={{ color: "#22d3ee" }}>Attack stage: </span>{result.attack_stage.stage}</div>
                        <div><span style={{ color: "#22d3ee" }}>Model: </span>{result.llm.model_returned || result.llm.model_requested} ({result.llm.provider})</div>
                        <div><span style={{ color: "#22d3ee" }}>Tokens, this agent: </span>{result.llm.prompt_tokens ?? 'n/a'} in, {result.llm.completion_tokens ?? 'n/a'} out{result.llm.cost_usd !== null ? `, $${result.llm.cost_usd.toFixed(5)}` : ''}</div>
                        <div><span style={{ color: "#22d3ee" }}>Pipeline time: </span>{seconds(result.latency.pipeline_s)}</div>
                        <div><span style={{ color: "#22d3ee" }}>Steps: </span>{Object.entries(result.latency.steps_s).map(([name, value]) => `${name} ${seconds(value)}`).join(', ')}</div>
                        <div><span style={{ color: "#22d3ee" }}>Hidden before sending: </span>{hidden} value(s)</div>
                        <div style={{ wordBreak: "break-all" }}><span style={{ color: "#22d3ee" }}>Saved to: </span>{result.saved_to}</div>
                      </div>
                      {result.instruction_like_text.length > 0 && (
                        <div style={{ padding: "0 16px 12px", fontSize: 12, color: "#fbbf24" }}>The evidence holds text that looks like instructions to the model. Check this verdict by hand.</div>
                      )}
                    </div>
                  )}

                  {jsonResult.analyst_narrative && (
                    <div style={cardS}>
                      <div style={cardHdr()}>▶ Analyst Narrative</div>
                      <div style={{ padding: "14px 16px", fontSize: 13, lineHeight: 1.7, color: "#cbd5e1" }}>{jsonResult.analyst_narrative}</div>
                    </div>
                  )}

                  {jsonResult.decision_factors && jsonResult.decision_factors.length > 0 && (
                    <div style={cardS}>
                      <div style={cardHdr("rgba(248,113,113,0.75)")}>Decision factors</div>
                      <div style={{ padding: "10px 14px", display: "flex", flexDirection: "column", gap: 8 }}>
                        {jsonResult.decision_factors.map((r: any, i: number) => (
                          <div key={i} style={{ background: "rgba(4,12,28,0.5)", border: "1px solid rgba(6,182,212,0.08)", borderLeft: `3px solid ${r.severity==='HIGH'?'#ef4444':r.severity==='MEDIUM'?'#f59e0b':'#10b981'}`, borderRadius: "0 6px 6px 0", padding: 10 }}>
                            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 4 }}>
                              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                                <span style={{ fontWeight: 600, fontSize: 13, color: "#e2e8f0" }}>{r.factor}</span>
                                <span style={{ fontSize: 10, fontWeight: 700, fontFamily: "monospace", padding: "2px 5px", borderRadius: 3, border: "1px solid", textTransform: "uppercase", ...(r.severity==='HIGH'?{background:"rgba(239,68,68,0.1)",borderColor:"#ef4444",color:"#f87171"}:r.severity==='MEDIUM'?{background:"rgba(245,158,11,0.1)",borderColor:"#f59e0b",color:"#fbbf24"}:{background:"rgba(16,185,129,0.1)",borderColor:"#10b981",color:"#34d399"}) }}>{r.severity}</span>
                              </div>
                              <div style={{ fontSize: 10, fontFamily: "monospace", color: "#8494a9", background: "rgba(4,12,28,0.6)", padding: "2px 6px", borderRadius: 3, border: "1px solid rgba(6,182,212,0.08)", flexShrink: 0 }}>[{r.evidence_type}] {r.supporting_check}</div>
                            </div>
                            <div style={{ fontSize: 12, color: "#94a3b8" }}>{r.detail}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {jsonResult.recommended_next_steps && (
                    <div style={cardS}>
                      <div style={cardHdr("rgba(251,146,60,0.75)")}>→ Recommended Next Steps</div>
                      <div style={{ padding: "14px 16px", display: "flex", flexDirection: "column", gap: 6 }}>
                        {jsonResult.recommended_next_steps.map((s: string, i: number) => <div key={i} style={{ display: "flex", gap: 10, fontSize: 12, color: "#cbd5e1" }}><span style={{ fontFamily: "monospace", color: "#f97316", flexShrink: 0 }}>{String(i+1).padStart(2,'0')}.</span><span>{s}</span></div>)}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* ── IOC Table ── */}
              {activeTab === 'ioc' && jsonResult && (
                <div style={cardS}>
                  <div style={cardHdr("rgba(148,163,184,0.85)")}>{(jsonResult.iocs || []).length} IOC(s) identified</div>
                  <div style={{ overflowX: "auto" }}>
                    <table style={{ width: "100%", borderCollapse: "collapse", minWidth: 600 }}>
                      <thead>
                        <tr style={{ background: "rgba(4,12,28,0.6)", borderBottom: "1px solid rgba(6,182,212,0.08)" }}>
                          {['Type','Indicator Value','Description','Check','Sev','Conf'].map(h => <th key={h} style={{ padding: "10px 14px", textAlign: "left", fontSize: 10, fontFamily: "monospace", textTransform: "uppercase", letterSpacing: "0.12em", color: "rgba(6,182,212,0.6)", fontWeight: 600 }}>{h}</th>)}
                        </tr>
                      </thead>
                      <tbody>
                        {(jsonResult.iocs || []).map((ioc: any, i: number) => (
                          <tr key={i} style={{ borderBottom: "1px solid rgba(6,182,212,0.06)" }}>
                            <td style={{ padding: "10px 14px" }}><span className={`px-1.5 py-0.5 border rounded-sm text-[9px] uppercase font-bold font-mono ${iocBadgeColor(ioc.type)}`}>{ioc.type}</span></td>
                            <td style={{ padding: "10px 14px", fontFamily: "monospace", fontSize: 11, color: "#bfdbfe", maxWidth: 200, wordBreak: "break-all" }}>{ioc.indicator}</td>
                            <td style={{ padding: "10px 14px", fontSize: 11, color: "#94a3b8", maxWidth: 220 }}>{ioc.description}</td>
                            <td style={{ padding: "10px 14px" }}><span style={{ fontFamily: "monospace", fontSize: 10, color: "#8494a9", background: "rgba(4,12,28,0.6)", border: "1px solid rgba(6,182,212,0.08)", padding: "2px 5px", borderRadius: 3 }}>{ioc.supporting_check}</span></td>
                            <td style={{ padding: "10px 14px" }}><span className={sevStyles(ioc.severity)}>{ioc.severity}</span></td>
                            <td style={{ padding: "10px 14px", fontSize: 11, color: "#8494a9" }}>{ioc.confidence}</td>
                          </tr>
                        ))}
                        {(!jsonResult.iocs || jsonResult.iocs.length === 0) && <tr><td colSpan={6} style={{ padding: 32, textAlign: "center", fontSize: 12, color: "#8494a9", fontStyle: "italic" }}>No explicit IOCs discovered.</td></tr>}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* ── MITRE Table ── */}
              {activeTab === 'mitre' && jsonResult && (
                <div style={cardS}>
                  <div style={{ overflowX: "auto" }}>
                    <table style={{ width: "100%", borderCollapse: "collapse", minWidth: 600 }}>
                      <thead>
                        <tr style={{ background: "rgba(4,12,28,0.6)", borderBottom: "1px solid rgba(6,182,212,0.08)" }}>
                          {['ATT&CK Technique','Tactic Group','Evidence Mapping','Conf'].map(h => <th key={h} style={{ padding: "10px 14px", textAlign: "left", fontSize: 10, fontFamily: "monospace", textTransform: "uppercase", letterSpacing: "0.12em", color: "rgba(167,139,250,0.7)", fontWeight: 600 }}>{h}</th>)}
                        </tr>
                      </thead>
                      <tbody>
                        {(jsonResult.mitre_mapping || []).map((m: any, i: number) => (
                          <tr key={i} style={{ borderBottom: "1px solid rgba(6,182,212,0.06)", background: i%2===0?"rgba(4,12,28,0.3)":"transparent" }}>
                            <td style={{ padding: "10px 14px", width: 180 }}>
                              <div style={{ color: "#a78bfa", fontWeight: 700, fontFamily: "monospace", fontSize: 12 }}>{m.technique_id}</div>
                              <div style={{ color: "#e2e8f0", fontWeight: 600, fontSize: 12, marginTop: 2 }}>{m.technique_name}</div>
                            </td>
                            <td style={{ padding: "10px 14px" }}><span style={{ padding: "2px 8px", border: "1px solid rgba(167,139,250,0.3)", background: "rgba(139,92,246,0.1)", color: "#a78bfa", borderRadius: 3, fontSize: 10, fontFamily: "monospace", textTransform: "uppercase" }}>{m.tactic}</span></td>
                            <td style={{ padding: "10px 14px" }}>
                              <div style={{ fontSize: 12, color: "#cbd5e1" }}>{m.evidence}</div>
                            </td>
                            <td style={{ padding: "10px 14px" }}><span style={{ fontSize: 10, fontWeight: 700, padding: "2px 6px", borderRadius: 3, border: "1px solid", ...(m.confidence==='HIGH'?{background:"rgba(239,68,68,0.1)",borderColor:"rgba(239,68,68,0.4)",color:"#f87171"}:m.confidence==='MEDIUM'?{background:"rgba(245,158,11,0.1)",borderColor:"rgba(245,158,11,0.4)",color:"#fbbf24"}:{background:"rgba(16,185,129,0.1)",borderColor:"rgba(16,185,129,0.4)",color:"#34d399"}) }}>{m.confidence}</span></td>
                          </tr>
                        ))}
                        {(!jsonResult.mitre_mapping || jsonResult.mitre_mapping.length === 0) && <tr><td colSpan={4} style={{ padding: 32, textAlign: "center", fontSize: 12, color: "#8494a9", fontStyle: "italic" }}>No defined techniques mapped out.</td></tr>}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* ── Raw JSON ── */}
              {activeTab === 'raw' && (
                <div style={{ background: "rgba(4,12,28,0.8)", border: "1px solid rgba(6,182,212,0.1)", borderRadius: 8, overflow: "hidden" }}>
                  <div style={{ background: "rgba(4,12,28,0.6)", borderBottom: "1px solid rgba(6,182,212,0.08)", padding: "8px 14px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span style={{ fontSize: 10, fontFamily: "monospace", color: "#22d3ee", letterSpacing: "0.12em", textTransform: "uppercase" }}>JSON</span>
                    <button onClick={copyJSON} style={{ display: "flex", gap: 6, alignItems: "center", padding: "4px 10px", background: "rgba(4,12,28,0.8)", border: "1px solid rgba(6,182,212,0.15)", borderRadius: 4, fontSize: 10, fontFamily: "monospace", letterSpacing: "0.1em", textTransform: "uppercase", color: "#94a3b8", cursor: "pointer" }}>
                      {copied ? <CheckCheck size={11} /> : <Copy size={11} />} {copied ? 'COPIED' : 'COPY JSON'}
                    </button>
                  </div>
                  <div style={{ padding: 16, overflowX: "auto" }}>
                    {jsonResult ? <JSONViewer rawStream={JSON.stringify(result, null, 2)} /> : <JSONViewer rawStream={verdictState.rawStream} />}
                    {isAnalyzing && <span style={{ display: "inline-block", width: 6, height: 14, background: "#3b82f6", marginLeft: 4, verticalAlign: "text-bottom", animation: "pulseDot 1s infinite" }} />}
                  </div>
                </div>
              )}

            </div>
          )}
        </div>
      </div>
    </div>
  );
}
