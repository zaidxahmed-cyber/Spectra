import React, { useState, useEffect } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Eye, EyeOff, Loader2, AlertCircle, Copy, CheckCheck, ShieldAlert } from 'lucide-react';
import { useScanContext } from '@/lib/ScanContext';
import { secretsAPI } from '@/lib/api';

// Define the final parsed JSON schema type
interface VerdictJSON {
  verdict?: string;
  confidence?: string;
  is_fileless?: boolean;
  verdict_summary?: string;
  fileless_reasoning?: { reason: string; detail: string; evidence_type: string; supporting_plugin: string; severity: string }[];
  non_fileless_indicators?: { observation: string; implication: string }[];
  iocs?: { type: string; indicator: string; description: string; from_plugin: string; severity: string; confidence: string; evidence_basis: string }[];
  artifacts?: { category: string; artifact: string; description: string; from_plugin: string; investigative_priority: string }[];
  mitre_mapping?: { technique_id: string; technique_name: string; tactic: string; tactic_id: string; evidence: string; confidence: string; fileless_relevance: string }[];
  process_tree_analysis?: { anomalous_chain: boolean; chain_description: string; expected_parent: string; actual_parent: string };
  memory_analysis_summary?: { rwx_regions_found: boolean; injected_code_found: boolean; non_file_backed_exec_found: boolean; hollowing_detected: boolean; reflective_loading_detected: boolean; amsi_bypass_suspected: boolean; notes: string };
  recommended_next_steps?: string[];
  data_gaps?: string[];
  analyst_narrative?: string;
  [key: string]: any;
}

function normalizeVerdictShape(raw: VerdictJSON): VerdictJSON {
  const normalized = { ...raw };

  if (!normalized.verdict_summary && (raw as any).verdict_reason) {
    normalized.verdict_summary = (raw as any).verdict_reason;
  }

  if (!normalized.fileless_reasoning && Array.isArray((raw as any).decision_factors)) {
    normalized.fileless_reasoning = (raw as any).decision_factors.map((factor: any) => ({
      reason: factor.factor || "Decision factor",
      detail: factor.detail || "",
      evidence_type: "INFERENCE",
      supporting_plugin: factor.supporting_plugin || "Context correlation",
      severity: factor.weight || "MEDIUM",
    }));
  }

  if (!normalized.recommended_next_steps && Array.isArray((raw as any).recommended_actions)) {
    normalized.recommended_next_steps = (raw as any).recommended_actions;
  }

  if (!normalized.analyst_narrative && (raw as any).summary_narrative) {
    normalized.analyst_narrative = (raw as any).summary_narrative;
  }

  if (!normalized.data_gaps && Array.isArray((raw as any).unknowns)) {
    normalized.data_gaps = (raw as any).unknowns;
  }

  if (!normalized.memory_analysis_summary) {
    const reasoning = normalized.fileless_reasoning || [];
    const text = JSON.stringify(reasoning).toLowerCase();
    normalized.memory_analysis_summary = {
      rwx_regions_found: text.includes("rwx"),
      injected_code_found: text.includes("inject"),
      non_file_backed_exec_found: text.includes("reflect") || text.includes("non-file"),
      hollowing_detected: text.includes("hollow"),
      reflective_loading_detected: text.includes("reflect"),
      amsi_bypass_suspected: text.includes("amsi"),
      notes: normalized.verdict_summary || "Derived from the final verdict narrative and supporting factors.",
    };
  }

  return normalized;
}

// ─────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────
function threatStyles(v?: string) {
  if (!v) return { label: '— PENDING', bg: 'bg-slate-800/20', border: 'border-slate-500/50', text: 'text-slate-400', color: '#94a3b8' };
  const up = v.toUpperCase();
  if (up === 'MALICIOUS' || up.includes('MALICIOUS') || up.includes('FILELESS') || up.includes('SUSPECTED') || up.includes('SUSPICIOUS')) {
    return { label: '⚠ FILELESS MALWARE', bg: 'bg-red-900/10', border: 'border-red-600/50', text: 'text-red-500', color: '#f87171' };
  }
  if (up === 'BENIGN' || up.includes('BENIGN') || up.includes('CLEAN') || up.includes('CONVENTIONAL')) {
    return { label: '✓ BENIGN', bg: 'bg-emerald-900/10', border: 'border-emerald-500/50', text: 'text-emerald-500', color: '#34d399' };
  }
  // Anything else (INCONCLUSIVE, UNKNOWN) → conservative forensic policy: Malicious
  return { label: '⚠ MALICIOUS', bg: 'bg-red-900/10', border: 'border-red-600/50', text: 'text-red-500', color: '#f87171' };
}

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

function Flag({ active, label }: { active?: boolean, label: string }) {
  if (active) return <span className="text-red-400 font-mono text-[10px] bg-red-900/10 border border-red-900/30 px-2 py-0.5 rounded mr-1 mb-1 inline-block">⚠ {label}</span>;
  return <span className="text-slate-500 font-mono text-[10px] bg-slate-800/20 border border-slate-800/50 px-2 py-0.5 rounded mr-1 mb-1 inline-block">✓ {label}</span>;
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
      if (['FILELESS_CONFIRMED', 'HIGH', 'FACT'].includes(up)) cls = 'text-red-400 font-semibold';
      else if (['FILELESS_SUSPECTED', 'MEDIUM'].includes(up)) cls = 'text-amber-400 font-semibold';
      else if (['CLEAN', 'LOW'].includes(up)) cls = 'text-emerald-400 font-semibold';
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

const SYSTEM_PROMPT = `You are a Senior DFIR Memory Forensics Analyst and Windows malware specialist.

You receive:
1. Process context from the DFIR Agent (preliminary assessment, suspicious indicators, process details)
2. Raw Volatility 3 plugin outputs (malfind, vadinfo, pslist, cmdline, netscan, ldrmodules etc.)
3. Argus Feature Extraction Findings (Detection features, entropy, code injection signatures, etc.)
4. Supporting analyst notes including dump characteristics and network connection data

══════════════════════════════════════════════
CRITICAL VERDICT REQUIREMENT
══════════════════════════════════════════════
Your verdict MUST be EXACTLY one of:
  "Benign"    — no credible evidence of malicious activity
  "Malicious" — credible evidence of malicious activity found

DO NOT use any other verdict string.
NEVER use: FILELESS_CONFIRMED, FILELESS_SUSPECTED, INCONCLUSIVE, CLEAN,
LIKELY_CONVENTIONAL, UNKNOWN, SUSPICIOUS, or anything other than exactly
"Benign" or "Malicious".

══════════════════════════════════════════════
DECISION LOGIC
══════════════════════════════════════════════
Mark "Malicious" if ANY of these appear with HIGH or MEDIUM confidence:
• MZ/PE header in private VAD (code injection)
• RWX regions with no mapped file (shellcode)
• Process hollowing mismatch
• Reflective DLL loading in memory
• AMSI/ETW patching
• LOLBin abuse (powershell -enc, mshta, wscript spawning payloads)
• Anomalous parent-child chain for a system process
• Active C2 or exfiltration connections
• YARA match against known malware

Mark "Benign" only if:
• No injection, hollowing, or shellcode indicators present
• Process path matches legitimate locations (system32, program files)
• Normal parent-child relationship
• No suspicious network connections
• Plugin outputs show no malicious artefacts

When evidence is ambiguous: weigh indicators.
Multiple suspicious signals → "Malicious". No strong evidence → "Benign".

══════════════════════════════════════════════
RULES
══════════════════════════════════════════════
1. Base conclusions ONLY on provided evidence. Never fabricate.
2. Label every claim: [FACT] (from plugin output), [INFERENCE] (logical deduction), [UNKNOWN].
3. "verdict" MUST be exactly "Benign" or "Malicious" — no exceptions.
4. Return ONLY valid JSON. No markdown. No prose outside JSON.

══════════════════════════════════════════════
REQUIRED JSON SCHEMA
══════════════════════════════════════════════
{
  "verdict": "Benign | Malicious",
  "confidence": "HIGH | MEDIUM | LOW",
  "is_fileless": true | false,
  "verdict_summary": "2-4 sentence explanation",
  "fileless_reasoning": [
    {
      "reason": "string",
      "detail": "string",
      "evidence_type": "FACT | INFERENCE | UNKNOWN",
      "supporting_plugin": "windows.malfind",
      "severity": "HIGH | MEDIUM | LOW"
    }
  ],
  "non_fileless_indicators": [ { "observation": "string", "implication": "string" } ],
  "iocs": [
    {
      "type": "MEMORY | NETWORK | PROCESS | FILE | REGISTRY | BEHAVIORAL",
      "indicator": "string",
      "description": "string",
      "from_plugin": "string",
      "severity": "HIGH | MEDIUM | LOW",
      "confidence": "HIGH | MEDIUM | LOW",
      "evidence_basis": "FACT | INFERENCE"
    }
  ],
  "artifacts": [
    {
      "category": "Memory | Process | Network | File | Registry",
      "artifact": "string",
      "description": "string",
      "from_plugin": "string",
      "investigative_priority": "HIGH | MEDIUM | LOW"
    }
  ],
  "mitre_mapping": [
    {
      "technique_id": "T1055",
      "technique_name": "string",
      "tactic": "string",
      "tactic_id": "TA0002",
      "evidence": "string",
      "confidence": "HIGH | MEDIUM | LOW",
      "fileless_relevance": "string"
    }
  ],
  "process_tree_analysis": {
    "anomalous_chain": true,
    "chain_description": "string",
    "expected_parent": "string",
    "actual_parent": "string"
  },
  "memory_analysis_summary": {
    "rwx_regions_found": false,
    "injected_code_found": false,
    "non_file_backed_exec_found": false,
    "hollowing_detected": false,
    "reflective_loading_detected": false,
    "amsi_bypass_suspected": false,
    "notes": "string"
  },
  "recommended_next_steps": ["string"],
  "data_gaps": ["string"],
  "analyst_narrative": "3-5 sentence narrative"
}`;

// ─────────────────────────────────────────────────────────────
// Main Component
// ─────────────────────────────────────────────────────────────
export default function VerdictAgent() {
  const { verdictState, setVerdictState } = useScanContext();

  const [apiKey, setApiKey] = useState('');
  const [hasSavedKey, setHasSavedKey] = useState(true);
  const [showApiKey, setShowApiKey] = useState(false);
  const [activeTab, setActiveTab] = useState<'overview'|'ioc'|'mitre'|'raw'>('overview');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);

  // Auto-run logic
  useEffect(() => {
    secretsAPI.anthropicStatus().then((resp) => setHasSavedKey(Boolean(resp?.saved))).catch(() => undefined);
  }, []);

  useEffect(() => {
    if (verdictState.autoRunSequence) {
      setVerdictState(s => ({ ...s, autoRunSequence: false }));
      runDetect();
    }
  }, [verdictState.autoRunSequence, setVerdictState]);

  const setField = (field: keyof typeof verdictState, value: any) => {
    setVerdictState(s => ({ ...s, [field]: value }));
  };

  const getPluginOut = (name: string) => verdictState.pluginResults?.[name]?.output || '';

  const runDetect = async () => {

    
    setIsAnalyzing(true);
    setError('');
    setField('jsonResult', null);
    setField('rawStream', '');
    setActiveTab('raw'); // Stream output to raw view

    try {
      if (apiKey.trim()) {
        await secretsAPI.saveAnthropicKey(apiKey.trim());
        setHasSavedKey(true);
      }
      const response = await fetch(`${window.location.origin}/api/forensics/verdict`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          apiKey: apiKey.trim() || undefined,
          procInfo: verdictState.procInfo,
          parentProc: verdictState.parentProc,
          exePath: verdictState.exePath,
          cmdLine: verdictState.cmdLine,
          dfirReport: verdictState.dfirReport, // Agent 1 JSON
          // Send all plugin outputs
          pluginResults: verdictState.pluginResults,
          extraNotes: verdictState.extraNotes,
          customSystemPrompt: SYSTEM_PROMPT
        })
      });

      if (!response.ok) {
        const errData = await response.json().catch(() => ({}));
        throw new Error(errData?.error || `HTTP ${response.status}: ${response.statusText}`);
      }

      const reader = response.body?.getReader();
      if (!reader) throw new Error('No response body');
      const decoder = new TextDecoder();
      let fullText = '';
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() || '';
        for (const line of lines) {
          if (line.startsWith('data: ')) {
            const data = line.slice(6).trim();
            if (data === '[DONE]') continue;
            try {
              const parsed = JSON.parse(data);
              if (parsed.content) { fullText += parsed.content; setField('rawStream', fullText); }
              if (parsed.error) throw new Error(parsed.error);
            } catch (e) {
              if (e instanceof Error && e.message !== 'Unexpected end of JSON input') throw e;
            }
          }
        }
      }

      let clean = fullText.trim().replace(/^```json?\s*/i, '').replace(/\s*```$/i, '').trim();
      try {
        let obj: VerdictJSON = normalizeVerdictShape(JSON.parse(clean));
        // ── Hard binary verdict enforcement ──
        const rawV = String(obj.verdict || '').toUpperCase();
        const maliciousKw = ['MALICIOUS', 'FILELESS_CONFIRMED', 'FILELESS_SUSPECTED', 'SUSPICIOUS'];
        const benignKw = ['BENIGN', 'CLEAN', 'CONVENTIONAL'];
        if (maliciousKw.some(k => rawV.includes(k))) {
          obj.verdict = 'Malicious';
        } else if (benignKw.some(k => rawV.includes(k))) {
          obj.verdict = 'Benign';
        } else {
          const indicators = [...(obj.fileless_reasoning || [])] as any[];
          const highConf = indicators.filter((i: any) =>
            String(i?.severity || i?.confidence || '').toUpperCase() === 'HIGH');
          obj.verdict = (highConf.length > 0 || indicators.length >= 2) ? 'Malicious' : 'Benign';
        }
        setField('jsonResult', obj);
        setActiveTab('overview');
      } catch (e) {
        throw new Error("Agent returned non-JSON response. Check Raw Report tab for details.");
      }
    } catch (err: any) {
      setError('Error: ' + err.message);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const clearOutput = () => {
    setField('jsonResult', null); setField('rawStream', ''); setError('');
  };

  const copyJSON = () => {
    const text = verdictState.jsonResult ? JSON.stringify(verdictState.jsonResult, null, 2) : verdictState.rawStream;
    navigator.clipboard.writeText(text).then(() => {
      setCopied(true); setTimeout(() => setCopied(false), 1800);
    });
  };

  const editableInput = "!bg-[rgba(4,12,28,0.8)] !border-[rgba(6,182,212,0.18)] !text-slate-200 !text-xs focus:!border-cyan-500 focus:!ring-1 focus:!ring-cyan-500/40 !rounded-xl";
  const jsonResult: VerdictJSON | null = verdictState.jsonResult;

  const secHdr: React.CSSProperties = { fontSize: 9, fontFamily: "monospace", color: "rgba(6,182,212,0.55)", textTransform: "uppercase", letterSpacing: "0.12em", marginBottom: 8, paddingBottom: 6, borderBottom: "1px solid rgba(6,182,212,0.1)" };
  const cardS: React.CSSProperties = { background: "rgba(6,12,28,0.7)", border: "1px solid rgba(6,182,212,0.1)", borderRadius: 8, overflow: "hidden" };
  const cardHdr = (color = "rgba(6,182,212,0.65)"): React.CSSProperties => ({ background: "rgba(4,10,22,0.55)", padding: "8px 14px", borderBottom: "1px solid rgba(6,182,212,0.08)", fontSize: 10, fontFamily: "monospace", letterSpacing: "0.12em", textTransform: "uppercase", color, display: "flex", alignItems: "center", gap: 8 });

  return (
    <div className="dash-content" style={{ flexDirection: "row", padding: 24, gap: 18, overflow: "hidden" }}>

      {/* ── Sidebar (Agent 1 input) ── */}
      <div className="pipeline-panel" style={{ width: 320, flexShrink: 0, display: "flex", flexDirection: "column", padding: 0, overflow: "hidden" }}>

        <div style={{ padding: "14px 18px", borderBottom: "1px solid rgba(6,182,212,0.1)", background: "rgba(4,12,28,0.5)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <h1 style={{ fontFamily: "'Orbitron', sans-serif", fontSize: 14, fontWeight: 700, color: "#e2f4ff", letterSpacing: "0.22em", margin: 0 }}>VERDICT ENGINE</h1>
            {isAnalyzing && <span className="live-dot" />}
          </div>
          <p style={{ margin: "3px 0 0", fontSize: 9, color: "rgba(148,163,184,0.5)", fontFamily: "monospace", letterSpacing: "0.14em", textTransform: "uppercase" }}>
            Agent 1 Input
          </p>
        </div>

        <div style={{ flex: 1, overflowY: "auto", padding: 16, display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={secHdr}>Agent 1 JSON Output</div>
          <Textarea value={verdictState.dfirReport} onChange={e => setField('dfirReport', e.target.value)} className={`${editableInput} font-mono text-[10px] text-emerald-100/70`} style={{ flex: 1, minHeight: 260, resize: "none", borderRadius: 10 }} placeholder='{ "preliminary_assessment": ... }' />
        </div>
        <div style={{ flexShrink: 0, padding: 12, borderTop: "1px solid rgba(6,182,212,0.1)" }}>
          <Button onClick={runDetect} disabled={isAnalyzing} className="w-full bg-[linear-gradient(135deg,#00cfff,#4c8fff)] hover:brightness-110 text-[#02111d] border border-cyan-400/30 shadow-[0_0_15px_rgba(0,207,255,0.2)] font-black uppercase tracking-[0.2em] text-xs h-12 rounded-xl">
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
              <span style={{ fontSize: 9, fontFamily: "monospace", letterSpacing: "0.14em", color: isAnalyzing ? "#fbbf24" : "#22d3ee" }}>
                {isAnalyzing ? "ANALYZING" : "READY"}
              </span>
            </div>
            {jsonResult && <span className={`px-3 py-1 text-[10px] font-bold border rounded-full tracking-wide ${threatStyles(jsonResult.verdict).bg} ${threatStyles(jsonResult.verdict).border} ${threatStyles(jsonResult.verdict).text}`} style={{ fontFamily: "'Rajdhani',sans-serif", letterSpacing: "0.14em" }}>{threatStyles(jsonResult.verdict).label}</span>}
          </div>
          <button onClick={clearOutput} style={{ fontSize: 10, fontFamily: "'Rajdhani',sans-serif", fontWeight: 600, border: "1px solid rgba(6,182,212,0.2)", borderRadius: 8, padding: "5px 12px", color: "#94a3b8", background: "rgba(4,12,28,0.5)", cursor: "pointer", letterSpacing: "0.14em", textTransform: "uppercase" }}>Reset</button>
        </div>

        {/* Tab bar */}
        <div style={{ flexShrink: 0, display: "flex", alignItems: "center", justifyContent: "space-between", borderBottom: "1px solid rgba(6,182,212,0.1)", background: "rgba(4,12,28,0.3)", padding: "0 16px" }}>
          <div style={{ display: "flex" }}>
            {[{ id: 'overview', label: 'Detection Report' }, { id: 'ioc', label: 'IOC Table' }, { id: 'mitre', label: 'MITRE ATT&CK' }, { id: 'raw', label: 'JSON Output' }].map(tab => (
              <button key={tab.id} onClick={() => setActiveTab(tab.id as any)} style={{ fontSize: 11, fontFamily: "'Orbitron',sans-serif", fontWeight: 600, letterSpacing: "0.18em", textTransform: "uppercase", padding: "12px 18px", borderBottom: "2px solid", marginBottom: -1, background: "transparent", cursor: "pointer", transition: "all 0.2s", borderBottomColor: activeTab === tab.id ? "#22d3ee" : "transparent", color: activeTab === tab.id ? "#22d3ee" : "rgba(148,163,184,0.45)" }}>
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        {/* Content */}
        <div style={{ flex: 1, overflowY: "auto", padding: 20 }}>

          {!isAnalyzing && !jsonResult && !verdictState.rawStream && !error && (
            <div className="pipeline-idle">
              <svg viewBox="0 0 24 24" fill="none" stroke="rgba(6,182,212,0.25)" strokeWidth="1.2" width={52} height={52} style={{ marginBottom: 14 }}><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /></svg>
              <p style={{ fontSize: 12, fontFamily: "'Rajdhani',sans-serif", color: "rgba(148,163,184,0.35)", letterSpacing: "0.15em", textTransform: "uppercase" }}>Awaiting Plugin Outputs</p>
            </div>
          )}

          {isAnalyzing && !verdictState.rawStream && (
            <div style={{ height: "100%", display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 20 }}>
              <div style={{ position: "relative", width: 56, height: 56 }}>
                <div style={{ position: "absolute", inset: 0, border: "2px solid transparent", borderTopColor: "#ff3c5a", borderRadius: "50%", animation: "spin 1s linear infinite" }} />
                <div style={{ position: "absolute", inset: 8, border: "2px solid transparent", borderTopColor: "#00cfff", borderRadius: "50%", animation: "spin 1.4s linear infinite reverse" }} />
                <div style={{ position: "absolute", inset: 16, border: "2px solid transparent", borderTopColor: "#f97316", borderRadius: "50%", animation: "spin 1.9s linear infinite" }} />
              </div>
              <p style={{ fontSize: 10, fontFamily: "monospace", color: "#22d3ee", letterSpacing: "0.15em", textTransform: "uppercase" }}>Examining memory constraints...</p>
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
                  <div className={`p-4 rounded-lg border flex items-start gap-4 ${threatStyles(jsonResult.verdict).bg} ${threatStyles(jsonResult.verdict).border}`}>
                    <div style={{ fontSize: 26 }}>{threatStyles(jsonResult.verdict).label.includes('MALICIOUS') ? '⚠' : '✓'}</div>
                    <div style={{ flex: 1 }}>
                      <div className={`text-sm font-black tracking-widest uppercase font-mono mb-1 ${threatStyles(jsonResult.verdict).text}`}>{jsonResult.verdict?.replace(/_/g,' ') || 'UNKNOWN'} — {jsonResult.confidence || 'LOW'} CONFIDENCE</div>
                      <p style={{ fontSize: 12, color: "#cbd5e1", lineHeight: 1.6 }}>{jsonResult.verdict_summary || 'No summary generated.'}</p>
                    </div>
                  </div>

                  {jsonResult.analyst_narrative && (
                    <div style={cardS}>
                      <div style={cardHdr()}>▶ Analyst Narrative</div>
                      <div style={{ padding: "14px 16px", fontSize: 13, lineHeight: 1.7, color: "#cbd5e1" }}>{jsonResult.analyst_narrative}</div>
                    </div>
                  )}

                  {jsonResult.memory_analysis_summary && (
                    <div style={cardS}>
                      <div style={cardHdr("rgba(251,146,60,0.75)")}>M Memory Analysis Summary</div>
                      <div style={{ padding: "14px 16px" }}>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 10 }}>
                          <Flag active={jsonResult.memory_analysis_summary.rwx_regions_found} label="RWX Regions" />
                          <Flag active={jsonResult.memory_analysis_summary.injected_code_found} label="Code Injection" />
                          <Flag active={jsonResult.memory_analysis_summary.non_file_backed_exec_found} label="Non-File-Backed Exec" />
                          <Flag active={jsonResult.memory_analysis_summary.hollowing_detected} label="Process Hollow" />
                          <Flag active={jsonResult.memory_analysis_summary.reflective_loading_detected} label="Reflective Load" />
                          <Flag active={jsonResult.memory_analysis_summary.amsi_bypass_suspected} label="AMSI Bypass" />
                        </div>
                        <div style={{ fontSize: 12, color: "#94a3b8" }}>{jsonResult.memory_analysis_summary.notes}</div>
                      </div>
                    </div>
                  )}

                  {jsonResult.fileless_reasoning && jsonResult.fileless_reasoning.length > 0 && (
                    <div style={cardS}>
                      <div style={cardHdr("rgba(248,113,113,0.75)")}>! Fileless Reasoning</div>
                      <div style={{ padding: "10px 14px", display: "flex", flexDirection: "column", gap: 8 }}>
                        {jsonResult.fileless_reasoning.map((r, i) => (
                          <div key={i} style={{ background: "rgba(4,12,28,0.5)", border: "1px solid rgba(6,182,212,0.08)", borderLeft: `3px solid ${r.severity==='HIGH'?'#ef4444':r.severity==='MEDIUM'?'#f59e0b':'#10b981'}`, borderRadius: "0 6px 6px 0", padding: 10 }}>
                            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 4 }}>
                              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                                <span style={{ fontWeight: 600, fontSize: 13, color: "#e2e8f0" }}>{r.reason}</span>
                                <span style={{ fontSize: 8, fontWeight: 700, fontFamily: "monospace", padding: "2px 5px", borderRadius: 3, border: "1px solid", textTransform: "uppercase", ...(r.severity==='HIGH'?{background:"rgba(239,68,68,0.1)",borderColor:"#ef4444",color:"#f87171"}:r.severity==='MEDIUM'?{background:"rgba(245,158,11,0.1)",borderColor:"#f59e0b",color:"#fbbf24"}:{background:"rgba(16,185,129,0.1)",borderColor:"#10b981",color:"#34d399"}) }}>{r.severity}</span>
                              </div>
                              <div style={{ fontSize: 9, fontFamily: "monospace", color: "#475569", background: "rgba(4,12,28,0.6)", padding: "2px 6px", borderRadius: 3, border: "1px solid rgba(6,182,212,0.08)", flexShrink: 0 }}>[{r.evidence_type}] {r.supporting_plugin}</div>
                            </div>
                            <div style={{ fontSize: 12, color: "#94a3b8" }}>{r.detail}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {jsonResult.process_tree_analysis && (
                    <div style={cardS}>
                      <div style={cardHdr("rgba(167,139,250,0.75)")}>T Process Tree Analysis</div>
                      <div style={{ padding: "14px 16px", fontSize: 12, fontFamily: "monospace", display: "flex", flexDirection: "column", gap: 4, color: "#94a3b8" }}>
                        <div><span style={{ color: "#22d3ee" }}>Anomalous Chain: </span><span style={{ color: jsonResult.process_tree_analysis.anomalous_chain ? "#f87171" : "#34d399" }}>{jsonResult.process_tree_analysis.anomalous_chain ? "YES ⚠" : "NO ✓"}</span></div>
                        <div><span style={{ color: "#22d3ee" }}>Chain: </span>{jsonResult.process_tree_analysis.chain_description}</div>
                        <div><span style={{ color: "#22d3ee" }}>Expected Parent: </span>{jsonResult.process_tree_analysis.expected_parent}</div>
                        <div><span style={{ color: "#22d3ee" }}>Actual Parent: </span>{jsonResult.process_tree_analysis.actual_parent}</div>
                      </div>
                    </div>
                  )}

                  {jsonResult.recommended_next_steps && (
                    <div style={cardS}>
                      <div style={cardHdr("rgba(251,146,60,0.75)")}>→ Recommended Next Steps</div>
                      <div style={{ padding: "14px 16px", display: "flex", flexDirection: "column", gap: 6 }}>
                        {jsonResult.recommended_next_steps.map((s, i) => <div key={i} style={{ display: "flex", gap: 10, fontSize: 12, color: "#cbd5e1" }}><span style={{ fontFamily: "monospace", color: "#f97316", flexShrink: 0 }}>{String(i+1).padStart(2,'0')}.</span><span>{s}</span></div>)}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* ── IOC Table ── */}
              {activeTab === 'ioc' && jsonResult && (
                <div style={cardS}>
                  <div style={cardHdr("rgba(148,163,184,0.6)")}>{(jsonResult.iocs || []).length} IOC(s) identified</div>
                  <div style={{ overflowX: "auto" }}>
                    <table style={{ width: "100%", borderCollapse: "collapse", minWidth: 600 }}>
                      <thead>
                        <tr style={{ background: "rgba(4,12,28,0.6)", borderBottom: "1px solid rgba(6,182,212,0.08)" }}>
                          {['Type','Indicator Value','Description','Plugin','Sev','Conf'].map(h => <th key={h} style={{ padding: "10px 14px", textAlign: "left", fontSize: 9, fontFamily: "monospace", textTransform: "uppercase", letterSpacing: "0.12em", color: "rgba(6,182,212,0.6)", fontWeight: 600 }}>{h}</th>)}
                        </tr>
                      </thead>
                      <tbody>
                        {(jsonResult.iocs || []).map((ioc, i) => (
                          <tr key={i} style={{ borderBottom: "1px solid rgba(6,182,212,0.06)" }}>
                            <td style={{ padding: "10px 14px" }}><span className={`px-1.5 py-0.5 border rounded-sm text-[9px] uppercase font-bold font-mono ${iocBadgeColor(ioc.type)}`}>{ioc.type}</span></td>
                            <td style={{ padding: "10px 14px", fontFamily: "monospace", fontSize: 11, color: "#bfdbfe", maxWidth: 200, wordBreak: "break-all" }}>{ioc.indicator}</td>
                            <td style={{ padding: "10px 14px", fontSize: 11, color: "#94a3b8", maxWidth: 220 }}>{ioc.description}</td>
                            <td style={{ padding: "10px 14px" }}><span style={{ fontFamily: "monospace", fontSize: 9, color: "#64748b", background: "rgba(4,12,28,0.6)", border: "1px solid rgba(6,182,212,0.08)", padding: "2px 5px", borderRadius: 3 }}>{ioc.from_plugin}</span></td>
                            <td style={{ padding: "10px 14px" }}><span className={sevStyles(ioc.severity)}>{ioc.severity}</span></td>
                            <td style={{ padding: "10px 14px", fontSize: 11, color: "#64748b" }}>{ioc.confidence}</td>
                          </tr>
                        ))}
                        {(!jsonResult.iocs || jsonResult.iocs.length === 0) && <tr><td colSpan={6} style={{ padding: 32, textAlign: "center", fontSize: 12, color: "#475569", fontStyle: "italic" }}>No explicit IOCs discovered.</td></tr>}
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
                          {['ATT&CK Technique','Tactic Group','Evidence Mapping','Conf'].map(h => <th key={h} style={{ padding: "10px 14px", textAlign: "left", fontSize: 9, fontFamily: "monospace", textTransform: "uppercase", letterSpacing: "0.12em", color: "rgba(167,139,250,0.7)", fontWeight: 600 }}>{h}</th>)}
                        </tr>
                      </thead>
                      <tbody>
                        {(jsonResult.mitre_mapping || []).map((m, i) => (
                          <tr key={i} style={{ borderBottom: "1px solid rgba(6,182,212,0.06)", background: i%2===0?"rgba(4,12,28,0.3)":"transparent" }}>
                            <td style={{ padding: "10px 14px", width: 180 }}>
                              <div style={{ color: "#a78bfa", fontWeight: 700, fontFamily: "monospace", fontSize: 12 }}>{m.technique_id}</div>
                              <div style={{ color: "#e2e8f0", fontWeight: 600, fontSize: 12, marginTop: 2 }}>{m.technique_name}</div>
                            </td>
                            <td style={{ padding: "10px 14px" }}><span style={{ padding: "2px 8px", border: "1px solid rgba(167,139,250,0.3)", background: "rgba(139,92,246,0.1)", color: "#a78bfa", borderRadius: 3, fontSize: 9, fontFamily: "monospace", textTransform: "uppercase" }}>{m.tactic}</span></td>
                            <td style={{ padding: "10px 14px" }}>
                              <div style={{ fontSize: 12, color: "#cbd5e1" }}>{m.evidence}</div>
                              <div style={{ fontSize: 10, color: "rgba(167,139,250,0.6)", marginTop: 4, fontStyle: "italic" }}>{m.fileless_relevance}</div>
                            </td>
                            <td style={{ padding: "10px 14px" }}><span style={{ fontSize: 9, fontWeight: 700, padding: "2px 6px", borderRadius: 3, border: "1px solid", ...(m.confidence==='HIGH'?{background:"rgba(239,68,68,0.1)",borderColor:"rgba(239,68,68,0.4)",color:"#f87171"}:m.confidence==='MEDIUM'?{background:"rgba(245,158,11,0.1)",borderColor:"rgba(245,158,11,0.4)",color:"#fbbf24"}:{background:"rgba(16,185,129,0.1)",borderColor:"rgba(16,185,129,0.4)",color:"#34d399"}) }}>{m.confidence}</span></td>
                          </tr>
                        ))}
                        {(!jsonResult.mitre_mapping || jsonResult.mitre_mapping.length === 0) && <tr><td colSpan={4} style={{ padding: 32, textAlign: "center", fontSize: 12, color: "#475569", fontStyle: "italic" }}>No defined techniques mapped out.</td></tr>}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* ── Raw JSON ── */}
              {activeTab === 'raw' && (
                <div style={{ background: "rgba(4,12,28,0.8)", border: "1px solid rgba(6,182,212,0.1)", borderRadius: 8, overflow: "hidden" }}>
                  <div style={{ background: "rgba(4,12,28,0.6)", borderBottom: "1px solid rgba(6,182,212,0.08)", padding: "8px 14px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span style={{ fontSize: 9, fontFamily: "monospace", color: "#22d3ee", letterSpacing: "0.12em", textTransform: "uppercase" }}>JSON — fileless malware verdict</span>
                    <button onClick={copyJSON} style={{ display: "flex", gap: 6, alignItems: "center", padding: "4px 10px", background: "rgba(4,12,28,0.8)", border: "1px solid rgba(6,182,212,0.15)", borderRadius: 4, fontSize: 9, fontFamily: "monospace", letterSpacing: "0.1em", textTransform: "uppercase", color: "#94a3b8", cursor: "pointer" }}>
                      {copied ? <CheckCheck size={11} /> : <Copy size={11} />} {copied ? 'COPIED' : 'COPY JSON'}
                    </button>
                  </div>
                  <div style={{ padding: 16, overflowX: "auto" }}>
                    {jsonResult ? <JSONViewer rawStream={JSON.stringify(jsonResult, null, 2)} /> : <JSONViewer rawStream={verdictState.rawStream} />}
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
