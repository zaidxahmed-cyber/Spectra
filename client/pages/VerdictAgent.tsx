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
    return { label: '⚠ MALICIOUS', bg: 'bg-red-900/10', border: 'border-red-600/50', text: 'text-red-500', color: '#f87171' };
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
      const response = await fetch('http://127.0.0.1:5000/api/forensics/verdict', {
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

  const editableInput = "bg-slate-950/80 border-slate-700 text-slate-200 text-xs focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/40";
  const jsonResult: VerdictJSON | null = verdictState.jsonResult;

  return (
    <div className="flex min-h-screen flex-col bg-transparent text-slate-200 font-sans">
      {/* ── Header ── */}
      <div className="shrink-0 border-b border-[rgba(74,113,156,0.18)] px-5 py-3 flex items-center justify-between bg-[rgba(6,13,24,0.82)] backdrop-blur-xl">
        <div>
          <h1 className="text-lg font-bold tracking-widest text-cyan-300 uppercase font-mono">Verdict Engine</h1>
        </div>
        <div className="flex gap-4">
          <div className={`flex items-center gap-2 border px-3 py-1 rounded ${isAnalyzing ? 'border-amber-500/50 bg-amber-500/10' : 'border-emerald-500/30 bg-emerald-500/10'}`}>
            <span className="text-xs">{isAnalyzing ? '⚡' : '✓'}</span>
            <span className={`text-[10px] font-mono tracking-widest ${isAnalyzing ? 'text-amber-500 animate-pulse' : 'text-emerald-500'}`}>
              {isAnalyzing ? 'ANALYZING' : 'READY'}
            </span>
          </div>
        </div>
      </div>

      <div className="flex flex-1 overflow-hidden">
        {/* ══════ SIDEBAR (INPUTS) ══════ */}
        <div className="w-[340px] shrink-0 border-r border-[rgba(74,113,156,0.18)] flex flex-col overflow-hidden bg-[linear-gradient(180deg,rgba(9,18,33,0.98),rgba(6,13,24,0.96))]">
          <div className="flex-1 overflow-y-auto px-4 py-3 space-y-3 scrollbar-thin scrollbar-track-transparent scrollbar-thumb-slate-700">
            {/* Context Inputs */}
            <div>
              <div className="text-[9px] font-mono text-slate-400 font-bold uppercase tracking-widest mb-2 border-b border-slate-800 pb-1">A - Process Context</div>
              <div className="space-y-3">
                <Input value={verdictState.procInfo} onChange={e=>setField('procInfo', e.target.value)} className={editableInput} placeholder="Name & PID" />
                <Input value={verdictState.parentProc} onChange={e=>setField('parentProc', e.target.value)} className={editableInput} placeholder="Parent Process" />
                <Input value={verdictState.exePath} onChange={e=>setField('exePath', e.target.value)} className={editableInput} placeholder="Exe Path" />
                <Textarea value={verdictState.cmdLine} onChange={e=>setField('cmdLine', e.target.value)} className={`${editableInput} min-h-[50px]`} placeholder="Command Line" />
              </div>
            </div>

            <div>
              <div className="text-[9px] font-mono text-slate-400 font-bold uppercase tracking-widest mb-2 border-b border-slate-800 pb-1 mt-4">B - Agent 1 Full JSON</div>
              <Textarea value={verdictState.dfirReport} onChange={e=>setField('dfirReport', e.target.value)} className={`${editableInput} min-h-[140px] font-mono text-[10px] text-emerald-100/70`} placeholder='{ "preliminary_assessment": ... }' />
            </div>

            <div>
              <div className="text-[9px] font-mono text-slate-400 font-bold uppercase tracking-widest mb-2 border-b border-slate-800 pb-1 mt-4">Section C - Features Findings</div>
              <div className="space-y-3">
                <div>
                  <Textarea 
                    readOnly 
                    value={verdictState.pluginResults?.spectra_findings ? JSON.stringify(verdictState.pluginResults.spectra_findings, null, 2) : '(No features results)'} 
                    className="bg-slate-950/80 border-slate-700 text-orange-200/60 text-[10px] font-mono h-64" 
                    placeholder="(No output)" 
                  />
                </div>
              </div>
            </div>
          </div>

          <div className="shrink-0 p-3 border-t border-[rgba(74,113,156,0.18)] bg-[rgba(6,13,24,0.82)]">
            <Button
              onClick={runDetect}
              disabled={isAnalyzing}
              className="w-full bg-[linear-gradient(135deg,#00cfff,#4c8fff)] hover:brightness-110 text-[#02111d] border border-cyan-400/30 shadow-[0_0_15px_rgba(0,207,255,0.2)] font-black uppercase tracking-[0.2em] text-xs h-12"
            >
              {isAnalyzing ? <><Loader2 className="mr-2 h-4 w-4 animate-spin text-[#02111d]" /> Detecting...</> : <>Run Verdict Analysis</>}
            </Button>
          </div>
        </div>

        {/* ══════ MAIN OUTPUT ══════ */}
        <div className="flex-1 flex flex-col bg-transparent overflow-hidden relative">
          <div className="shrink-0 px-5 py-3 border-b border-[rgba(74,113,156,0.18)] flex items-center justify-between bg-[rgba(6,13,24,0.82)]">
            <div className="flex items-center gap-4">
              <span className="text-[11px] text-slate-400 uppercase tracking-widest font-mono">Fileless Malware Detection Report</span>
              {jsonResult && (
                <span className={`px-3 py-1 text-[10px] font-bold border rounded tracking-wide ${threatStyles(jsonResult.verdict).bg} ${threatStyles(jsonResult.verdict).border} ${threatStyles(jsonResult.verdict).text}`}>
                  {threatStyles(jsonResult.verdict).label}
                </span>
              )}
            </div>
            <button onClick={clearOutput} className="text-[9px] uppercase font-mono border border-slate-700 hover:border-cyan-400 text-slate-400 hover:text-cyan-300 px-3 py-1 rounded transition-colors">Reset View</button>
          </div>

          {/* Context Tabs Navigation */}
          <div className="shrink-0 flex border-b border-[rgba(74,113,156,0.18)] bg-[rgba(6,13,24,0.82)]">
            {[
              { id: 'overview', label: 'Detection Report' },
              { id: 'ioc', label: 'IOC Table' },
              { id: 'mitre', label: 'MITRE ATT&CK' },
              { id: 'raw', label: 'JSON Output' }
            ].map(tab => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id as any)}
                className={`text-[10px] uppercase font-mono tracking-widest px-6 py-3 border-b-2 transition-colors ${
                  activeTab === tab.id ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-slate-500 hover:text-slate-300'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="flex-1 overflow-y-auto p-4 scrollbar-thin scrollbar-track-transparent scrollbar-thumb-slate-700">
            {!isAnalyzing && !jsonResult && !verdictState.rawStream && !error && (
              <div className="h-full flex flex-col items-center justify-center opacity-30 select-none">
                 <div className="text-5xl mb-4">🧬</div>
                 <div className="text-[14px] font-bold tracking-widest font-mono mb-2 uppercase text-slate-400">Awaiting Plugin Outputs</div>
              </div>
            )}
            
            {isAnalyzing && !verdictState.rawStream && (
               <div className="flex flex-col items-center justify-center h-full gap-4">
                 <div className="relative w-14 h-14">
                   <div className="absolute inset-0 border-2 border-transparent border-t-[#ff3c5a] rounded-full animate-[spin_1s_linear_infinite]" />
                   <div className="absolute inset-2 border-2 border-transparent border-t-[#00cfff] rounded-full animate-[spin_1.4s_linear_infinite] [animation-direction:reverse]" />
                   <div className="absolute inset-4 border-2 border-transparent border-t-orange-500 rounded-full animate-[spin_1.9s_linear_infinite]" />
                 </div>
                 <div className="text-[10px] text-cyan-300 uppercase tracking-widest animate-[blink_1s_step-end_infinite] font-mono">Examining memory constraints...</div>
               </div>
            )}

            {error && !isAnalyzing && (
              <Alert variant="destructive" className="max-w-xl mb-4 bg-red-900/10 border-red-500/30 text-red-500 rounded">
                <AlertCircle className="h-4 w-4" />
                <AlertDescription className="text-xs font-mono">{error}</AlertDescription>
              </Alert>
            )}

            {(jsonResult || verdictState.rawStream) && (
              <div className="w-full h-full relative max-w-5xl mx-auto">
                {/* OVERVIEW */}
                {activeTab === 'overview' && jsonResult && (
                  <div className="space-y-4 font-sans">
                     <div className={`p-4 rounded border flex items-start gap-4 ${threatStyles(jsonResult.verdict).bg} ${threatStyles(jsonResult.verdict).border}`}>
                        <div className="text-3xl select-none">{threatStyles(jsonResult.verdict).label.includes('FILELESS') ? '☠' : threatStyles(jsonResult.verdict).label.includes('CLEAN') ? '✅' : '⚡'}</div>
                        <div className="flex-1">
                          <div className={`text-[14px] font-black tracking-widest uppercase font-mono mb-1 ${threatStyles(jsonResult.verdict).text}`}>
                            {jsonResult.verdict?.replace(/_/g, ' ') || 'UNKNOWN'} — {jsonResult.confidence || 'LOW'} CONFIDENCE
                          </div>
                          <p className="text-xs leading-relaxed text-slate-300">
                            {jsonResult.verdict_summary || 'No summary generated.'}
                          </p>
                        </div>
                     </div>

                     {jsonResult.analyst_narrative && (
                       <div className="bg-[#0a1022] border border-[#162340] rounded overflow-hidden">
                         <div className="bg-[#0c1220] px-4 py-2 border-b border-[#162340] text-[9px] tracking-widest font-mono uppercase text-[#00cfff] flex items-center gap-2">
                           <span className="w-4 h-4 rounded bg-[#00cfff]/10 border border-[#00cfff]/30 flex items-center justify-center text-[8px]">▶</span> Analyst Narrative
                         </div>
                         <div className="p-4 text-[13px] leading-relaxed text-slate-300">
                           {jsonResult.analyst_narrative}
                         </div>
                       </div>
                     )}

                     {jsonResult.memory_analysis_summary && (
                       <div className="bg-[#0a1022] border border-[#162340] rounded overflow-hidden">
                         <div className="bg-[#0c1220] px-4 py-2 border-b border-[#162340] text-[9px] tracking-widest font-mono uppercase text-orange-400 flex items-center gap-2">
                            <span className="w-4 h-4 rounded bg-orange-500/10 border border-orange-500/30 flex items-center justify-center text-[8px]">M</span> Memory Analysis Summary
                         </div>
                         <div className="p-4 bg">
                           <div className="flex flex-wrap gap-1 mb-3">
                              <Flag active={jsonResult.memory_analysis_summary.rwx_regions_found} label="RWX Regions" />
                              <Flag active={jsonResult.memory_analysis_summary.injected_code_found} label="Code Injection" />
                              <Flag active={jsonResult.memory_analysis_summary.non_file_backed_exec_found} label="Non-File-Backed Exec" />
                              <Flag active={jsonResult.memory_analysis_summary.hollowing_detected} label="Process Hollow" />
                              <Flag active={jsonResult.memory_analysis_summary.reflective_loading_detected} label="Reflective Load" />
                              <Flag active={jsonResult.memory_analysis_summary.amsi_bypass_suspected} label="AMSI Bypass" />
                           </div>
                           <div className="text-xs text-slate-300">{jsonResult.memory_analysis_summary.notes}</div>
                         </div>
                       </div>
                     )}

                     {jsonResult.fileless_reasoning && jsonResult.fileless_reasoning.length > 0 && (
                       <div className="bg-[#0a1022] border border-[#162340] rounded overflow-hidden">
                         <div className="bg-[#0c1220] px-4 py-2 border-b border-[#162340] text-[9px] tracking-widest font-mono uppercase text-[#ff3c5a] flex items-center gap-2">
                           <span className="w-4 h-4 rounded bg-red-900/20 border border-red-500/30 flex items-center justify-center text-[8px]">!</span> Fileless Reasoning
                         </div>
                         <div className="p-3">
                           {jsonResult.fileless_reasoning.map((r, i) => (
                             <div key={i} className={`bg-[#0c1220] border border-[#162340] border-l-2 rounded mb-2 last:mb-0 p-3 ${r.severity === 'HIGH' ? 'border-l-red-500' : r.severity === 'MEDIUM' ? 'border-l-amber-500' : 'border-l-emerald-500'}`}>
                               <div className="flex justify-between items-start mb-1">
                                 <div className="flex items-center gap-2">
                                   <span className="font-semibold text-[13px] text-slate-200">{r.reason}</span>
                                   <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold uppercase tracking-wider ${r.severity === 'HIGH' ? 'bg-red-900/20 text-red-500 border border-red-500' : r.severity === 'MEDIUM' ? 'bg-amber-900/20 text-amber-500 border border-amber-500' : 'bg-emerald-900/20 text-emerald-500 border border-emerald-500'}`}>{r.severity}</span>
                                 </div>
                                 <div className="text-[9px] font-mono text-slate-500 bg-[#0a1022] px-1.5 py-0.5 rounded border border-[#162340]">[{r.evidence_type}] {r.supporting_plugin}</div>
                               </div>
                               <div className="text-xs text-slate-400 mt-1">{r.detail}</div>
                             </div>
                           ))}
                         </div>
                       </div>
                     )}

                     {jsonResult.process_tree_analysis && (
                       <div className="bg-[#0a1022] border border-[#162340] rounded overflow-hidden">
                         <div className="bg-[#0c1220] px-4 py-2 border-b border-[#162340] text-[9px] tracking-widest font-mono uppercase text-purple-400 flex items-center gap-2">
                           <span className="w-4 h-4 rounded bg-purple-900/20 border border-purple-500/30 flex items-center justify-center text-[8px]">T</span> Process Tree Analysis
                         </div>
                         <div className="p-4 text-xs font-mono text-slate-300 space-y-1">
                           <div><span className="text-[#00cfff]">Anomalous Chain:</span> <span className={jsonResult.process_tree_analysis.anomalous_chain ? 'text-red-400' : 'text-emerald-400'}>{jsonResult.process_tree_analysis.anomalous_chain ? 'YES ⚠' : 'NO ✓'}</span></div>
                           <div><span className="text-[#00cfff]">Chain:</span> {jsonResult.process_tree_analysis.chain_description}</div>
                           <div><span className="text-[#00cfff]">Expected Parent:</span> {jsonResult.process_tree_analysis.expected_parent}</div>
                           <div><span className="text-[#00cfff]">Actual Parent:</span> {jsonResult.process_tree_analysis.actual_parent}</div>
                         </div>
                       </div>
                     )}
                     
                     {jsonResult.recommended_next_steps && (
                       <div className="bg-[#0a1022] border border-[#162340] rounded overflow-hidden">
                         <div className="bg-[#0c1220] px-4 py-2 border-b border-[#162340] text-[9px] tracking-widest font-mono uppercase text-orange-400 flex items-center gap-2">
                           <span className="w-4 h-4 rounded bg-orange-500/10 border border-orange-500/30 flex items-center justify-center text-[8px]">→</span> Recommended Next Steps
                         </div>
                         <div className="p-4 text-xs text-slate-300">
                           {jsonResult.recommended_next_steps.map((s,i) => <div key={i} className="mb-1.5 last:mb-0"><span className="text-orange-500 font-mono mr-2">{String(i+1).padStart(2,'0')}.</span>{s}</div>)}
                         </div>
                       </div>
                     )}
                  </div>
                )}

                {/* IOC TABLE */}
                {activeTab === 'ioc' && jsonResult && (
                  <div className="bg-[#0a1022] border border-[#162340] rounded overflow-hidden">
                     <div className="bg-[#0c1220] px-4 py-2 border-b border-[#162340] text-[9px] tracking-widest font-mono text-slate-500">{(jsonResult.iocs || []).length} IOC(s) identified</div>
                     <table className="w-full text-left border-collapse min-w-full font-sans">
                       <thead>
                         <tr className="bg-[#05080f] border-b border-[#162340] text-[9px] tracking-widest font-mono uppercase text-slate-400">
                           <th className="py-2.5 px-4 font-normal">Type</th>
                           <th className="py-2.5 px-4 font-normal">Indicator Value</th>
                           <th className="py-2.5 px-4 font-normal">Description</th>
                           <th className="py-2.5 px-4 font-normal">Plugin</th>
                           <th className="py-2.5 px-4 font-normal">Sev</th>
                           <th className="py-2.5 px-4 font-normal">Conf</th>
                         </tr>
                       </thead>
                       <tbody className="divide-y divide-[#162340] text-[11px]">
                         {(jsonResult.iocs || []).map((ioc, i) => (
                           <tr key={i} className="hover:bg-slate-800/20 transition-colors">
                             <td className="py-3 px-4"><span className={`px-1.5 py-0.5 border rounded-sm text-[9px] uppercase font-bold font-mono tracking-wide ${iocBadgeColor(ioc.type)}`}>{ioc.type}</span></td>
                             <td className="py-3 px-4 text-blue-100 font-mono text-[11px] max-w-[200px] break-all">{ioc.indicator}</td>
                             <td className="py-3 px-4 text-slate-400 text-[11px] max-w-xs">{ioc.description}</td>
                             <td className="py-3 px-4 text-slate-500 font-mono text-[9px]"><span className="bg-[#0c1220] border border-[#162340] px-1 py-0.5 rounded">{ioc.from_plugin}</span></td>
                             <td className="py-3 px-4"><span className={sevStyles(ioc.severity)}>{ioc.severity}</span></td>
                             <td className="py-3 px-4 text-slate-500">{ioc.confidence}</td>
                           </tr>
                         ))}
                         {(!jsonResult.iocs || jsonResult.iocs.length === 0) && (
                           <tr><td colSpan={6} className="py-8 text-center text-slate-500 italic font-sans text-xs">No explicit IOCs discovered.</td></tr>
                         )}
                       </tbody>
                     </table>
                  </div>
                )}

                {/* MITRE TABLE */}
                {activeTab === 'mitre' && jsonResult && (
                  <div className="bg-[#0a1022] border border-[#162340] rounded overflow-hidden">
                     <table className="w-full text-left border-collapse min-w-full font-sans">
                       <thead>
                         <tr className="bg-[#05080f] border-b border-[#162340] text-[9px] tracking-widest font-mono uppercase text-purple-400">
                           <th className="py-2.5 px-4 font-normal">ATT&CK Technique</th>
                           <th className="py-2.5 px-4 font-normal">Tactic Group</th>
                           <th className="py-2.5 px-4 font-normal">Evidence Mapping</th>
                           <th className="py-2.5 px-4 font-normal">Conf</th>
                         </tr>
                       </thead>
                       <tbody className="divide-y divide-[#162340] text-[11px]">
                         {(jsonResult.mitre_mapping || []).map((m, i) => (
                           <tr key={i} className="hover:bg-purple-900/10 transition-colors bg-[#0c1220]">
                             <td className="py-3 px-4 w-[180px]">
                               <div className="text-purple-400 font-bold font-mono text-xs">{m.technique_id}</div>
                               <div className="text-slate-200 mt-0.5 font-semibold text-xs">{m.technique_name}</div>
                             </td>
                             <td className="py-3 px-4"><span className="px-1.5 py-0.5 border border-purple-500/30 bg-purple-900/20 text-purple-400 rounded-sm text-[9px] uppercase font-mono tracking-wider">{m.tactic}</span></td>
                             <td className="py-3 px-4">
                               <div className="text-slate-300 text-xs">{m.evidence}</div>
                               <div className="text-[10px] text-purple-500/80 mt-1 italic">{m.fileless_relevance}</div>
                             </td>
                             <td className="py-3 px-4"><span className={`px-1.5 py-0.5 text-[9px] font-bold rounded ${m.confidence === 'HIGH' ? 'bg-red-900/20 text-red-500 border border-red-500/30' : m.confidence === 'MEDIUM' ? 'bg-amber-900/20 text-amber-500 border border-amber-500/30' : 'bg-emerald-900/20 text-emerald-500 border border-emerald-500/30'}`}>{m.confidence}</span></td>
                           </tr>
                         ))}
                         {(!jsonResult.mitre_mapping || jsonResult.mitre_mapping.length === 0) && (
                           <tr><td colSpan={4} className="py-8 text-center text-slate-500 italic font-sans text-xs">No defined techniques mapped out.</td></tr>
                         )}
                       </tbody>
                     </table>
                  </div>
                )}

                {/* RAW PREVIEW */}
                {activeTab === 'raw' && (
                  <div className="bg-[#05080f] border border-[#162340] rounded h-full relative">
                    <div className="absolute top-0 left-0 right-0 bg-[#0c1220] border-b border-[#162340] p-2 flex justify-between items-center z-10">
                      <span className="text-[9px] font-mono uppercase text-[#00cfff] tracking-widest px-2">JSON — fileless malware verdict</span>
                      <button onClick={copyJSON} className="flex gap-1.5 items-center px-2 py-1 bg-[#0a1022] hover:bg-slate-800 text-[9px] uppercase font-mono tracking-widest rounded border border-[#162340] text-slate-300">
                        {copied ? <CheckCheck size={12}/> : <Copy size={12}/>} {copied ? 'COPIED' : 'COPY JSON'}
                      </button>
                    </div>
                    <div className="h-full overflow-y-auto w-full scrollbar-thin scrollbar-thumb-slate-700 pt-10 px-4 pb-4">
                      {jsonResult ? <JSONViewer rawStream={JSON.stringify(jsonResult, null, 2)} /> : <JSONViewer rawStream={verdictState.rawStream} />}
                      {isAnalyzing && <span className="inline-block w-1.5 h-3.5 bg-blue-500 animate-pulse ml-1 align-text-bottom"></span>}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
