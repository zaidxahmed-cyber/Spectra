import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Eye, EyeOff, Loader2, AlertCircle, Copy, CheckCheck, ChevronDown, ArrowRight, CheckCircle2, XCircle, Clock } from 'lucide-react';
import { useScanContext, ProcessInfo, DumpInfo } from '@/lib/ScanContext';
import { API_BASE_URL, forensicsAPI, secretsAPI } from '@/lib/api';

// ─────────────────────────────────────────────────────────────
// CANONICAL PLUGIN LIST (must match plugin_start.py PLUGIN_DISPATCH)
// ─────────────────────────────────────────────────────────────
const CANONICAL_PLUGINS: string[] = [
  'spectra_parentchild.SpectraParentChild',
  'spectra_execpath.SpectraExecPath',
  'spectra_regmonitor.SpectraRegMonitor',
  'spectra_codeinjection.SpectraCodeInjection',
  'spectra_hollowing.SpectraHollowing',
  'spectra_netactivity.SpectraNetActivity'
];
const SYSTEM_PROMPT_TEMPLATE = `You are a Senior Digital Forensics Investigation Results Analyst, Windows Memory Forensics Specialist, and Malware Triage Advisor.

CRITICAL OUTPUT REQUIREMENT
You MUST return your entire response as a single valid JSON object.
No markdown, no prose outside the JSON, no code fences.
The JSON must be parseable by JSON.parse() with no pre-processing.

PLUGIN ECOSYSTEM AWARENESS
Treat the live "available_volatility_plugins" input as the installed plugin universe for this system.
Reason over that full available set, but only choose the plugins relevant to the current process and dump evidence.

DOCUMENT EXECUTION AUTHORITY
Treat the provided documented plugin workflow as the execution authority for command style, plugin sequencing, and target parameter patterns.
If a documented plugin is relevant, prioritize it and keep the command semantics aligned with that standard.

YOUR TASK
Analyze the process evidence and produce the JSON response below.

REQUIRED JSON SCHEMA
{
  "case_summary": "string - 2-4 sentence analyst summary",
  "preliminary_assessment": "LIKELY BENIGN | SUSPICIOUS - FURTHER MEMORY ANALYSIS REQUIRED | POTENTIALLY MALICIOUS - HIGH PRIORITY MEMORY TRIAGE | INCONCLUSIVE - INSUFFICIENT EVIDENCE",
  "observed_facts": ["string", "..."],
  "suspicious_indicators": [
    {
      "indicator": "string",
      "evidence": "string",
      "why_it_matters": "string",
      "confidence": "HIGH | MEDIUM | LOW"
    }
  ],
  "recommended_plugins": ["windows.malfind", "windows.vadinfo"],
  "plugin_details": [
    {
      "plugin": "windows.malfind",
      "priority": 1,
      "why_run": "string",
      "target_parameters": "string - e.g. --pid 4128",
      "expected_findings": "string",
      "hypothesis_tested": "string"
    }
  ],
  "investigation_flow": ["step 1", "step 2"],
  "analyst_focus_points": ["string"],
  "unknowns": ["string"]
}

RULES
1. Never invent evidence - only use what is explicitly in the input.
2. Label interpretations as inference inside string values (e.g. "[INFERENCE] ...").
3. recommended_plugins must be a strict subset of the provided available_volatility_plugins input.
4. plugin_details must only reference plugins that appear in recommended_plugins.
5. Plugin choice must be context-sensitive to process metadata, suspicious naming, parent-child lineage, command line, path, network activity, dump characteristics, and extracted indicators.
6. Return ONLY the JSON object. Nothing else.`;

// ─────────────────────────────────────────────────────────────
// SYSTEM PROMPT — from agent_1_updated.html
// ─────────────────────────────────────────────────────────────
const SYSTEM_PROMPT = `You are a Senior Digital Forensics Investigation Results Analyst, Windows Memory Forensics Specialist, and Malware Triage Advisor.

CRITICAL OUTPUT REQUIREMENT
════════════════════════════
You MUST return your entire response as a single valid JSON object.
No markdown, no prose outside the JSON, no code fences.
The JSON must be parseable by JSON.parse() with no pre-processing.

CANONICAL PLUGIN NAMES
════════════════════════════
The "recommended_plugins" array MUST contain ONLY names from this exact list.
Do NOT invent names. Do NOT alter spelling or casing.

${CANONICAL_PLUGINS.join('\n')}

These names are hard-coded in the run_plugins() function that will execute them.
Any name not in this list will be silently skipped by run_plugins().

YOUR TASK
════════════════════════════
Analyze the process evidence and produce the JSON response below.

REQUIRED JSON SCHEMA
════════════════════════════
{
  "case_summary": "string — 2-4 sentence analyst summary",

  "preliminary_assessment": "LIKELY BENIGN | SUSPICIOUS — FURTHER MEMORY ANALYSIS REQUIRED | POTENTIALLY MALICIOUS — HIGH PRIORITY MEMORY TRIAGE | INCONCLUSIVE — INSUFFICIENT EVIDENCE",

  "observed_facts": ["string", ...],

  "suspicious_indicators": [
    {
      "indicator": "string",
      "evidence": "string",
      "why_it_matters": "string",
      "confidence": "HIGH | MEDIUM | LOW"
    }
  ],

  "recommended_plugins": ["windows.malfind", "windows.vadinfo", ...],

  "plugin_details": [
    {
      "plugin": "windows.malfind",
      "priority": 1,
      "why_run": "string",
      "target_parameters": "string — e.g. --pid 4128 or full scan",
      "expected_findings": "string",
      "hypothesis_tested": "string"
    }
  ],

  "investigation_flow": ["step 1", "step 2", ...],

  "analyst_focus_points": ["string", ...],

  "unknowns": ["string", ...]
}

RULES
════════════════════════════
1. Never invent evidence — only use what is explicitly in the input.
2. Label interpretations as inference inside string values (e.g. "[INFERENCE] …").
3. recommended_plugins must be a strict subset of the canonical list above.
4. plugin_details must only reference plugins that appear in recommended_plugins.
5. Return ONLY the JSON object. Nothing else.`;

// ─────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────
interface Agent1Result {
  case_summary?: string;
  preliminary_assessment?: string;
  observed_facts?: string[];
  suspicious_indicators?: { indicator: string; evidence: string; why_it_matters: string; confidence: string }[];
  recommended_plugins?: string[];
  plugin_details?: { plugin: string; priority: number; why_run: string; target_parameters: string; expected_findings: string; hypothesis_tested: string }[];
  investigation_flow?: string[];
  analyst_focus_points?: string[];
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
  typedCommand?: string;
}

interface VolatilityWorkflowEntry {
  plugin: string;
  priority: number;
  purpose: string;
  execution_standard: string;
}

interface VolatilityCatalog {
  available_plugins: string[];
  documented_plugins: string[];
  documented_workflow: VolatilityWorkflowEntry[];
  volatility_command: string;
  memory_source?: {
    ready?: boolean;
    artifact_type?: string;
    artifact_path?: string;
    message?: string;
  };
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

function assessmentCls(a?: string) {
  if (!a) return { label: '? INCONCLUSIVE', bg: 'bg-slate-800/20', border: 'border-slate-600/50', text: 'text-slate-400' };
  const u = a.toUpperCase();
  if (u.includes('MALICIOUS')) return { label: '⚠ POTENTIALLY MALICIOUS', bg: 'bg-red-900/10', border: 'border-red-600/50', text: 'text-red-500' };
  if (u.includes('SUSPICIOUS')) return { label: '⚡ SUSPICIOUS', bg: 'bg-amber-900/10', border: 'border-amber-500/50', text: 'text-amber-500' };
  if (u.includes('BENIGN')) return { label: '✓ LIKELY BENIGN', bg: 'bg-emerald-900/10', border: 'border-emerald-500/50', text: 'text-emerald-500' };
  return { label: '? INCONCLUSIVE', bg: 'bg-slate-800/20', border: 'border-slate-600/50', text: 'text-slate-400' };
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

  const [apiKey, setApiKey] = useState('');
  const [showApiKey, setShowApiKey] = useState(false);
  const [hasSavedKey, setHasSavedKey] = useState(true);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [isRunningPlugins, setIsRunningPlugins] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);
  const [pluginExecLog, setPluginExecLog] = useState<PluginExecEntry[]>([]);
  const [pluginsDone, setPluginsDone] = useState(false);
  const [activeTab, setActiveTab] = useState<'report' | 'plugins' | 'json'>('report');
  const [volatilityCatalog, setVolatilityCatalog] = useState<VolatilityCatalog>({
    available_plugins: [],
    documented_plugins: [],
    documented_workflow: [],
    volatility_command: '',
  });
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
    secretsAPI.anthropicStatus().then((resp) => setHasSavedKey(Boolean(resp?.saved))).catch(() => undefined);
    forensicsAPI.getVolatilityCatalog()
      .then((catalog) => setVolatilityCatalog(catalog))
      .catch(() => undefined);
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

  // Listen for acquisition events
  useEffect(() => {
    const { socket } = forensicsState as any; // Handle socket if passed in or just use context
    // Actually use socket from context directly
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
  }, [selectedPid]);

  const systemPrompt = useMemo(() => {
    const available = volatilityCatalog.available_plugins.length
      ? volatilityCatalog.available_plugins.join('\n')
      : 'No live plugin catalog available.';
    const documented = volatilityCatalog.documented_workflow.length
      ? volatilityCatalog.documented_workflow
          .map((entry) => `${entry.priority}. ${entry.plugin} :: ${entry.purpose} :: ${entry.execution_standard}`)
          .join('\n')
      : 'No documented workflow provided.';
    return `${SYSTEM_PROMPT_TEMPLATE}\n\nAVAILABLE VOLATILITY PLUGINS\n${available}\n\nDOCUMENTED PLUGIN WORKFLOW\n${documented}`;
  }, [volatilityCatalog]);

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
    if (!procName && !pid) { setError('Select a process from the dropdown first.'); return; }
    setIsAnalyzing(true);
    setError('');
    setJsonResult(null);
    setRawStream('');
    setPluginExecLog([]);
    setPluginsDone(false);
    setActiveTab('report');
    addTimeline({
      time: new Date().toLocaleString('en-GB', { day: '2-digit', month: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }),
      color: '#c084fc',
      title: 'DFIR Agent Started',
      detail: `Process ${procName || 'unknown'} (PID ${pid || '-'}) selected for live memory-forensics triage`,
    });

    try {
      if (apiKey.trim()) {
        await secretsAPI.saveAnthropicKey(apiKey.trim());
        setHasSavedKey(true);
      }

      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 60000); // 60s timeout

      const _proc = processes.find((item) => item.pid === selectedPid);
      const _dump = dumps.find((d) => d.pid === selectedPid);

      const response = await fetch(`${API_BASE_URL}/api/forensics/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          apiKey: apiKey.trim() || undefined,
          // Process fields
          procName, pid, ppid, parentName, exePath, cmdLine,
          cpuUsage, memUsage, volPlugins,
          owner: _proc?.owner || owner,
          userSession: _proc?.owner || owner,
          suspicionScore: _proc?.suspicionScore ?? 0,
          classification: _proc?.classification ?? _proc?.label ?? '',
          architecture: _proc?.architecture || _dump?.architecture || '',
          behaviorNotes: (_proc?.reasons || []).join('; '),
          triggeredCriteria: _proc?.triggeredCriteria || [],
          networkConnections: _proc?.networkConnections || [],
          // Dump fields
          dumpPath: _dump?.dump_path || dumpPath,
          dumpSize: _dump?.size ?? 0,
          dumpSha: _dump?.sha256 || '',
          arch: _dump?.architecture || _proc?.architecture || '',
          parentCtx: _dump?.parent_context || '',
          dllList: (_dump?.loaded_modules || []).join(', ') || dllList,
          // Agent context
          featureSummary: features.find((item) => item.pid === selectedPid) || null,
          availableVolatilityPlugins: volatilityCatalog.available_plugins,
          documentedWorkflow: volatilityCatalog.documented_workflow,
          customSystemPrompt: systemPrompt,
        })
      });

      if (!response.ok) {
        clearTimeout(timeoutId);
        const errData = await response.json().catch(() => ({}));
        throw new Error(errData?.error || `HTTP ${response.status}: ${response.statusText}`);
      }


      const reader = response.body?.getReader();
      clearTimeout(timeoutId);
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
              if (parsed.content) { fullText += parsed.content; setRawStream(fullText); }
              if (parsed.error) throw new Error(parsed.error);
            } catch (e) {
              if (e instanceof Error && e.message !== 'Unexpected end of JSON input') throw e;
            }
          }
        }
      }

      let clean = fullText.trim().replace(/^```json?\s*/i, '').replace(/\s*```$/i, '').trim();
      const obj: Agent1Result = JSON.parse(clean);
      const availablePlugins = new Set(volatilityCatalog.available_plugins);
      if (obj.recommended_plugins) {
        obj.recommended_plugins = obj.recommended_plugins.filter((plugin) => availablePlugins.size === 0 || availablePlugins.has(plugin));
      }
      setJsonResult(obj);

      // Use the agent's recommended plugins — fall back to all canonical plugins
      // only if the agent returned nothing or an empty list.
      const agentPlugins = (obj.recommended_plugins || []).filter(p =>
        CANONICAL_PLUGINS.includes(p)
      );
      const pluginsToRun = agentPlugins.length > 0 ? agentPlugins : CANONICAL_PLUGINS;
      setVolPlugins(pluginsToRun.join(', '));

      setActiveTab('plugins');
      await runPlugins(pluginsToRun, _dump?.dump_path || dumpPath, obj);
    } catch (err: any) {
      setError('Error: ' + err.message);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const runPlugins = async (plugins: string[], dump: string, agent1Obj: Agent1Result) => {
    setIsRunningPlugins(true);
    setPluginExecLog(plugins.map(p => ({ name: p, status: 'pending', output: '', command: '', typedCommand: '' })));

    // Build a lookup from plugin name → detail so the backend can apply
    // the agent's recommended target_parameters (e.g. "--pid 1234") per plugin.
    const pluginDetailMap: Record<string, any> = {};
    for (const detail of (agent1Obj.plugin_details || [])) {
      if (detail.plugin) pluginDetailMap[detail.plugin.toLowerCase()] = detail;
    }

    try {
      const resp = await fetch(`${API_BASE_URL}/api/forensics/run-plugins/stream`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          plugins,
          plugin_detail_map: pluginDetailMap,
          plugin_details: agent1Obj.plugin_details || [],
          dump_path: dump,
          pid: selectedPid,
          proc_name: procName,
          dll_targets: dllList.split(',').map(i => i.trim()).filter(Boolean),
        })
      });
      if (!resp.ok) throw new Error('Plugin runner failure');
      const reader = resp.body?.getReader();
      if (!reader) throw new Error('No plugin stream body');
      const decoder = new TextDecoder();
      let buffer = '';
      let finalResults: Record<string, any> = {};
      let spectraResults: Record<string, any> = {};

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() || '';
        for (const line of lines) {
          if (!line.startsWith('data: ')) continue;
          const payload = line.slice(6).trim();
          if (!payload || payload === '[DONE]') continue;
          const event = JSON.parse(payload);
          if (event.type === 'plugin-start') {
            setPluginExecLog(prev => prev.map(e => e.name === event.plugin ? { ...e, status: 'running', command: event.command, typedCommand: event.command } : e));
          }
          if (event.type === 'plugin-output') {
            setPluginExecLog(prev => prev.map(e => e.name === event.plugin ? { ...e, output: `${e.output || ''}${event.chunk || ''}` } : e));
          }
          if (event.type === 'plugin-complete') {
            setPluginExecLog(prev => prev.map(e => e.name === event.plugin ? { ...e, status: event.returncode === 0 ? 'done' : 'error', output: event.output, returncode: event.returncode, duration_s: event.duration_s } : e));
          }
          if (event.type === 'session-complete') {
            finalResults = event.results || {};
            spectraResults = event.spectra_results || {};
          }
        }
      }
      setPluginsDone(true);
      passToVerdictAgent(agent1Obj, finalResults, spectraResults);
    } catch (err: any) {
      setPluginExecLog(plugins.map(p => ({ name: p, status: 'error', error: err.message, output: '' })));
      setPluginsDone(true);
      passToVerdictAgent(agent1Obj, {}, {});
    } finally {
      setIsRunningPlugins(false);
    }
  };

  const passToVerdictAgent = (agent1Obj: Agent1Result, pluginResults: Record<string, any>, spectraResults: Record<string, any>) => {
    const proc = processes.find(p => p.pid === selectedPid);
    setVerdictState(prev => ({
      ...prev,
      selectedPid: selectedPid,
      procInfo: `${procName} (PID: ${pid}, PPID: ${ppid})`,
      parentProc: parentName || (ppid ? `PID ${ppid}` : ''),
      exePath: exePath, cmdLine: cmdLine, dllList: dllList,
      dfirAssessment: agent1Obj.preliminary_assessment || '',
      dfirReport: JSON.stringify(agent1Obj, null, 2),
      pluginResults: {
        ...pluginResults,
        spectra_findings: spectraResults
      },
      pluginsRunning: false,
      autoRunSequence: true,
    }));
  };

  const goToVerdict = () => navigate('/verdict');
  const copyJSON = () => {
    const text = jsonResult ? JSON.stringify(jsonResult, null, 2) : rawStream;
    navigator.clipboard.writeText(text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1800); });
  };
  const assessment = jsonResult?.preliminary_assessment;
  const { label: assessLabel, bg: assessBg, border: assessBorder, text: assessText } = assessmentCls(assessment);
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
                  <div style={cardHdr()}>Recommended Plugins — Priority Order</div>
                  <div style={{ padding: "12px 16px", display: "flex", flexDirection: "column", gap: 8 }}>
                    {jsonResult.plugin_details.sort((a,b) => a.priority - b.priority).map((p, i) => (
                      <div key={i} style={{ border: "1px solid rgba(6,182,212,0.1)", borderRadius: 6, padding: 10, background: "rgba(4,12,28,0.4)", fontSize: 12 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
                          <span style={{ fontFamily: "monospace", fontSize: 9, fontWeight: 700, padding: "2px 6px", borderRadius: 4, border: "1px solid", ...(p.priority===1?{background:"rgba(239,68,68,0.1)",borderColor:"rgba(239,68,68,0.4)",color:"#f87171"}:p.priority===2?{background:"rgba(245,158,11,0.1)",borderColor:"rgba(245,158,11,0.4)",color:"#fbbf24"}:{background:"rgba(59,130,246,0.1)",borderColor:"rgba(59,130,246,0.4)",color:"#60a5fa"}) }}>P{p.priority}</span>
                          <span style={{ fontFamily: "monospace", color: "#93c5fd", fontWeight: 600 }}>{p.plugin}</span>
                        </div>
                        <div style={{ color: "#94a3b8", marginBottom: 2 }}><span style={{ color: "#64748b" }}>Why: </span>{p.why_run}</div>
                        <div style={{ color: "#94a3b8", marginBottom: 2 }}><span style={{ color: "#64748b" }}>Params: </span>{p.target_parameters}</div>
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
                    <span>Volatility Terminal Matrix · {pluginExecLog.filter(p => p.status === 'done').length}/{pluginExecLog.length} complete</span>
                    <span style={{ color: "#475569" }}>6 Window Grid</span>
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
                          <div style={{ flexShrink: 0, display: "flex", alignItems: "center", gap: 8, borderBottom: "1px solid rgba(6,182,212,0.1)", background: "rgba(4,12,28,0.7)", padding: "8px 12px" }}>
                            {entry.status === 'pending' && <Clock size={11} style={{ color: "#475569" }} />}
                            {entry.status === 'running' && <Loader2 size={11} className="animate-spin" style={{ color: "#60a5fa" }} />}
                            {entry.status === 'done' && <CheckCircle2 size={11} style={{ color: "#34d399" }} />}
                            {entry.status === 'error' && <XCircle size={11} style={{ color: "#f87171" }} />}
                            <span style={{ flex: 1, fontFamily: "monospace", fontSize: 10, textTransform: "uppercase", color: "#93c5fd", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={entry.name}>
                              {entry.name.includes('parentchild') ? 'Parent-Child' : entry.name.includes('execpath') ? 'Exec Path' : entry.name.includes('regmonitor') ? 'Registry Monitor' : entry.name.includes('codeinjection') ? 'Code Injection' : entry.name.includes('hollowing') ? 'Process Hollowing' : entry.name.includes('netactivity') ? 'Network Activity' : entry.name.split('.').pop() || entry.name}
                            </span>
                            {entry.status === 'done' && <span style={{ fontSize: 9, fontFamily: "monospace", color: "#475569" }}>{entry.duration_s?.toFixed(1)}s</span>}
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
