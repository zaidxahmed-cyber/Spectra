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

  const sortedProcesses = useMemo(() => [...processes], [processes]);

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
  const readonlyInput = "bg-slate-950/70 border-slate-800 text-slate-300 text-xs cursor-default focus:ring-0";
  const editableInput = "bg-slate-950/80 border-slate-700 text-slate-200 text-xs focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/40";

  return (
    <div className="flex min-h-screen flex-col bg-transparent text-slate-200 font-sans">
      <div className="shrink-0 border-b border-[rgba(74,113,156,0.18)] px-5 py-3 flex items-center justify-between bg-[rgba(6,13,24,0.82)] backdrop-blur-xl">
        <div>
          <h1 className="text-lg font-bold tracking-widest text-cyan-300 uppercase font-mono">DFIR Agent</h1>
          <p className="text-[10px] font-mono uppercase tracking-widest text-slate-500">Live Volatility 3 orchestration console</p>
        </div>
        <div className="flex items-center gap-3">
          {pluginsDone && (
            <button onClick={goToVerdict} className="flex items-center gap-2 px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold uppercase tracking-widest rounded border border-emerald-400/30 transition-colors">
              Open Verdict Agent <ArrowRight size={12} />
            </button>
          )}
          <div className="flex items-center gap-2 border border-slate-700/60 bg-slate-950/70 px-3 py-1 rounded">
            <span className={`w-2 h-2 rounded-full ${isAnalyzing || isRunningPlugins ? 'bg-amber-400 animate-pulse' : 'bg-green-500'}`} />
            <span className={`text-[10px] font-mono tracking-widest ${isAnalyzing || isRunningPlugins ? 'text-amber-400' : 'text-slate-400'}`}>
              {isAnalyzing ? 'ANALYZING...' : isRunningPlugins ? 'RUNNING PLUGINS...' : 'READY'}
            </span>
          </div>
        </div>
      </div>

      <div className="flex flex-1 overflow-hidden">
        <div className="w-[340px] shrink-0 border-r border-[rgba(74,113,156,0.18)] flex flex-col overflow-hidden bg-[linear-gradient(180deg,rgba(9,18,33,0.98),rgba(6,13,24,0.96))]">
          <div className="flex-1 overflow-y-auto px-4 py-3 space-y-4 scrollbar-thin scrollbar-track-transparent scrollbar-thumb-slate-700">
            <div>
              <Label className="text-[10px] text-blue-500/80 uppercase tracking-widest mb-1.5 flex justify-between">
                <span>Target Process</span><span className="text-slate-500 font-normal">({processes.length})</span>
              </Label>
              <div className="relative">
                <select
                  value={selectedPid ?? ''}
                  onChange={e => setSelectedPid(e.target.value ? Number(e.target.value) : null)}
                  className="w-full bg-[#0a0a0a] border border-slate-700 text-slate-200 text-xs h-8 px-2 pr-7 rounded appearance-none cursor-pointer focus:outline-none focus:border-[#3b82f6]"
                >
                  <option value="">Select a process to investigate</option>
                  {sortedProcesses.map(p => <option key={p.pid} value={p.pid}>{p.name} (PID: {p.pid})</option>)}
                </select>
                <ChevronDown size={12} className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 pointer-events-none" />
              </div>
            </div>

            {selectedPid && (
              <div className="space-y-4 animate-in fade-in slide-in-from-top-2 duration-300">
                <div>
                  <div className="text-[9px] font-mono text-slate-500 uppercase tracking-widest mb-2 border-b border-slate-800 pb-1">Section A - Process Profile</div>
                  <div className="grid grid-cols-2 gap-2 mb-2">
                    <Input readOnly value={procName} className={readonlyInput} placeholder="Name" />
                    <Input readOnly value={pid ? `PID: ${pid}` : ''} className={readonlyInput} placeholder="PID" />
                    <Input readOnly value={parentName || (ppid ? `PPID: ${ppid}` : '')} className={readonlyInput} placeholder="Parent" />
                    <Input readOnly value={suspScore} className={readonlyInput} placeholder="Score" />
                    <Input readOnly value={cpuUsage} className={readonlyInput} placeholder="CPU" />
                    <Input readOnly value={memUsage} className={readonlyInput} placeholder="Memory" />
                  </div>
                  <Textarea readOnly value={cmdLine} className={`${readonlyInput} min-h-[40px]`} placeholder="Command Line..." />
                </div>

                <div>
                  <div className="text-[9px] font-mono text-slate-500 uppercase tracking-widest mb-2 border-b border-slate-800 pb-1">Memory Capture</div>
                  <div className="space-y-3">
                    <div>
                      <Label className="text-[9px] text-slate-400 block mb-2">
                        <span className="flex items-center justify-between">
                          <span>Physical Memory Acquisition</span>
                          <span className={`text-[8px] px-1.5 py-0.5 rounded border ${winpmemStatus.available ? 'border-emerald-500/30 text-emerald-400' : 'border-red-500/30 text-red-400'}`}>
                            {winpmemStatus.available ? `${winpmemStatus.tool_name} Found` : 'No Capturer'}
                          </span>

                        </span>
                      </Label>
                      {winpmemStatus.existing_images.length > 0 && (
                        <div className="mb-2 rounded border border-emerald-500/30 bg-emerald-950/20 px-3 py-2 text-[10px] font-mono text-emerald-300">
                          ✓ {winpmemStatus.existing_images.length} image(s) ready — {winpmemStatus.existing_images[0]?.name}
                        </div>
                      )}
                      <button
                        disabled={!winpmemStatus.available || winpmemStatus.acquiring}
                        onClick={async () => {
                          setWinpmemStatus(p => ({ ...p, acquiring: true, progress: 'Starting...' }));
                          try { await fetch(`${API_BASE_URL}/api/memory/acquire-ram`, { method: 'POST' }); } catch (e: any) {
                             setWinpmemStatus(p => ({ ...p, acquiring: false, progress: '' }));
                             setError('Failed to start acquisition: ' + e.message);
                          }
                        }}

                        className={`w-full mt-1 py-2 text-[10px] uppercase font-mono tracking-widest rounded border transition-colors ${!winpmemStatus.available ? 'cursor-not-allowed border-slate-700/40 bg-slate-900/40 text-slate-600' : winpmemStatus.acquiring ? 'cursor-wait border-amber-500/30 bg-amber-950/20 text-amber-400' : 'cursor-pointer border-cyan-500/30 bg-cyan-950/20 text-cyan-400 hover:bg-cyan-900/30'}`}
                      >
                        {winpmemStatus.acquiring ? `⏳ ${winpmemStatus.progress || 'Capturing...'}` : '⚡ Capture Memory'}
                      </button>

                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
          <div className="shrink-0 p-3 border-t border-[rgba(74,113,156,0.18)] bg-[rgba(6,13,24,0.82)]">
            <Button onClick={runAnalysis} disabled={isAnalyzing || isRunningPlugins} className="w-full bg-[linear-gradient(135deg,#00cfff,#4c8fff)] hover:brightness-110 text-[#02111d] border border-cyan-400/30 shadow-[0_0_15px_rgba(0,207,255,0.2)] font-black uppercase tracking-[0.2em] text-xs h-12">
              {isAnalyzing ? <><Loader2 className="mr-2 h-4 w-4 animate-spin" /> Analyzing...</> : isRunningPlugins ? <><Loader2 className="mr-2 h-4 w-4 animate-spin" /> Running Plugins...</> : <>Run Forensic Triage</>}
            </Button>
          </div>
        </div>

        <div className="flex-1 flex flex-col bg-transparent overflow-hidden">
          <div className="shrink-0 flex border-b border-[rgba(74,113,156,0.18)] bg-[rgba(6,13,24,0.82)]">
            {[{ id: 'report', label: 'Assessment Report' }, { id: 'plugins', label: `Plugin Execution${pluginExecLog.length > 0 ? ` (${pluginExecLog.length})` : ''}` }, { id: 'json', label: 'JSON Output' }].map(tab => (
              <button key={tab.id} onClick={() => setActiveTab(tab.id as any)} className={`text-[10px] uppercase font-mono tracking-widest px-6 py-3 border-b-2 transition-colors ${activeTab === tab.id ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-slate-500 hover:text-slate-300'}`}>
                {tab.label}
              </button>
            ))}
            <div className="ml-auto mr-4 flex items-center gap-2">
              {(jsonResult || rawStream) && (
                <button onClick={copyJSON} className="flex gap-1.5 items-center px-3 py-1 bg-slate-900/80 hover:bg-slate-800 text-[9px] uppercase font-mono tracking-widest rounded text-slate-300 border border-slate-700/70">
                  {copied ? <CheckCheck size={12} /> : <Copy size={12} />} {copied ? 'COPIED' : 'COPY JSON'}
                </button>
              )}
            </div>
          </div>
          <div className="flex-1 overflow-y-auto p-4 scrollbar-thin scrollbar-track-transparent scrollbar-thumb-slate-700">
            {!isAnalyzing && !isRunningPlugins && !rawStream && !error && (
              <div className="flex flex-col items-center justify-center h-full opacity-30 select-none">
                <div className="mb-4 flex h-16 w-16 items-center justify-center rounded-2xl border border-slate-700 bg-slate-950/70 text-cyan-300"><span className="material-symbols-outlined text-[30px]">lab_profile</span></div>
                <div className="font-mono uppercase tracking-widest text-[13px] text-slate-300">Awaiting Evidence</div>
              </div>
            )}
            {error && !isAnalyzing && (
              <Alert variant="destructive" className="max-w-3xl mb-4 border-red-900/50 bg-red-900/10 text-red-400"><AlertCircle className="h-4 w-4" /><AlertDescription className="text-xs font-mono">{error}</AlertDescription></Alert>
            )}
            {activeTab === 'report' && (rawStream || jsonResult) && (
              <div className="max-w-4xl space-y-5 animate-in slide-in-from-bottom-2 duration-300">
                {jsonResult && (
                  <div className={`p-5 rounded border flex items-start gap-4 ${assessBg} ${assessBorder}`}>
                    <div className="flex-1">
                      <div className={`text-sm font-bold tracking-widest uppercase font-mono mb-2 ${assessText}`}>{assessLabel}</div>
                      <p className="text-[13px] leading-relaxed text-slate-300">{jsonResult.case_summary}</p>
                    </div>
                  </div>
                )}
                {jsonResult?.observed_facts && jsonResult.observed_facts.length > 0 && (
                  <div className="soc-card rounded">
                    <div className="bg-slate-950/80 px-4 py-2 border-b border-slate-800 text-[10px] uppercase tracking-widest font-mono text-slate-400">Observed Facts</div>
                    <div className="p-4 space-y-1">
                      {jsonResult.observed_facts.map((f, i) => <div key={i} className="text-xs text-slate-300 flex gap-2"><span className="text-blue-500 font-mono flex-shrink-0">{String(i+1).padStart(2,'0')}.</span><span>{f}</span></div>)}
                    </div>
                  </div>
                )}
                {jsonResult?.suspicious_indicators && jsonResult.suspicious_indicators.length > 0 && (
                  <div className="soc-card rounded">
                    <div className="bg-slate-950/80 px-4 py-2 border-b border-slate-800 text-[10px] uppercase tracking-widest font-mono text-rose-400">Suspicious Indicators ({jsonResult.suspicious_indicators.length})</div>
                    <div className="p-4 space-y-3">
                      {jsonResult.suspicious_indicators.map((ind, i) => (
                        <div key={i} className={`border rounded p-3 text-xs ${ind.confidence === 'HIGH' ? 'border-red-600/40 bg-red-900/5' : ind.confidence === 'MEDIUM' ? 'border-amber-500/40 bg-amber-900/5' : 'border-slate-700 bg-slate-800/20'}`}>
                          <div className="flex items-center gap-2 mb-1"><span className={`font-bold font-mono ${ind.confidence === 'HIGH' ? 'text-red-400' : ind.confidence === 'MEDIUM' ? 'text-amber-400' : 'text-emerald-400'}`}>[{ind.confidence}]</span><span className="font-semibold text-slate-200">{ind.indicator}</span></div>
                          <div className="text-slate-400 mb-0.5"><span className="text-slate-500">Evidence: </span>{ind.evidence}</div>
                          <div className="text-slate-400"><span className="text-slate-500">Significance: </span>{ind.why_it_matters}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                {jsonResult?.plugin_details && jsonResult.plugin_details.length > 0 && (
                  <div className="soc-card rounded">
                    <div className="bg-slate-950/80 px-4 py-2 border-b border-slate-800 text-[10px] uppercase tracking-widest font-mono text-cyan-300">Recommended Plugins - Priority Order</div>
                    <div className="p-4 space-y-3">
                      {jsonResult.plugin_details.sort((a,b) => a.priority - b.priority).map((p, i) => (
                        <div key={i} className="border border-slate-800 rounded p-3 text-xs bg-slate-900/30">
                          <div className="flex items-center gap-2 mb-2"><span className={`font-mono text-[9px] font-bold px-2 py-0.5 rounded border ${p.priority === 1 ? 'bg-red-900/20 border-red-600/50 text-red-400' : p.priority === 2 ? 'bg-amber-900/20 border-amber-500/50 text-amber-400' : 'bg-blue-900/20 border-blue-500/50 text-blue-400'}`}>P{p.priority}</span><span className="font-mono text-blue-300 font-semibold">{p.plugin}</span></div>
                          <div className="text-slate-400 mb-0.5"><span className="text-slate-500">Why: </span>{p.why_run}</div>
                          <div className="text-slate-400 mb-0.5"><span className="text-slate-500">Params: </span>{p.target_parameters}</div>
                          <div className="text-slate-400"><span className="text-slate-500">Expects: </span>{p.expected_findings}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                {isAnalyzing && !jsonResult && rawStream && (
                  <div className="bg-[#111111] border border-slate-800 rounded p-4">
                    <pre className="text-xs font-mono text-slate-300 whitespace-pre-wrap">{rawStream}<span className="inline-block w-1.5 h-3.5 bg-blue-500 animate-pulse ml-1 align-text-bottom" /></pre>
                  </div>
                )}
              </div>
            )}
            {activeTab === 'plugins' && (
              <div className="h-full flex flex-col">
                {pluginExecLog.length === 0 ? (
                  <div className="flex flex-col items-center justify-center h-64 opacity-30 select-none">
                    <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl border border-slate-700 bg-slate-950/70 text-cyan-300"><span className="material-symbols-outlined">terminal</span></div>
                    <div className="font-mono uppercase tracking-widest text-sm text-slate-400">Plugins will run after Agent 1 completes</div>
                  </div>
                ) : (
                  <div className="flex-1 flex flex-col overflow-hidden">
                    <div className="shrink-0 mb-4 rounded border border-slate-800 bg-slate-950/50 px-4 py-3 text-[10px] font-mono uppercase tracking-widest text-cyan-300 flex justify-between items-center">
                      <span>Volatility Terminal Matrix · {pluginExecLog.filter(p => p.status === 'done').length}/{pluginExecLog.length} complete</span>
                      <span className="text-slate-500">6 Window Grid View</span>
                    </div>
                    
                    <div className="flex-1 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 overflow-y-auto p-1 scrollbar-thin scrollbar-thumb-slate-700">
                      {/* Ensure we show at least 6 boxes */}
                      {[...Array(Math.max(6, pluginExecLog.length))].map((_, i) => {
                        const entry = pluginExecLog[i];
                        if (!entry) {
                          return (
                            <div key={`empty-${i}`} className="rounded border border-dashed border-slate-800 bg-slate-950/20 h-[300px] flex items-center justify-center">
                              <span className="text-[10px] font-mono uppercase text-slate-700 tracking-widest">Waiting for queue...</span>
                            </div>
                          );
                        }
                        
                        return (
                          <div key={i} className="flex flex-col rounded border border-slate-800 bg-slate-950/40 h-[300px] overflow-hidden">
                            <div className="shrink-0 flex items-center gap-3 border-b border-slate-800 bg-slate-950/80 px-3 py-2">
                              {entry.status === 'pending' && <Clock size={12} className="text-slate-500" />}
                              {entry.status === 'running' && <Loader2 size={12} className="text-blue-400 animate-spin" />}
                              {entry.status === 'done' && <CheckCircle2 size={12} className="text-emerald-500" />}
                              {entry.status === 'error' && <XCircle size={12} className="text-red-500" />}
                              <span className="flex-1 font-mono text-[10px] uppercase tracking-tight text-blue-300 truncate" title={entry.name}>
                                {entry.name.includes('parentchild') ? 'Parent-Child Relationships' :
                                 entry.name.includes('execpath') ? 'Execution Path Analysis' :
                                 entry.name.includes('regmonitor') ? 'Registry Key Monitoring' :
                                 entry.name.includes('codeinjection') ? 'Code Injection Detection' :
                                 entry.name.includes('hollowing') ? 'Process Hollowing Detection' :
                                 entry.name.includes('netactivity') ? 'Network Activity Analysis' :
                                 entry.name.split('.').pop() || entry.name}
                              </span>
                              {entry.status === 'done' && <span className="text-[9px] font-mono text-slate-500">{entry.duration_s?.toFixed(1)}s</span>}
                            </div>
                            <div className="flex-1 bg-black p-2 overflow-hidden flex flex-col">
                              <div className="flex-1 overflow-y-auto scrollbar-thin scrollbar-thumb-slate-800">
                                <pre className="whitespace-pre-wrap text-[10px] font-mono leading-tight text-[#00ff88]">
                                  {entry.output ? (
                                    (() => {
                                      try {
                                        // Try to prettify JSON if it is JSON
                                        const parsed = JSON.parse(entry.output);
                                        return JSON.stringify(parsed, null, 2);
                                      } catch (e) {
                                        return entry.output;
                                      }
                                    })()
                                  ) : entry.error || 'executing'}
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
            {activeTab === 'json' && (
              <div className="max-w-4xl">
                <div className="border border-slate-800 bg-[#111111] rounded overflow-hidden">
                  <div className="p-4 overflow-x-auto">{jsonResult ? <JSONViewer data={jsonResult} /> : rawStream ? <pre className="text-xs font-mono text-slate-300 whitespace-pre-wrap">{rawStream}</pre> : <div className="text-xs text-slate-500 italic font-mono">// Run analysis to see JSON output</div>}</div>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
