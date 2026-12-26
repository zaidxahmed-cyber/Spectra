import React, { createContext, useContext, useEffect, useState, ReactNode, useCallback, useMemo, useRef } from 'react';
import type { VerdictResult } from './pipeline';
import io from 'socket.io-client';
import { API_BASE_URL } from './api';

// Define the data structures
export interface ProcessInfo {
  pid: number;
  name: string;
  path: string;
  score: number;
  suspicionScore: number;
  cpuUsage: number;
  memoryUsage: number;
  label: string;
  classification?: string;
  attack_stage?: string;
  owner?: string;
  ppid?: number;
  commandLine?: string;
  createTime?: string | null;
  firstSeenAt?: string;
  lastSeenAt?: string;
  architecture?: string;
  networkConnections?: Array<{
    local: string;
    remote: string;
    status: string;
    family?: string;
    type?: string;
  }>;
  reasons: string[];
  unusualName?: boolean;
  highResourceUsage?: boolean;
  unusualNetworkActivity?: boolean;
  unusualNameStatus?: string;
  highResourceUsageStatus?: string;
  unusualNetworkActivityStatus?: string;
  triggeredCriteria?: string[];
  isCapturedInSession?: boolean;
  isNewProcess?: boolean;
  timestamp?: string;
}

export interface DumpInfo {
  pid: number;
  name: string;
  dump_path: string;
  status: string;
  method?: string;
  timestamp?: string;
  size?: number;
  sha256?: string;
  // Forensic detail fields
  ppid?: number;
  commandLine?: string;
  parent_context?: string;
  loaded_modules?: string[];
  architecture?: string;
  path?: string;
  isNewDump?: boolean;
  source?: string;
}

export interface FeatureInfo {
  pid: number;
  name: string;
  file_path?: string;
  extracted_patterns?: any;
  behavioral_categories?: any;
  semantic_translation?: any;
  classification?: string;
  label?: string;
  score?: number;
  reasons?: string[];
  volatility_features?: any;
  mitre_techniques?: any[];
  explained_features?: string[];
  attack_stage?: string;
  dump_path?: string;
  timestamp?: string;
}

export interface ScanMetrics {
  processes: number;
  suspicious: number;
  dumps: number;
}

export interface TimelineEvent {
  time: string;
  color: string;
  title: string;
  detail: string;
}

export interface ScanPhase {
  label: string;
  percentage: number;
  status: string;
  message: string;
}

export interface ScanPhases {
  wmi_scan: ScanPhase;
  proc_dump: ScanPhase;
  volatility_analysis: ScanPhase;
}

export interface ForensicsState {
  selectedPid: number | null;
  procDetails: string;
  dumpDetails: string;
  plugins: string;
  extraContext: string;
  jsonResult: any | null;
  rawStream: string;
}

export interface VerdictState {
  caseId: string;
  selectedPid: number | null;
  procInfo: string;
  parentProc: string;
  exePath: string;
  cmdLine: string;
  dllList: string;
  memFindings: string;
  netConns: string;
  dfirAssessment: string;
  dfirReport: string;
  extraNotes: string;
  result: VerdictResult | null;
  rawStream: string;
  autoRunSequence: boolean;
  // Plugin results from plugin_start.py (keyed by plugin name)
  pluginResults: Record<string, any>;
  // Whether plugin execution is in progress
  pluginsRunning: boolean;
}

// Ensure the socket connects to the right port depending on environment
const SOCKET_URL = import.meta.env.VITE_API_BASE_URL || API_BASE_URL || 'http://127.0.0.1:5000';

interface ScanContextType {
  socket: any;
  scanning: boolean;
  setScanning: (s: boolean) => void;
  userStopped: boolean;
  setUserStopped: (s: boolean) => void;
  processes: ProcessInfo[];
  setProcesses: React.Dispatch<React.SetStateAction<ProcessInfo[]>>;
  dumps: DumpInfo[];
  setDumps: React.Dispatch<React.SetStateAction<DumpInfo[]>>;
  features: FeatureInfo[];
  setFeatures: React.Dispatch<React.SetStateAction<FeatureInfo[]>>;
  metrics: ScanMetrics;
  setMetrics: React.Dispatch<React.SetStateAction<ScanMetrics>>;
  timeline: TimelineEvent[];
  addTimeline: (event: TimelineEvent) => void;
  logs: any[];
  trendData: any[];
  scanProgress: number;
  scanTimeRemaining: number | string;
  scanPhases: ScanPhases;
  resetScanState: () => void;
  forensicsState: ForensicsState;
  setForensicsState: React.Dispatch<React.SetStateAction<ForensicsState>>;
  verdictState: VerdictState;
  setVerdictState: React.Dispatch<React.SetStateAction<VerdictState>>;
  syncDumps: () => Promise<any>;
}

interface ScanActionsContextType {
  setScanning: (s: boolean) => void;
}

const ScanContext = createContext<ScanContextType | undefined>(undefined);
const ScanActionsContext = createContext<ScanActionsContextType | undefined>(undefined);

const INITIAL_PHASES: ScanPhases = {
  wmi_scan: { label: 'Process Enumeration', percentage: 0, status: 'idle', message: '' },
  proc_dump: { label: 'Memory Dump', percentage: 0, status: 'idle', message: '' },
  volatility_analysis: { label: 'Feature Extraction', percentage: 0, status: 'idle', message: '' }
};

const INITIAL_VERDICT_STATE: VerdictState = {
  caseId: '', selectedPid: null, procInfo: '', parentProc: '', exePath: '', cmdLine: '',
  dllList: '', memFindings: '', netConns: '', dfirAssessment: '', dfirReport: '',
  extraNotes: '', result: null, rawStream: '', autoRunSequence: false,
  pluginResults: {}, pluginsRunning: false
};

export function ScanProvider({ children }: { children: ReactNode }) {
  const [socket, setSocket] = useState<any>(null);
  const [scanning, setScanning] = useState(false);
  const [userStopped, setUserStopped] = useState(false);

  // Stored state
  const [processes, setProcesses] = useState<ProcessInfo[]>([]);
  const [dumps, setDumps] = useState<DumpInfo[]>([]);
  const [features, setFeatures] = useState<FeatureInfo[]>([]);
  const [_metricsOverride, setMetrics] = useState<ScanMetrics>({ processes: 0, suspicious: 0, dumps: 0 });

  const [timeline, setTimeline] = useState<TimelineEvent[]>([]);
  const [logs, setLogs] = useState<any[]>([]);
  const [trendData, setTrendData] = useState<any[]>(Array.from({ length: 60 }, () => ({ suspicious: 0, benign: 0 })));

  // Progress tracking
  const [scanProgress, setScanProgress] = useState(0);
  const [scanTimeRemaining, setScanTimeRemaining] = useState<number | string>("--");
  const [scanPhases, setScanPhases] = useState<ScanPhases>(INITIAL_PHASES);
  const [sessionStartTime, setSessionStartTime] = useState<number | null>(null);

  const scanningRef = useRef(false);

  // Agent States
  const [forensicsState, setForensicsState] = useState<ForensicsState>({
    selectedPid: null, procDetails: '', dumpDetails: '', plugins: '', extraContext: '', jsonResult: null, rawStream: ''
  });
  const [verdictState, setVerdictState] = useState<VerdictState>(INITIAL_VERDICT_STATE);

  // Full date+time helper for timeline labels
  const nowLabel = () =>
    new Date().toLocaleString('en-GB', {
      day: '2-digit', month: '2-digit', year: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
    });

  const addTimeline = useCallback((event: TimelineEvent) => {
    setTimeline(prev => [...prev, event].slice(-200));
  }, []);

  const resetScanState = useCallback(() => {
    setScanning(false);
    setProcesses([]);
    setDumps([]);
    setFeatures([]);
    setMetrics({ processes: 0, suspicious: 0, dumps: 0 });
    setTimeline([]);
    setLogs([]);
    setTrendData(Array.from({ length: 60 }, () => ({ suspicious: 0, benign: 0 })));
    setScanProgress(0);
    setScanTimeRemaining("--");
    setScanPhases(INITIAL_PHASES);
    setForensicsState({ selectedPid: null, procDetails: '', dumpDetails: '', plugins: '', extraContext: '', jsonResult: null, rawStream: '' });
    setVerdictState(INITIAL_VERDICT_STATE);
  }, []);

  useEffect(() => {
    resetScanState();
    fetch(`${SOCKET_URL}/api/reset`, { method: 'POST' }).catch(() => undefined);
  }, [resetScanState]);

  useEffect(() => {
    scanningRef.current = scanning;
  }, [scanning]);

  useEffect(() => {
    const newSocket = io(SOCKET_URL, {
      path: '/socket.io',
      transports: ['websocket'],
      reconnection: true
    });
    setSocket(newSocket);

    // -- Lifecycle Events --
    newSocket.on('scan_started', (data: any) => {
      setScanning(true);
      const now = Date.now();
      setSessionStartTime(now);
      const preCollected = (Array.isArray(data?.processes) ? data.processes : []).map((p: any) => ({
        ...p,
        isCapturedInSession: false,
        isNewProcess: false  // Pre-collected processes are not "new"
      }));
      setProcesses(preCollected);
      setDumps((Array.isArray(data?.dumps) ? data.dumps : []).map((dump: any) => ({ ...dump, isNewDump: false })));
      setFeatures(Array.isArray(data?.features) ? data.features : []);
      setMetrics((prev) => ({
        ...prev,
        processes: data?.metrics?.processes_collected ?? preCollected.length ?? prev.processes,
        dumps: data?.metrics?.dumps_success ?? prev.dumps,
      }));
      setScanProgress(0);
      setScanTimeRemaining("--");
      setScanPhases({
        wmi_scan: { label: 'Process Enumeration', percentage: 0, status: 'running', message: '' },
        proc_dump: { label: 'Memory Dump', percentage: 0, status: 'idle', message: '' },
        volatility_analysis: { label: 'Feature Extraction', percentage: 0, status: 'idle', message: '' }
      });
      addTimeline({
        time: new Date().toLocaleString('en-GB', { day: '2-digit', month: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }),
        color: '#34d399',
        title: 'Scan Started',
        detail: `Background telemetry active | ${preCollected.length} pre-collected process candidate(s) available for dump orchestration`,
      });
    });

    newSocket.on('scan_complete', (data: any) => {
      setScanning(false);
      setScanProgress(100);
      setScanTimeRemaining(0);
      addTimeline({
        time: new Date().toLocaleString('en-GB', { day: '2-digit', month: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }),
        color: '#f97316',
        title: data?.stopped ? 'Scan Stopped' : 'Scan Complete',
        detail: `Processes: ${data?.metrics?.processes_collected ?? 0} | Dumps: ${data?.metrics?.dumps_success ?? 0}`,
      });
    });

    // -- Progress Updates --
    newSocket.on('progress_update', (data: any) => {
      if (data.percentage !== undefined) setScanProgress(data.percentage);
      if (data.remaining_seconds !== undefined) setScanTimeRemaining(data.remaining_seconds);
      if (data.phases) {
        setScanPhases((prev) => ({ ...prev, ...data.phases }));
      }
    });

    // -- Collect Events --
    newSocket.on('process_detected', (data: any) => {
       if (!data || !data.pid) return;
       setProcesses(prev => {
          const exists = prev.find(p => p.pid === data.pid);
          if (exists) return prev.map(p => p.pid === data.pid ? { ...p, ...data } : p);
          
          // Mark as newly detected if scanning and it's a new process
          const isNewProcess = data.isNewProcess ?? scanningRef.current;
          const isCapturedInSession = isNewProcess;
          return [{ ...data, isCapturedInSession, isNewProcess }, ...prev];
       });
    });

    newSocket.on('process_collected', (data: any) => {
      if (!data || !data.pid) return;
      setProcesses(prev => {
        const exists = prev.find(p => p.pid === data.pid);
        if (exists) {
          return prev.map(p => p.pid === data.pid ? { ...p, ...data } : p);
        }
        // Mark as newly detected if scanning
        const isNewProcess = data.isNewProcess ?? false;
        const isCapturedInSession = isNewProcess;
        return [{ ...data, isCapturedInSession, isNewProcess }, ...prev];
      });
    });

    newSocket.on('analysis_complete', (data: any) => {
      if (!data || !data.pid || !scanningRef.current) return;
      const isSusp = data.label === 'suspicious';

      setProcesses(prev => {
        const exists = prev.find(p => p.pid === data.pid);
        if (exists) return prev.map(p => p.pid === data.pid ? { ...p, ...data } : p);
        return [data, ...prev];
      });

      setFeatures(prev => {
        const exists = prev.find(f => f.pid === data.pid);
        if (exists) return prev.map(f => f.pid === data.pid ? { ...f, ...data } : f);
        return [data, ...prev];
      });

      setTrendData(prev => {
        return [...prev.slice(1), { suspicious: isSusp ? 1 : 0, benign: isSusp ? 0 : 1 }];
      });

       addTimeline({
        time: new Date().toLocaleString('en-GB', { day: '2-digit', month: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }),
        color: isSusp ? '#ef4444' : data.label === 'failed' ? '#f97316' : '#64748b',
        title: `${isSusp ? 'Feature Extraction Complete' : 'Process Analysis Complete'}: ${data.name || 'Unknown'}`,
        detail: `PID: ${data.pid} | Score: ${Math.round(data.score || 0)} | Stage: ${data.attack_stage || 'benign'} | Type: ${data.label || 'benign'}`,
      });
    });

    newSocket.on('dump_created', (data: any) => {
       if (!data || !data.pid) return;
       setDumps(prev => {
         const next = prev.filter(d => !(d.pid === data.pid && d.dump_path === data.dump_path));
         return [{ ...data, isNewDump: true }, ...next];
       });
       setMetrics(prev => ({ ...prev, dumps: Math.max(prev.dumps, 1) }));
       addTimeline({
         time: new Date().toLocaleString('en-GB', { day: '2-digit', month: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }),
         color: '#60a5fa',
         title: `Memory Dump Captured: ${data.name || 'Unknown'}`,
         detail: `PID: ${data.pid} | Method: ${data.method || 'ProcDump'} | Architecture: ${data.architecture || 'unknown'} | Modules: ${data.loaded_modules?.length ?? 0}`,
       });
    });

    newSocket.on('features_extracted', (data: any) => {
       if (!data) return;
       setFeatures(prev => {
          const exists = prev.find(f => f.pid === data.pid);
          if (exists) return prev.map(f => f.pid === data.pid ? { ...f, ...data } : f);
          return [data, ...prev];
       });
    });

    newSocket.on('metrics_update', (data: any) => {
      if (!data) return;
      setMetrics(prev => ({
        ...prev,
        processes: data.processes_collected ?? prev.processes,
        dumps: data.dumps_success ?? prev.dumps,
      }));
    });

    newSocket.on('activity_log', (entry: any) => {
      setLogs(prev => [entry, ...prev].slice(0, 100));
    });

    return () => {
      newSocket.disconnect();
    };
  }, [addTimeline, resetScanState]);

  // Handle app close/cleanup
  useEffect(() => {
    const handleBeforeUnload = async () => {
      // Call backend cleanup endpoint to clear session data
      try {
        await fetch(`${SOCKET_URL}/api/session/cleanup`, { method: 'POST' });
      } catch (e) {
        // Silently fail if backend is unavailable
      }
      // Also reset local state
      resetScanState();
    };

    window.addEventListener('beforeunload', handleBeforeUnload);
    return () => {
      window.removeEventListener('beforeunload', handleBeforeUnload);
    };
  }, [resetScanState]);

  const syncDumps = useCallback(async () => {
    try {
      const resp = await fetch(`${API_BASE_URL}/api/dumps/sync`, { method: 'POST' });
      const data = await resp.json();
      if (data.dumps) {
        setDumps(data.dumps);
      }
      return data;
    } catch (e) {
      console.error("Failed to sync dumps:", e);
      throw e;
    }
  }, []);

  // Always derive from actual arrays so counts never decrease on page switch
  const metrics = useMemo(() => ({
    processes: Math.max(_metricsOverride.processes, processes.length),
    suspicious: _metricsOverride.suspicious,
    dumps: Math.max(_metricsOverride.dumps, dumps.length),
  }), [_metricsOverride, processes.length, dumps.length]);

  const scanContextValue = useMemo(() => ({
    socket,
    scanning,
    setScanning,
    userStopped,
    setUserStopped,
    processes,
    setProcesses,
    dumps,
    setDumps,
    features,
    setFeatures,
    metrics,
    setMetrics,
    timeline,
    addTimeline,
    logs,
    trendData,
    scanProgress,
    scanTimeRemaining,
    scanPhases,
    resetScanState,
    forensicsState,
    setForensicsState,
    verdictState,
    setVerdictState,
    syncDumps
  }), [
    socket,
    scanning,
    userStopped,
    processes,
    dumps,
    features,
    metrics,
    timeline,
    addTimeline,
    logs,
    trendData,
    scanProgress,
    scanTimeRemaining,
    scanPhases,
    resetScanState,
    forensicsState,
    setForensicsState,
    verdictState,
    setVerdictState,
    syncDumps
  ]);

  const scanActionsValue = useMemo(() => ({
    setScanning,
  }), []);

  return (
    <ScanActionsContext.Provider value={scanActionsValue}>
      <ScanContext.Provider value={scanContextValue}>
        {children}
      </ScanContext.Provider>
    </ScanActionsContext.Provider>
  );
}

export const useScanContext = () => {
  const context = useContext(ScanContext);
  if (!context) {
    throw new Error('useScanContext must be used within a ScanProvider');
  }
  return context;
};

export const useScanActions = () => {
  const context = useContext(ScanActionsContext);
  if (!context) {
    throw new Error('useScanActions must be used within a ScanProvider');
  }
  return context;
};
