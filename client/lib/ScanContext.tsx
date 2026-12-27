import React, { createContext, ReactNode, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import io, { Socket } from 'socket.io-client';
import type { VerdictResult } from './pipeline';
import { API_BASE_URL, ScanState, scanAPI } from './api';

export interface ProcessInfo {
  pid: number;
  name: string;
  path: string;
  commandLine: string;
  ppid: number;
  parentName: string;
  owner: string;
  cpuUsage: number;
  memoryUsage: number;
  createTime: string | null;
  firstSeenAt: string;
  status: 'running' | 'exited';
  isNewProcess: boolean;
  digitalSignature: string;
  isSpectra: boolean;
  suspicionScore: number;
  triggeredCriteria: string[];
  classification: string;
  networkConnections: { local: string; remote: string; status: string }[];
}

export interface DumpInfo {
  pid: number;
  name: string;
  path: string;
  size: number;
  sha256: string;
  method: string;
  timestamp: string;
  source: 'manual' | 'automatic' | 'triage';
}

export interface ScanMetrics {
  processes: number;
  flagged: number;
  dumps: number;
}

export interface TimelineEvent {
  time: string;
  color: string;
  title: string;
  detail: string;
}

export interface ForensicsState {
  selectedPid: number | null;
  jsonResult: any | null;
  rawStream: string;
}

export interface VerdictState {
  caseId: string;
  dfirReport: string;
  result: VerdictResult | null;
  rawStream: string;
  autoRunSequence: boolean;
}

const EMPTY_VERDICT: VerdictState = { caseId: '', dfirReport: '', result: null, rawStream: '', autoRunSequence: false };
const LOG_COLORS: Record<string, string> = { info: '#22d3ee', warning: '#fbbf24', error: '#f87171' };

interface ScanContextType {
  socket: Socket | null;
  scanning: boolean;
  autoDump: boolean;
  serverError: string;
  processes: ProcessInfo[];
  dumps: DumpInfo[];
  metrics: ScanMetrics;
  timeline: TimelineEvent[];
  addTimeline: (color: string, title: string, detail: string) => void;
  startScan: () => Promise<void>;
  stopScan: () => Promise<void>;
  setAutoDump: (enabled: boolean) => Promise<void>;
  forensicsState: ForensicsState;
  setForensicsState: React.Dispatch<React.SetStateAction<ForensicsState>>;
  verdictState: VerdictState;
  setVerdictState: React.Dispatch<React.SetStateAction<VerdictState>>;
}

const ScanContext = createContext<ScanContextType | undefined>(undefined);

export function ScanProvider({ children }: { children: ReactNode }) {
  const [socket, setSocket] = useState<Socket | null>(null);
  const [scanning, setScanning] = useState(false);
  const [autoDump, setAutoDumpFlag] = useState(false);
  const [serverError, setServerError] = useState('');
  const [processes, setProcesses] = useState<ProcessInfo[]>([]);
  const [dumps, setDumps] = useState<DumpInfo[]>([]);
  const [metrics, setMetrics] = useState<ScanMetrics>({ processes: 0, flagged: 0, dumps: 0 });
  const [timeline, setTimeline] = useState<TimelineEvent[]>([]);
  const [forensicsState, setForensicsState] = useState<ForensicsState>({ selectedPid: null, jsonResult: null, rawStream: '' });
  const [verdictState, setVerdictState] = useState<VerdictState>(EMPTY_VERDICT);

  const addTimeline = useCallback((color: string, title: string, detail: string) => {
    const time = new Date().toLocaleTimeString('en-GB');
    setTimeline((prev) => [...prev, { time, color, title, detail }].slice(-200));
  }, []);

  const apply = useCallback((state: ScanState) => {
    setScanning(state.running);
    setAutoDumpFlag(state.auto_dump);
    setProcesses(state.processes);
    setDumps(state.dumps);
    setMetrics(state.metrics);
    setServerError('');
  }, []);

  // Every button goes through here, so a failed call is always shown.
  const run = useCallback(async (step: () => Promise<ScanState>) => {
    try {
      apply(await step());
    } catch (e: any) {
      setServerError(e.message);
    }
  }, [apply]);

  const startScan = useCallback(() => run(scanAPI.start), [run]);
  const stopScan = useCallback(() => run(scanAPI.stop), [run]);
  const setAutoDump = useCallback((enabled: boolean) => run(() => scanAPI.autoDump(enabled)), [run]);

  useEffect(() => {
    const connection = io(API_BASE_URL, { transports: ['websocket'] });
    connection.on('process_detected', (process: ProcessInfo) => {
      setProcesses((prev) => [process, ...prev.filter((p) => p.pid !== process.pid)]);
    });
    connection.on('processes', (data: { processes: ProcessInfo[]; metrics: ScanMetrics }) => {
      setProcesses(data.processes);
      setMetrics(data.metrics);
    });
    connection.on('metrics', setMetrics);
    connection.on('dump_created', (dump: DumpInfo) => setDumps((prev) => [dump, ...prev.filter((d) => d.path !== dump.path)]));
    connection.on('activity_log', (entry: { message: string; level: string }) => {
      addTimeline(LOG_COLORS[entry.level] || LOG_COLORS.info, entry.level === 'info' ? 'SPECTRA' : entry.level.toUpperCase(), entry.message);
    });
    connection.on('connect_error', () => setServerError('No live connection to the SPECTRA server. Trying again.'));
    connection.on('connect', () => setServerError(''));
    setSocket(connection);
    // A new window starts a new session. The scan runs until the user stops it.
    run(async () => {
      await scanAPI.reset();
      return scanAPI.start();
    });
    return () => { connection.disconnect(); };
  }, [addTimeline, run]);

  const value = useMemo(() => ({
    socket, scanning, autoDump, serverError, processes, dumps, metrics, timeline, addTimeline, startScan, stopScan, setAutoDump,
    forensicsState, setForensicsState, verdictState, setVerdictState,
  }), [socket, scanning, autoDump, serverError, processes, dumps, metrics, timeline, addTimeline, startScan, stopScan, setAutoDump,
    forensicsState, verdictState]);

  return <ScanContext.Provider value={value}>{children}</ScanContext.Provider>;
}

export const useScanContext = () => {
  const context = useContext(ScanContext);
  if (!context) throw new Error('useScanContext must be used within a ScanProvider');
  return context;
};
