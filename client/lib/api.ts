/** Calls to the Python server. */

import type { DumpInfo, ProcessInfo, ScanMetrics } from './ScanContext';

/** The window loads the pages from the same server. `npm run dev` passes the calls on. */
export const API_BASE_URL = window.location.origin;

export async function call<T>(path: string, body?: unknown, method = body === undefined ? 'GET' : 'POST'): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  }).catch(() => {
    throw new Error('The SPECTRA server does not answer. Close the window and start SPECTRA again.');
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

export interface ScanState {
  running: boolean;
  auto_dump: boolean;
  processes: ProcessInfo[];
  dumps: DumpInfo[];
  metrics: ScanMetrics;
}

export const scanAPI = {
  start: () => call<ScanState>('/api/scan/start', {}),
  stop: () => call<ScanState>('/api/scan/stop', {}),
  autoDump: (enabled: boolean) => call<ScanState>('/api/scan/auto-dump', { enabled }),
  reset: () => call<ScanState>('/api/reset', {}),
};

export interface MemoryImage {
  path: string;
  size: number;
  started_at?: string;
}

export const memoryAPI = {
  dump: (pid: number) => call<DumpInfo>('/api/memory/dump', { pid }),
  image: () => call<{ tool: string; capturing: boolean; image: MemoryImage | null }>('/api/memory/image'),
  captureRam: () => call<{ path: string }>('/api/memory/acquire-ram', {}),
};

export const reportAPI = {
  export: (caseId: string) => call<{ path: string }>('/api/forensics/report', { case_id: caseId }),
};

export interface LLMConfig {
  provider: string;
  model: string;
  base_url: string;
  ready: boolean;
  problem: string;
  providers: string[];
  default_local_url: string;
  saved_keys: string[];
  sends_data_off_host: boolean;
}

export const llmAPI = {
  get: () => call<LLMConfig>('/api/llm/config'),
  save: (settings: { provider: string; model: string; base_url: string; apiKey?: string }) =>
    call<LLMConfig>('/api/llm/config', settings),
  deleteKey: (provider: string) => call<LLMConfig>(`/api/llm/key?provider=${provider}`, undefined, 'DELETE'),
};
