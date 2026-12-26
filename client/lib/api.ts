/**
 * API Service Layer for SPECTRA Backend Communication
 */

const API_BASE_URL =
  import.meta.env.VITE_API_URL ||
  (typeof window !== 'undefined' && window.location?.origin ? window.location.origin : 'http://127.0.0.1:5001');

// HTTP API Client
class APIClient {
  private baseURL: string;

  constructor(baseURL: string) {
    this.baseURL = baseURL;
  }

  private async request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    const url = `${this.baseURL}${endpoint}`;
    const response = await fetch(url, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...options.headers,
      },
    });

    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: 'Request failed' }));
      throw new Error(error.error || `HTTP ${response.status}`);
    }

    return response.json();
  }

  async get<T>(endpoint: string): Promise<T> {
    return this.request<T>(endpoint, { method: 'GET' });
  }

  async post<T>(endpoint: string, data?: any): Promise<T> {
    return this.request<T>(endpoint, {
      method: 'POST',
      body: data ? JSON.stringify(data) : undefined,
    });
  }
}

const apiClient = new APIClient(API_BASE_URL);

// Scan API
export const scanAPI = {
  start: () => apiClient.post<{ status: string; iteration: number; timestamp: string; processes?: any[] }>('/api/scan/start'),
  stop: () => apiClient.post<{ status: string }>('/api/scan/stop'),
  getStatus: () => apiClient.get<{
    isRunning: boolean;
    iteration: number;
    metrics: any;
    progress: any;
    lastScanTime: string | null;
  }>('/api/scan/status'),
};

// Process API
export const processAPI = {
  getAll: () => apiClient.get<{ processes: any[] }>('/api/processes'),
};

// Dumps API
export const dumpsAPI = {
  getAll: () => apiClient.get<{ dumps: any[]; count: number }>('/api/memory/dumps'),
};

// Metrics API
export const metricsAPI = {
  get: () => apiClient.get<any>('/api/metrics'),
};

// Activity Log API
export const activityLogAPI = {
  get: () => apiClient.get<{ log: any[] }>('/api/activity-log'),
};

// Secrets API
export const secretsAPI = {
  // OpenAI — primary provider
  openAIStatus: () => apiClient.get<{ saved: boolean }>('/api/secrets/openai/status'),
  saveOpenAIKey: (apiKey: string) =>
    apiClient.post<{ status: string; saved: boolean }>('/api/secrets/openai', { apiKey }),
  clearOpenAIKey: () => apiClient.post<{ status: string; saved: boolean }>('/api/secrets/openai/clear'),
  // Legacy Anthropic aliases for backward compatibility
  anthropicStatus: () => apiClient.get<{ saved: boolean }>('/api/secrets/openai/status'),
  saveAnthropicKey: (apiKey: string) =>
    apiClient.post<{ status: string; saved: boolean }>('/api/secrets/openai', { apiKey }),
  clearAnthropicKey: () => apiClient.post<{ status: string; saved: boolean }>('/api/secrets/openai/clear'),
};

export interface LLMConfig {
  provider: string;
  model: string;
  base_url: string;
  ready: boolean;
  problem: string;
  providers: string[];
  default_local_url: string;
  sends_data_off_host: boolean;
}

export const llmAPI = {
  get: () => apiClient.get<LLMConfig>('/api/llm/config'),
  save: (settings: { provider: string; model: string; base_url: string; apiKey?: string }) =>
    apiClient.post<LLMConfig>('/api/llm/config', settings),
};

// Health Check
export const healthAPI = {
  check: () => apiClient.get<{ status: string; timestamp: string; version: string }>('/api/health'),
};

export { API_BASE_URL, apiClient };
