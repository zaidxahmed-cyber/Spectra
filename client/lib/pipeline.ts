/** Shared pieces of the two agent pages: event streams and verdict labels. */

export type RawLabel = 'MALICIOUS' | 'SUSPICIOUS' | 'INCONCLUSIVE' | 'BENIGN' | 'NO_VERDICT';

export interface VerdictResult {
  case_id: string;
  saved_to: string;
  error: string;
  decision: { raw_label: RawLabel; model_text: string; lenient: string; strict: string };
  risk_score: number | null;
  verdict: Record<string, any>;
  attack_stage: { stage: string; derived_from: any[] };
  llm: {
    provider: string;
    model_requested: string;
    model_returned: string;
    prompt_tokens: number | null;
    completion_tokens: number | null;
    cost_usd: number | null;
    latency_s: number;
  };
  latency: { steps_s: Record<string, number>; pipeline_s: number; definition: string };
  redacted: Record<string, number>;
  instruction_like_text: any[];
}

/** The result of one check, as server/pipeline/checks.py returns it. */
export interface CheckRecord {
  status: 'ok' | 'failed' | 'not_run';
  title?: string;
  source?: string | null;
  proxy?: boolean;
  summary?: string;
  findings?: any[];
  command?: string;
  error?: string;
  duration_s?: number;
  fallback_reason?: string;
}

/** Read a server-sent event stream. An error event becomes an exception. */
export async function readEvents(response: Response, onEvent: (event: any) => void): Promise<void> {
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body?.error || `HTTP ${response.status}`);
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error('The server sent no data');
  const decoder = new TextDecoder();
  let buffer = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) return;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split('\n');
    buffer = lines.pop() || '';
    for (const line of lines) {
      if (!line.startsWith('data: ')) continue;
      const data = line.slice(6).trim();
      if (!data || data === '[DONE]') continue;
      const event = JSON.parse(data);
      if (event.type === 'error') throw new Error(event.error);
      onEvent(event);
    }
  }
}

const RED = { bg: 'bg-red-900/10', border: 'border-red-600/50', text: 'text-red-500' };
const AMBER = { bg: 'bg-amber-900/10', border: 'border-amber-500/50', text: 'text-amber-500' };
const GREEN = { bg: 'bg-emerald-900/10', border: 'border-emerald-500/50', text: 'text-emerald-500' };
const GREY = { bg: 'bg-slate-800/20', border: 'border-slate-600/50', text: 'text-slate-400' };

/** Each label keeps its own look, so an uncertain answer never looks like a certain one. */
export function labelStyles(label?: string) {
  switch (label) {
    case 'MALICIOUS': return { label: '⚠ MALICIOUS', ...RED };
    case 'SUSPICIOUS': return { label: '⚡ SUSPICIOUS', ...AMBER };
    case 'INCONCLUSIVE': return { label: '? INCONCLUSIVE', ...GREY };
    case 'BENIGN': return { label: '✓ BENIGN', ...GREEN };
    default: return { label: 'NO VERDICT', ...GREY };
  }
}

/** Triage bands of server/pipeline/triage.py. */
export function bandStyle(band: string) {
  switch (band) {
    case 'potentially_malicious': return { label: 'potentially malicious', color: '#f87171' };
    case 'suspicious': return { label: 'suspicious', color: '#fbbf24' };
    case 'benign': return { label: 'benign', color: '#34d399' };
    default: return { label: 'unknown', color: '#94a3b8' };
  }
}

export function riskText(score?: number | null) {
  return score === null || score === undefined ? 'risk score not given' : `risk score ${score} / 100`;
}

/** Agent 1 gives a first impression in its own words, not a verdict label. */
export function assessmentStyles(text?: string) {
  const value = (text || '').toUpperCase();
  if (value.startsWith('POTENTIALLY MALICIOUS')) return { label: '⚠ POTENTIALLY MALICIOUS', ...RED };
  if (value.startsWith('SUSPICIOUS')) return { label: '⚡ SUSPICIOUS', ...AMBER };
  if (value.startsWith('LIKELY BENIGN')) return { label: '✓ LIKELY BENIGN', ...GREEN };
  return { label: '? INCONCLUSIVE', ...GREY };
}

export function sourceLabel(entry: { source?: string | null; proxy?: boolean }) {
  if (entry.source === 'memory_image') return 'MEMORY IMAGE';
  if (entry.source === 'process_dump') return 'PROCESS MEMORY';
  if (entry.source === 'live_host') return entry.proxy ? 'LIVE PROXY' : 'LIVE HOST';
  return 'NO RESULT';
}

const ALL_CHECKS = ['spectra_parentchild', 'spectra_execpath', 'spectra_regmonitor', 'spectra_codeinjection', 'spectra_hollowing', 'spectra_netactivity'];

/** Agent 1's checks first, then the rest if the user wants all of them. The server uses the same order. */
export function checksFor(chosen: string[], all: boolean) {
  return all ? [...chosen, ...ALL_CHECKS.filter(name => !chosen.includes(name))] : chosen;
}

export function findingColor(severity?: string) {
  return severity === 'HIGH' ? '#f87171' : severity === 'MEDIUM' ? '#fbbf24' : '#cbd5e1';
}

/** Everything a check says about a finding besides its severity and reason. */
export function findingDetail(finding: Record<string, any>) {
  return Object.entries(finding)
    .filter(([key, value]) => !['pid', 'name', 'severity', 'reason'].includes(key) && value !== '' && value !== null && typeof value !== 'boolean')
    .map(([key, value]) => (key === 'detail' ? value : `${key.replace(/_/g, ' ')}: ${value}`))
    .join(', ');
}
