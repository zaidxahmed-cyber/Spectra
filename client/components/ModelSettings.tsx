import { useEffect, useState } from 'react';
import { Input } from '@/components/ui/input';
import { LLMConfig, llmAPI } from '@/lib/api';

const inputClass = '!bg-[rgba(4,12,28,0.8)] !border-[rgba(6,182,212,0.18)] !text-slate-200 !text-xs !rounded-lg';
const MODEL_HINT: Record<string, string> = { openai: 'gpt-4o-mini', anthropic: 'claude-haiku-5-5', local: 'llama3.1:8b' };

/** Chooses the model both agents use, and says whether evidence leaves this computer. */
export default function ModelSettings() {
  const [saved, setSaved] = useState<LLMConfig | null>(null);
  const [provider, setProvider] = useState('openai');
  const [model, setModel] = useState('');
  const [baseUrl, setBaseUrl] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [message, setMessage] = useState('');

  const show = (config: LLMConfig) => {
    setSaved(config);
    setProvider(config.provider);
    setModel(config.model);
    setBaseUrl(config.base_url);
  };

  useEffect(() => {
    llmAPI.get().then(show).catch((e) => setMessage(e.message));
  }, []);

  const save = async () => {
    try {
      show(await llmAPI.save({ provider, model, base_url: baseUrl, apiKey: apiKey.trim() || undefined }));
      setApiKey('');
      setMessage('Saved');
    } catch (e: any) {
      setMessage(e.message);
    }
  };

  const removeKey = async () => {
    try {
      const config = await llmAPI.deleteKey(provider);
      show(config);
      setMessage(config.saved_keys.includes(provider) ? 'The key is in the .env file. Remove it there.' : 'Key deleted');
    } catch (e: any) {
      setMessage(e.message);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <select aria-label="Model provider" value={provider}
        onChange={(e) => { setProvider(e.target.value); setModel(''); setBaseUrl(''); setMessage(''); }}
        style={{ background: 'rgba(4,12,28,0.85)', border: '1px solid rgba(6,182,212,0.2)', borderRadius: 6, color: '#e2f4ff', fontSize: 12, padding: '7px 10px' }}>
        <option value="openai">OpenAI</option>
        <option value="anthropic">Anthropic</option>
        <option value="local">Local (Ollama or compatible)</option>
      </select>
      <Input aria-label="Model name" value={model} onChange={(e) => setModel(e.target.value)} className={inputClass} placeholder={`Model, e.g. ${MODEL_HINT[provider]}`} />
      {provider === 'local' && (
        <Input aria-label="Server address" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} className={inputClass} placeholder={saved?.default_local_url || 'Server address'} />
      )}
      {provider !== 'local' && (
        <Input aria-label="API key" type="password" autoComplete="off" value={apiKey} onChange={(e) => setApiKey(e.target.value)} className={inputClass} placeholder="API key (empty keeps the saved one)" />
      )}
      <button onClick={save} style={{ padding: '7px 10px', fontSize: 11, fontWeight: 700, letterSpacing: '0.12em', textTransform: 'uppercase', color: '#22d3ee', background: 'rgba(6,182,212,0.12)', border: '1px solid rgba(6,182,212,0.4)', borderRadius: 8, cursor: 'pointer' }}>
        Save model
      </button>
      {saved?.saved_keys.includes(provider) && (
        <button onClick={removeKey} style={{ fontSize: 11, color: '#94a3b8', textDecoration: 'underline', textAlign: 'left', cursor: 'pointer' }}>
          Delete the saved {provider} key
        </button>
      )}
      <div role="status" style={{ fontSize: 11, lineHeight: 1.5, color: '#94a3b8' }}>
        {message && <div>{message}</div>}
        {saved && !saved.ready && <div style={{ color: '#fbbf24' }}>{saved.problem}</div>}
        {saved && (saved.sends_data_off_host
          ? 'Process metadata and check results are sent to this provider. User names, emails and secrets are hidden first.'
          : 'Evidence stays on this computer.')}
      </div>
    </div>
  );
}
