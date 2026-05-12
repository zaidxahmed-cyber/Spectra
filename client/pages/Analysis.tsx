import { useState, useEffect } from "react";
import { Search, Play, FileText, AlertTriangle, Home } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { API_BASE_URL } from "@/lib/api";

interface VolatilityAnalysis {
  id: number; dump_id: number; plugin: string; status: string;
  findings: Array<{ type: string; address: string; size: number }>; timestamp: string; duration: number;
}

export default function Analysis() {
  const navigate = useNavigate();
  const [analyses, setAnalyses] = useState<VolatilityAnalysis[]>([]);
  const [plugins, setPlugins] = useState<string[]>([]);
  const [selectedDumpId, setSelectedDumpId] = useState("");
  const [selectedPlugin, setSelectedPlugin] = useState("");
  const [isRunning, setIsRunning] = useState(false);

  useEffect(() => { fetchAnalyses(); fetchPlugins(); }, []);
  const fetchAnalyses = async () => { try { const r = await fetch(`${API_BASE_URL}/api/volatility/analyses`); const d = await r.json(); setAnalyses(d.analyses || []); } catch { } };
  const fetchPlugins = async () => { try { const r = await fetch(`${API_BASE_URL}/api/volatility/plugins`); const d = await r.json(); setPlugins(d.plugins || []); } catch { } };

  const handleRunAnalysis = async () => {
    if (!selectedDumpId || !selectedPlugin) return;
    setIsRunning(true);
    try { const r = await fetch(`${API_BASE_URL}/api/volatility/analyze`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ dump_id: parseInt(selectedDumpId), plugin: selectedPlugin }) }); if (r.ok) { await fetchAnalyses(); setSelectedDumpId(""); setSelectedPlugin(""); } } catch { } finally { setIsRunning(false); }
  };

  return (
    <div className="min-h-screen overflow-y-auto bg-gradient-to-br from-[#0a0e1a] via-[#0d1424] to-[#080c18] text-slate-200 p-6">
      <div className="max-w-6xl mx-auto space-y-6">
        <div className="flex items-start justify-between">
          <div>
            <h1 className="text-3xl font-bold bg-gradient-to-r from-cyan-300 to-blue-400 bg-clip-text text-transparent mb-1">Volatility Analysis</h1>
            <p className="text-slate-500 text-sm">Memory forensics using Volatility Framework</p>
          </div>
          <button onClick={() => navigate('/')} className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-slate-900/60 backdrop-blur-md border border-slate-700/40 text-slate-400 hover:text-white hover:border-cyan-500/30 transition-all text-sm">
            <Home className="w-4 h-4" /> Home
          </button>
        </div>

        {/* Run New */}
        <div className="rounded-xl bg-slate-900/50 backdrop-blur-md border border-slate-700/30 p-6">
          <h2 className="text-lg font-semibold text-white mb-4">Run New Analysis</h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <input type="number" placeholder="Dump ID" value={selectedDumpId} onChange={e => setSelectedDumpId(e.target.value)}
              className="px-4 py-2.5 bg-[#080c18] border border-slate-700/40 rounded-xl text-white placeholder-slate-600 focus:outline-none focus:border-cyan-500/50" />
            <select value={selectedPlugin} onChange={e => setSelectedPlugin(e.target.value)}
              className="px-4 py-2.5 bg-[#080c18] border border-slate-700/40 rounded-xl text-white focus:outline-none focus:border-cyan-500/50">
              <option value="">Select Plugin</option>
              {plugins.map(p => <option key={p} value={p}>{p}</option>)}
            </select>
            <button onClick={handleRunAnalysis} disabled={!selectedDumpId || !selectedPlugin || isRunning}
              className={`flex items-center justify-center gap-2 px-6 py-2.5 rounded-xl font-medium transition-all ${selectedDumpId && selectedPlugin && !isRunning ? 'bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white shadow-lg shadow-cyan-900/20' : 'bg-slate-800/40 text-slate-600 cursor-not-allowed'}`}>
              <Play className="w-4 h-4" /> {isRunning ? 'Running…' : 'Run Analysis'}
            </button>
          </div>
        </div>

        {/* Results */}
        <div className="rounded-xl bg-slate-900/50 backdrop-blur-md border border-slate-700/30 overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-700/30">
            <h2 className="font-semibold text-white">Analysis Results</h2>
          </div>
          {analyses.length === 0 ? (
            <div className="p-16 text-center">
              <Search className="w-12 h-12 mx-auto text-slate-700 mb-4" />
              <p className="text-slate-500">No analyses yet. Run an analysis to get started.</p>
            </div>
          ) : (
            <div className="divide-y divide-slate-800/40">
              {analyses.map(a => (
                <div key={a.id} className="p-5 hover:bg-slate-800/20 transition-colors">
                  <div className="flex items-start justify-between mb-3">
                    <div>
                      <div className="flex items-center gap-3">
                        <h3 className="font-bold text-white">{a.plugin}</h3>
                        <span className="px-2 py-0.5 rounded-md text-[10px] uppercase bg-emerald-500/15 text-emerald-400 border border-emerald-800/30">{a.status}</span>
                      </div>
                      <p className="text-xs text-slate-500 mt-1">Dump ID: {a.dump_id} • {a.duration}s • {new Date(a.timestamp).toLocaleString()}</p>
                    </div>
                    <button className="px-3 py-2 bg-slate-800/50 hover:bg-slate-700/50 text-cyan-400 rounded-lg text-xs border border-slate-700/40 transition-all flex items-center gap-1.5">
                      <FileText className="w-3.5 h-3.5" /> Details
                    </button>
                  </div>
                  {a.findings.length > 0 && (
                    <div className="mt-3 space-y-2">
                      <div className="flex items-center gap-2 text-xs font-medium text-yellow-400"><AlertTriangle className="w-3.5 h-3.5" /> {a.findings.length} Finding(s)</div>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                        {a.findings.map((f, i) => (
                          <div key={i} className="p-2.5 bg-yellow-500/5 border border-yellow-800/20 rounded-lg">
                            <div className="text-xs font-medium text-white">{f.type}</div>
                            <div className="text-[10px] text-slate-500 mt-0.5">Addr: {f.address} • {f.size} bytes</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
