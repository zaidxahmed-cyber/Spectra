import { useState, useEffect } from "react";
import { Database, Download, Trash2, Play, Home, HardDrive } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { API_BASE_URL } from "@/lib/api";

interface MemoryDump { id: number; pid: number; process_name: string; size: number; timestamp: string; status: string; path: string }

export default function Memory() {
  const navigate = useNavigate();
  const [dumps, setDumps] = useState<MemoryDump[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => { fetchDumps(); }, []);
  const fetchDumps = async () => { try { const r = await fetch(`${API_BASE_URL}/api/memory/dumps`); const d = await r.json(); setDumps(d.dumps || []); } catch { } finally { setLoading(false); } };

  const formatSize = (b: number) => { if (!b) return '0 B'; const k = 1024, s = ['B', 'KB', 'MB', 'GB']; const i = Math.floor(Math.log(b) / Math.log(k)); return (b / Math.pow(k, i)).toFixed(1) + ' ' + s[i]; };

  const handleCreateDump = async () => {
    try { const r = await fetch(`${API_BASE_URL}/api/memory/dump`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({}) }); if (r.ok) fetchDumps(); } catch { }
  };

  if (loading) return (
    <div className="min-h-screen flex items-center justify-center bg-gradient-to-br from-[#0a0e1a] via-[#0d1424] to-[#080c18]">
      <div className="animate-spin rounded-full h-10 w-10 border-2 border-cyan-400 border-t-transparent" />
    </div>
  );

  return (
    <div className="min-h-screen overflow-y-auto bg-gradient-to-br from-[#0a0e1a] via-[#0d1424] to-[#080c18] text-slate-200 p-6">
      <div className="max-w-6xl mx-auto space-y-6">
        <div className="flex items-start justify-between">
          <div>
            <h1 className="text-3xl font-bold bg-gradient-to-r from-cyan-300 to-blue-400 bg-clip-text text-transparent mb-1">Memory Management</h1>
            <p className="text-slate-500 text-sm">Create and manage process memory dumps</p>
          </div>
          <div className="flex items-center gap-3">
            <button onClick={handleCreateDump}
              className="flex items-center gap-2 px-4 py-2.5 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white rounded-xl text-sm font-medium transition-all shadow-lg shadow-cyan-900/20">
              <Play className="w-4 h-4" /> New Dump
            </button>
            <button onClick={() => navigate('/')} className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-slate-900/60 backdrop-blur-md border border-slate-700/40 text-slate-400 hover:text-white hover:border-cyan-500/30 transition-all text-sm">
              <Home className="w-4 h-4" /> Home
            </button>
          </div>
        </div>

        {/* Stats */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="p-5 rounded-xl bg-slate-900/50 backdrop-blur-md border border-slate-700/30">
            <p className="text-xs text-slate-500 uppercase tracking-wider">Total Dumps</p>
            <p className="text-2xl font-bold text-cyan-400 mt-1">{dumps.length}</p>
          </div>
          <div className="p-5 rounded-xl bg-slate-900/50 backdrop-blur-md border border-slate-700/30">
            <p className="text-xs text-slate-500 uppercase tracking-wider">Total Size</p>
            <p className="text-2xl font-bold text-purple-400 mt-1">{formatSize(dumps.reduce((a, d) => a + (d.size || 0), 0))}</p>
          </div>
          <div className="p-5 rounded-xl bg-slate-900/50 backdrop-blur-md border border-slate-700/30">
            <p className="text-xs text-slate-500 uppercase tracking-wider">Completed</p>
            <p className="text-2xl font-bold text-emerald-400 mt-1">{dumps.filter(d => d.status === 'completed').length}</p>
          </div>
        </div>

        {/* Dumps */}
        {dumps.length === 0 ? (
          <div className="text-center py-16 rounded-xl bg-slate-900/50 border border-slate-700/30">
            <HardDrive className="w-12 h-12 mx-auto text-slate-700 mb-3" />
            <p className="text-slate-500">No memory dumps. Click "New Dump" to create one.</p>
          </div>
        ) : (
          <div className="space-y-3">
            {dumps.map(d => (
              <div key={d.id} className="group p-4 rounded-xl bg-slate-900/50 backdrop-blur-md border border-slate-700/30 hover:border-cyan-800/30 transition-all">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/15"><Database className="w-5 h-5 text-cyan-400" /></div>
                    <div>
                      <h3 className="font-bold text-white text-sm">{d.process_name}</h3>
                      <div className="flex items-center gap-3 text-xs text-slate-500 mt-0.5">
                        <span className="font-mono">PID: {d.pid}</span>
                        <span className="text-slate-700">•</span>
                        <span>{formatSize(d.size)}</span>
                        <span className="text-slate-700">•</span>
                        <span className={`uppercase text-[10px] font-bold ${d.status === 'completed' ? 'text-emerald-400' : 'text-yellow-400'}`}>{d.status}</span>
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 opacity-0 group-hover:opacity-100 transition-opacity">
                    <button className="p-2 bg-slate-800/50 hover:bg-slate-700/50 text-cyan-400 rounded-lg border border-slate-700/40 transition-all"><Download className="w-3.5 h-3.5" /></button>
                    <button className="p-2 bg-slate-800/50 hover:bg-red-900/30 text-slate-400 hover:text-red-400 rounded-lg border border-slate-700/40 transition-all"><Trash2 className="w-3.5 h-3.5" /></button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
