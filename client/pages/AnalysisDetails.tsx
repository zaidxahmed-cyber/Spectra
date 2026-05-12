import React, { useState, useEffect } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { ArrowLeft, AlertTriangle, CheckCircle, Activity, FileText, Cpu, Network, Lock, Eye, Terminal } from 'lucide-react';
import { processAPI } from '../lib/api';

interface AnalysisData {
    pid: number; name: string; path: string; score: number; label: 'suspicious' | 'benign'; attack_stage: string;
    mitre_techniques: Array<{ id: string; name: string; tactic: string; stage: string }>; explained_features: string[]; volatility_results?: any;
}

export default function AnalysisDetails() {
    const { pid } = useParams<{ pid: string }>();
    const navigate = useNavigate();
    const [data, setData] = useState<AnalysisData | null>(null);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        (async () => {
            try {
                const r = await processAPI.getAll();
                const proc = r.processes.find((p: any) => p.pid === Number(pid));
                if (proc) setData(proc);
            } catch { } finally { setLoading(false); }
        })();
    }, [pid]);

    const getScoreColor = (s: number) => s >= 90 ? 'text-red-400' : s >= 70 ? 'text-orange-400' : s >= 50 ? 'text-yellow-400' : 'text-emerald-400';
    const getStageColor = (s: string) => ({ final: 'bg-red-500/15 text-red-300 border-red-800/30', operational: 'bg-orange-500/15 text-orange-300 border-orange-800/30', 'pre-operational': 'bg-yellow-500/15 text-yellow-300 border-yellow-800/30' }[s] || 'bg-blue-500/15 text-blue-300 border-blue-800/30');

    if (loading) return (
        <div className="min-h-screen flex items-center justify-center bg-gradient-to-br from-[#0a0e1a] via-[#0d1424] to-[#080c18]">
            <div className="animate-spin rounded-full h-10 w-10 border-2 border-cyan-400 border-t-transparent" />
        </div>
    );

    if (!data) return (
        <div className="min-h-screen flex flex-col items-center justify-center bg-gradient-to-br from-[#0a0e1a] via-[#0d1424] to-[#080c18] text-slate-200">
            <Activity className="w-12 h-12 text-slate-700 mb-4" />
            <p className="text-slate-500 mb-4">Process not found (PID: {pid})</p>
            <button onClick={() => navigate('/scan')} className="px-4 py-2 bg-slate-800/50 text-cyan-400 rounded-xl border border-slate-700/40 text-sm">Back to Monitor</button>
        </div>
    );

    return (
        <div className="min-h-screen overflow-y-auto bg-gradient-to-br from-[#0a0e1a] via-[#0d1424] to-[#080c18] text-slate-200 p-6">
            <div className="max-w-5xl mx-auto space-y-6">
                {/* Header */}
                <div className="flex items-center gap-4">
                    <button onClick={() => navigate(-1)} className="p-2.5 rounded-xl bg-slate-900/60 border border-slate-700/40 text-slate-400 hover:text-white hover:border-cyan-500/30 transition-all">
                        <ArrowLeft className="w-5 h-5" />
                    </button>
                    <div className="flex-1">
                        <h1 className="text-2xl font-bold text-white">{data.name}</h1>
                        <p className="text-slate-500 text-sm">PID: {data.pid} • {data.path}</p>
                    </div>
                    <div className="text-right">
                        <div className={`text-3xl font-bold ${getScoreColor(data.score)}`}>{data.score.toFixed(1)}</div>
                        <div className="text-xs text-slate-500 uppercase tracking-wider">Risk Score</div>
                    </div>
                </div>

                {/* Status banner */}
                <div className={`flex items-center gap-3 p-4 rounded-xl border backdrop-blur-md ${data.label === 'suspicious' ? 'bg-red-950/30 border-red-800/30' : 'bg-emerald-950/30 border-emerald-800/30'}`}>
                    {data.label === 'suspicious' ? <AlertTriangle className="w-5 h-5 text-red-400" /> : <CheckCircle className="w-5 h-5 text-emerald-400" />}
                    <span className={`font-bold uppercase text-sm ${data.label === 'suspicious' ? 'text-red-400' : 'text-emerald-400'}`}>{data.label}</span>
                    {data.attack_stage && data.attack_stage !== 'benign' && (
                        <span className={`px-2 py-0.5 rounded-md text-[10px] uppercase font-bold border ${getStageColor(data.attack_stage)}`}>{data.attack_stage}</span>
                    )}
                </div>

                {/* MITRE Techniques */}
                {data.mitre_techniques?.length > 0 && (
                    <div className="rounded-xl bg-slate-900/50 backdrop-blur-md border border-slate-700/30 p-5">
                        <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-3">MITRE ATT&CK Techniques</h3>
                        <div className="space-y-2">
                            {data.mitre_techniques.map((t, i) => (
                                <div key={i} className="flex items-center justify-between p-3 rounded-lg bg-[#080c18] border border-slate-700/30">
                                    <div>
                                        <span className="font-bold text-white text-sm">{t.id}</span>
                                        <span className="text-slate-400 text-sm ml-2">{t.name}</span>
                                    </div>
                                    <div className="flex items-center gap-2">
                                        <span className="px-2 py-0.5 rounded text-[10px] uppercase bg-slate-800/50 text-slate-400 border border-slate-700/40">{t.tactic}</span>
                                        <span className={`px-2 py-0.5 rounded text-[10px] uppercase border ${getStageColor(t.stage)}`}>{t.stage}</span>
                                    </div>
                                </div>
                            ))}
                        </div>
                    </div>
                )}

                {/* Explained Features */}
                {data.explained_features?.length > 0 && (
                    <div className="rounded-xl bg-slate-900/50 backdrop-blur-md border border-slate-700/30 p-5">
                        <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-3">Analysis Details</h3>
                        <div className="space-y-2">
                            {data.explained_features.map((f, i) => (
                                <div key={i} className="flex items-start gap-2.5 text-sm text-slate-300">
                                    <span className="w-1.5 h-1.5 rounded-full bg-cyan-500/60 mt-2 flex-shrink-0" />
                                    {f}
                                </div>
                            ))}
                        </div>
                    </div>
                )}
            </div>
        </div>
    );
}
