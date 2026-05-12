import React from 'react';
import { BookOpen, Activity, AlertTriangle, Home, ChevronRight, Shield, Crosshair, HardDrive, FileCode, Settings } from 'lucide-react';
import { useNavigate } from 'react-router-dom';

export default function Help() {
  const navigate = useNavigate();

  const sections = [
    { icon: <Crosshair className="w-5 h-5" />, title: 'Live Detection', desc: 'Start a scan to monitor all running processes in real-time. The system collects process data, creates memory dumps, and analyzes each process for suspicious behavior.' },
    { icon: <HardDrive className="w-5 h-5" />, title: 'Memory Dumps', desc: 'View all memory dumps created during scans. Each process gets a .dmp file stored in the Analysis/Dumps folder. Dumps are analyzed for YARA matches and entropy anomalies.' },
    { icon: <Settings className="w-5 h-5" />, title: 'Settings', desc: 'Configure YARA rules for custom malware detection. View and edit rules that scan memory dumps for indicators of fileless malware like encoded PowerShell and reflective loaders.' },
    { icon: <AlertTriangle className="w-5 h-5" />, title: 'Threat Assessment', desc: 'View high-level threat landscape including MITRE ATT&CK technique distribution, attack lifecycle stages, and risk scoring across all analyzed processes.' },
  ];

  return (
    <div className="min-h-screen overflow-y-auto bg-gradient-to-br from-[#0a0e1a] via-[#0d1424] to-[#080c18] text-slate-200 p-6">
      <div className="max-w-4xl mx-auto space-y-8">
        <div className="flex items-start justify-between">
          <div>
            <h1 className="text-3xl font-bold bg-gradient-to-r from-cyan-300 to-blue-400 bg-clip-text text-transparent mb-1">Help & Guide</h1>
            <p className="text-slate-500 text-sm">Learn how to use SPECTRA effectively</p>
          </div>
          <button onClick={() => navigate('/')} className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-slate-900/60 backdrop-blur-md border border-slate-700/40 text-slate-400 hover:text-white hover:border-cyan-500/30 transition-all text-sm">
            <Home className="w-4 h-4" /> Home
          </button>
        </div>

        {/* Quick Start */}
        <div className="rounded-xl bg-cyan-950/20 border border-cyan-800/25 backdrop-blur-md p-6">
          <h2 className="text-lg font-bold text-white mb-3 flex items-center gap-2"><BookOpen className="w-5 h-5 text-cyan-400" /> Quick Start</h2>
          <div className="space-y-2 text-sm text-slate-300">
            {['Start the backend server: python server/api_server.py', 'Open SPECTRA and click Live Detection', 'Click Start Scan to begin analyzing processes', 'Review results in the Memory Dumps page', 'Use Export Analysis to save results to a folder'].map((s, i) => (
              <div key={i} className="flex items-center gap-3">
                <span className="flex-shrink-0 w-6 h-6 rounded-lg bg-cyan-500/15 border border-cyan-500/20 text-cyan-400 flex items-center justify-center text-xs font-bold">{i + 1}</span>
                {s}
              </div>
            ))}
          </div>
        </div>

        {/* Sections */}
        <div className="space-y-4">
          {sections.map((s, i) => (
            <div key={i} className="group rounded-xl bg-slate-900/50 backdrop-blur-md border border-slate-700/30 p-5 hover:border-slate-600/50 transition-all">
              <div className="flex items-start gap-4">
                <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/15 text-cyan-400 flex-shrink-0">{s.icon}</div>
                <div>
                  <h3 className="font-bold text-white mb-1">{s.title}</h3>
                  <p className="text-sm text-slate-400 leading-relaxed">{s.desc}</p>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
