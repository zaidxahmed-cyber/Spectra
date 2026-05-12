import React from 'react';
import { Shield } from 'lucide-react';

export default function LoadingSpinner() {
  return (
    <div className="flex items-center justify-center min-h-screen bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950">
      <div className="relative">
        {/* Outer spinning ring */}
        <div className="absolute inset-0 rounded-full border-4 border-slate-800 animate-spin border-t-cyan-500" style={{ width: '80px', height: '80px' }} />
        
        {/* Inner pulsing icon */}
        <div className="flex items-center justify-center" style={{ width: '80px', height: '80px' }}>
          <Shield className="w-8 h-8 text-cyan-400 animate-pulse" />
        </div>
        
        {/* Glow effect */}
        <div className="absolute inset-0 rounded-full bg-cyan-500/20 blur-xl animate-pulse" />
      </div>
    </div>
  );
}
