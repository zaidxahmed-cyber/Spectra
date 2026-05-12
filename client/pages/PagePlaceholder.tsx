import { ArrowLeft } from "lucide-react";
import { useNavigate } from "react-router-dom";

interface PagePlaceholderProps { title: string; description: string; icon?: React.ReactNode; }

export default function PagePlaceholder({ title, description, icon }: PagePlaceholderProps) {
  const navigate = useNavigate();
  return (
    <div className="min-h-screen flex flex-col items-center justify-center bg-gradient-to-br from-[#0a0e1a] via-[#0d1424] to-[#080c18] text-slate-200">
      {icon && <div className="text-cyan-400 mb-6">{icon}</div>}
      <h1 className="text-3xl font-bold text-white mb-2">{title}</h1>
      <p className="text-slate-400 mb-6 max-w-md text-center">{description}</p>
      <button onClick={() => navigate("/")}
        className="flex items-center gap-2 px-5 py-2.5 bg-slate-900/60 border border-slate-700/40 text-slate-300 hover:text-white hover:border-cyan-500/30 rounded-xl transition-all text-sm">
        <ArrowLeft className="w-4 h-4" /> Back to Home
      </button>
    </div>
  );
}
