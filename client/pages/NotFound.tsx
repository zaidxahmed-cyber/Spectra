import { useLocation, useNavigate } from "react-router-dom";
import { useEffect } from "react";
import { AlertTriangle, Home } from "lucide-react";

const NotFound = () => {
  const location = useLocation();
  const navigate = useNavigate();
  useEffect(() => { console.error("404:", location.pathname); }, [location.pathname]);

  return (
    <div className="min-h-screen flex flex-col items-center justify-center bg-gradient-to-br from-[#0a0e1a] via-[#0d1424] to-[#080c18] text-slate-200">
      <AlertTriangle className="w-14 h-14 text-red-500/50 mb-6" />
      <h1 className="text-5xl font-bold text-white mb-2">404</h1>
      <p className="text-slate-400 mb-6">Page not found</p>
      <button onClick={() => navigate("/dashboard")}
        className="flex items-center gap-2 px-6 py-2.5 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white rounded-xl font-medium transition-all shadow-lg shadow-cyan-900/20">
        <Home className="w-4 h-4" /> Back to Home
      </button>
    </div>
  );
};
export default NotFound;
