import { useEffect } from "react";
import { useNavigate } from "react-router-dom";

const SHOW_FOR_MS = 1200;

export default function Splash() {
  const navigate = useNavigate();

  useEffect(() => {
    const timer = setTimeout(() => navigate("/dashboard"), SHOW_FOR_MS);
    return () => clearTimeout(timer);
  }, [navigate]);

  return (
    <div
      className="fixed inset-0 flex flex-col items-center justify-center text-center"
      style={{ background: "radial-gradient(circle at 50% 35%, rgba(6,182,212,0.18), transparent 45%), #040911" }}
    >
      <img src="./spectra-logo.png" alt="" width={120} height={120} style={{ objectFit: "contain" }} />
      <h1 className="mt-6 text-5xl font-bold text-white" style={{ fontFamily: "'Orbitron', sans-serif", letterSpacing: "0.18em" }}>
        SPECTRA
      </h1>
      <p className="mt-4 text-base text-slate-400">Fileless malware triage with memory checks and two LLM agents</p>
    </div>
  );
}
