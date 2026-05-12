import React, { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";

const phases = [
  {
    label: "Initializing investigation workspace",
    detail: "Validating local modules and loading project services.",
    accent: "#67d8ff",
  },
  {
    label: "Loading detection and memory pipelines",
    detail: "Syncing process telemetry, dump tracking, and feature extraction tools.",
    accent: "#4c8fff",
  },
  {
    label: "Preparing analysis console",
    detail: "Loading dashboard views, DFIR workflows, and verdict components.",
    accent: "#4ade80",
  },
];

export default function Splash() {
  const navigate = useNavigate();
  const [phaseIndex, setPhaseIndex] = useState(0);
  const [fadeOut, setFadeOut] = useState(false);

  const phase = phases[phaseIndex] ?? phases[phases.length - 1];
  const progress = useMemo(() => ((phaseIndex + 1) / phases.length) * 100, [phaseIndex]);

  useEffect(() => {
    const steps = [
      setTimeout(() => setPhaseIndex(1), 650),
      setTimeout(() => setPhaseIndex(2), 1325),
      setTimeout(() => setFadeOut(true), 2150),
      setTimeout(() => navigate("/dashboard"), 2500),
    ];

    return () => {
      steps.forEach((timer) => clearTimeout(timer));
    };
  }, [navigate]);

  return (
    <div
      className="fixed inset-0 z-[9999] overflow-hidden"
      style={{
        background:
          "radial-gradient(circle at 20% 15%, rgba(103, 216, 255, 0.16), transparent 24%), radial-gradient(circle at 82% 18%, rgba(76, 143, 255, 0.16), transparent 28%), linear-gradient(180deg, #050c16 0%, #040911 42%, #02050a 100%)",
        opacity: fadeOut ? 0 : 1,
        transition: "opacity 420ms ease",
      }}
    >
      <div
        className="absolute inset-0"
        style={{
          backgroundImage:
            "linear-gradient(rgba(93, 128, 170, 0.12) 1px, transparent 1px), linear-gradient(90deg, rgba(93, 128, 170, 0.12) 1px, transparent 1px)",
          backgroundSize: "56px 56px",
          maskImage: "linear-gradient(180deg, rgba(0,0,0,0.85), rgba(0,0,0,0.1))",
        }}
      />

      <div className="absolute left-[-20%] top-[18%] h-px w-[140%] animate-[socSweep_2.4s_linear_infinite] bg-[linear-gradient(90deg,transparent,rgba(103,216,255,0.7),transparent)]" />

      <div className="relative z-10 mx-auto flex min-h-screen max-w-6xl flex-col justify-center px-10 py-12 text-slate-100">
        <div className="grid items-center gap-12 lg:grid-cols-[1.1fr_0.9fr]">
          <div>
            <p className="text-[0.72rem] uppercase tracking-[0.34em] text-slate-500">
              Spectra desktop
            </p>
            <h1 className="mt-5 font-['Space_Grotesk'] text-6xl font-bold tracking-[0.18em] text-white md:text-7xl">
              SPECTRA
            </h1>
            <p className="mt-4 max-w-xl text-base leading-8 text-slate-400">
              Desktop malware forensics workspace for process detection, memory analysis, and guided verdict generation.
            </p>

            <div className="mt-10 rounded-[1.6rem] border border-slate-800 bg-slate-950/55 p-6 shadow-[0_18px_44px_rgba(0,0,0,0.38)] backdrop-blur-xl">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-[0.68rem] uppercase tracking-[0.26em] text-slate-500">
                    Boot sequence
                  </p>
                  <p className="mt-2 text-xl font-semibold text-white">{phase.label}</p>
                </div>
                <div
                  className="rounded-full border px-4 py-2 text-xs font-semibold uppercase tracking-[0.2em]"
                  style={{ borderColor: `${phase.accent}55`, color: phase.accent, background: `${phase.accent}14` }}
                >
                  {Math.round(progress)}%
                </div>
              </div>
              <p className="mt-4 text-sm leading-7 text-slate-400">{phase.detail}</p>

              <div className="mt-6 h-2 overflow-hidden rounded-full bg-slate-900">
                <div
                  className="h-full rounded-full transition-all duration-500"
                  style={{ width: `${progress}%`, background: `linear-gradient(90deg, ${phase.accent}, #4c8fff)` }}
                />
              </div>
            </div>
          </div>

          <div className="relative flex items-center justify-center">
            <div className="absolute h-[28rem] w-[28rem] rounded-full border border-cyan-500/10" />
            <div className="absolute h-[22rem] w-[22rem] rounded-full border border-blue-500/20 animate-[spin_18s_linear_infinite]" />
            <div className="absolute h-[16rem] w-[16rem] rounded-full border border-cyan-400/25 animate-[spin_14s_linear_infinite_reverse]" />
            <div className="absolute h-[10rem] w-[10rem] rounded-full border border-emerald-400/20 animate-[socPulse_2.1s_ease-in-out_infinite]" />

            <div className="relative rounded-[2rem] border border-slate-800 bg-slate-950/72 px-10 py-8 text-center shadow-[0_26px_60px_rgba(0,0,0,0.45)] backdrop-blur-xl">
              <p className="text-[0.68rem] uppercase tracking-[0.28em] text-slate-500">Live readiness</p>
              <div className="mt-5 flex justify-center gap-3">
                {phases.map((entry, index) => (
                  <span
                    key={entry.label}
                    className="h-3 w-3 rounded-full transition-all duration-300"
                    style={{
                      backgroundColor: index <= phaseIndex ? entry.accent : "#1e293b",
                      boxShadow: index <= phaseIndex ? `0 0 12px ${entry.accent}` : "none",
                    }}
                  />
                ))}
              </div>
              <p className="mt-5 text-sm font-semibold text-slate-100">Analyst console online</p>
              <p className="mt-2 text-xs uppercase tracking-[0.22em] text-slate-500">
                Detection - DFIR - Verdict
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
