import React, { useEffect, useMemo, useState } from "react";
import { PageHeader, PageShell, SectionCard, StatusChip } from "@/components/SocShell";

const DEFAULT_YARA = `rule Fileless_Malware_Behavior {
    meta:
        description = "Detects suspicious memory allocation patterns"
    strings:
        $s1 = "VirtualAllocEx"
        $s2 = "CreateRemoteThread"
    condition:
        $s1 and $s2
}`;

export default function Settings() {
  const [yaraRules, setYaraRules] = useState("");
  const [isSaving, setIsSaving] = useState(false);
  const [isDeploying, setIsDeploying] = useState(false);
  const [message, setMessage] = useState<{ text: string; type: "success" | "error" | "info" } | null>(null);
  const [validation, setValidation] = useState({
    isValid: false,
    message: "Write a YARA rule to begin.",
    color: "#64748b",
    icon: "info",
    isEmpty: true,
  });

  useEffect(() => {
    fetchRules();
  }, []);

  useEffect(() => {
    const term = yaraRules.trim();
    if (!term) {
      setValidation({
        isValid: false,
        message: "Write a YARA rule to begin.",
        color: "#64748b",
        icon: "info",
        isEmpty: true,
      });
    }

    const debounceTimer = setTimeout(async () => {
      try {
        await fetch("http://localhost:5000/api/yara/sync", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ rules: yaraRules }),
        });
      } catch {
        // Keep UI responsive even if sync is unavailable.
      }

      if (term) {
        try {
          const response = await fetch("http://localhost:5000/api/yara/validate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ rules: yaraRules }),
          });
          const data = await response.json();
          if (data.valid) {
            setValidation({
              isValid: true,
              message: "Syntax validated.",
              color: "#4ade80",
              icon: "check_circle",
              isEmpty: false,
            });
          } else {
            setValidation({
              isValid: false,
              message: "Syntax validation failed.",
              color: "#ff6b72",
              icon: "error",
              isEmpty: false,
            });
          }
        } catch {
          setValidation({
            isValid: false,
            message: "Validator unreachable.",
            color: "#f8b653",
            icon: "warning",
            isEmpty: false,
          });
        }
      }
    }, 500);

    return () => clearTimeout(debounceTimer);
  }, [yaraRules]);

  const fetchRules = async () => {
    try {
      const response = await fetch("http://localhost:5000/api/yara/rules");
      const data = await response.json();
      setYaraRules(data.rules || DEFAULT_YARA);
    } catch {
      setYaraRules(DEFAULT_YARA);
    }
  };

  const handleSave = async () => {
    if (!yaraRules.trim()) {
      setMessage({ text: "Add a YARA rule before saving.", type: "error" });
      setTimeout(() => setMessage(null), 3000);
      return;
    }

    setIsSaving(true);
    setMessage(null);
    try {
      const response = await fetch("http://localhost:5000/api/yara/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rules: yaraRules }),
      });
      const data = await response.json();
      setMessage({
        text: response.ok ? "Rules saved." : data.error || "Failed to save changes.",
        type: response.ok ? "success" : "error",
      });
    } catch {
      setMessage({ text: "Network error while saving.", type: "error" });
    } finally {
      setIsSaving(false);
      setTimeout(() => setMessage(null), 3000);
    }
  };

  const handleDeploy = async () => {
    if (validation.isEmpty) {
      setMessage({ text: "Deployment requires a YARA rule.", type: "error" });
      setTimeout(() => setMessage(null), 3000);
      return;
    }
    if (!validation.isValid) {
      setMessage({ text: "Resolve validation issues before deployment.", type: "error" });
      setTimeout(() => setMessage(null), 3000);
      return;
    }

    setIsDeploying(true);
    setMessage(null);
    try {
      const response = await fetch("http://localhost:5000/api/yara/deploy", { method: "POST" });
      const data = await response.json();
      setMessage({
        text: response.ok ? "Rule set deployed." : data.error || "Deployment failed.",
        type: response.ok ? "success" : "error",
      });
    } catch {
      setMessage({ text: "Network error while deploying.", type: "error" });
    } finally {
      setIsDeploying(false);
      setTimeout(() => setMessage(null), 3000);
    }
  };

  const lineCount = useMemo(() => Math.max(16, yaraRules.split("\n").length), [yaraRules]);

  return (
    <PageShell>
      <PageHeader
        icon="tune"
        eyebrow="Detection Engineering"
        title="Settings"
        subtitle="Tune the YARA ruleset used by the desktop detection workflow and deployment pipeline."
        actions={
          <>
            {message && (
              <StatusChip tone={message.type === "success" ? "success" : message.type === "error" ? "critical" : "info"}>
                {message.text}
              </StatusChip>
            )}
            <button onClick={handleDeploy} disabled={isDeploying} className="soc-btn soc-btn--primary">
              <span className="material-symbols-outlined text-[18px]">
                {isDeploying ? "progress_activity" : "publish"}
              </span>
              {isDeploying ? "Deploying" : "Deploy rules"}
            </button>
          </>
        }
      />

      <div className="page-content">
        <SectionCard
          title="YARA Rules Engine"
          subtitle="Edit, validate, save, and deploy the rule set used during detection and export."
        >
          <div className="overflow-hidden rounded-[1.4rem] border border-slate-800 bg-slate-950/70 shadow-[0_18px_40px_rgba(0,0,0,0.36)]">
            <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
              <div className="flex items-center gap-2">
                <span className="h-3 w-3 rounded-full bg-red-500/70" />
                <span className="h-3 w-3 rounded-full bg-amber-500/70" />
                <span className="h-3 w-3 rounded-full bg-emerald-500/70" />
              </div>
              <StatusChip tone={validation.isEmpty ? "neutral" : validation.isValid ? "success" : "warning"}>
                {validation.message}
              </StatusChip>
            </div>

            <div className="grid grid-cols-[3.5rem_1fr]">
              <div className="border-r border-slate-800 bg-slate-950/90 px-3 py-4 mono text-xs leading-7 text-slate-600">
                {Array.from({ length: lineCount }, (_, index) => (
                  <div key={index}>{String(index + 1).padStart(2, "0")}</div>
                ))}
              </div>
              <textarea
                className="code-editor min-h-[32rem] w-full resize-none bg-transparent px-4 py-4 text-sm leading-7 text-slate-200 outline-none"
                value={yaraRules}
                onChange={(event) => setYaraRules(event.target.value)}
              />
            </div>

            <div className="flex items-center justify-between border-t border-slate-800 px-4 py-3">
              <div className="text-xs text-slate-500">Realtime sync and validation stay active while you edit.</div>
              <button onClick={handleSave} disabled={isSaving} className="soc-btn soc-btn--ghost">
                <span className="material-symbols-outlined text-[18px]">
                  {isSaving ? "progress_activity" : "save"}
                </span>
                {isSaving ? "Saving" : "Save changes"}
              </button>
            </div>
          </div>
        </SectionCard>
      </div>
    </PageShell>
  );
}
