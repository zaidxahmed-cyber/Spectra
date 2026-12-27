"""
Builds the two agents' prompts from saved evidence and reads their replies.

The app streams the replies and tools/spectra_eval.py runs them in a batch. Both
go through this file, so the evaluated system is the shipped system.
"""

import base64
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from server.agents.client import LLMResult, LLMSettings, complete, parse_json
from server.knowledge.attack_stage import earliest_stage
from server.pipeline import checks as checks_module
from server.pipeline import injection, labels
from server.pipeline.prompts import AGENT1_SYSTEM, AGENT2_SYSTEM, prompt_hash
from server.pipeline.redaction import redact

MAX_DECODED = 4000
AGENT1_MAX_TOKENS = 2048
AGENT2_MAX_TOKENS = 4096
MAX_MODULES = 80

# Only these fields reach a model. Sample IDs, family names, labels, notes and
# local dump paths are left out: they would give the answer away.
_PROCESS_FIELDS = ("pid", "name", "path", "command_line", "ppid", "parent_name", "parent_path", "owner",
                   "cpu_percent", "memory_mb", "create_time", "architecture", "connections")


def decoded_command(command_line: str) -> str:
    """The plain text of PowerShell's -EncodedCommand. Models cannot decode base64 reliably."""
    found = re.search(r"\s[-/]e(?:c|n[a-z]*)?\s+[\"']?([A-Za-z0-9+/=]{16,})", command_line or "", re.IGNORECASE)
    if not found or not re.search(r"powershell|pwsh", command_line, re.IGNORECASE):
        return ""
    try:
        text = base64.b64decode(found.group(1) + "=" * (-len(found.group(1)) % 4)).decode("utf-16-le")
    except (ValueError, UnicodeDecodeError):
        return ""
    return text[:MAX_DECODED]


def process_view(evidence: Dict[str, Any]) -> Dict[str, Any]:
    process = evidence.get("process") or {}
    view: Dict[str, Any] = {"process": {k: process[k] for k in _PROCESS_FIELDS if process.get(k) not in (None, "")}}
    decoded = decoded_command(str(process.get("command_line") or ""))
    if decoded:
        view["process"]["encoded_command_in_plain_text"] = decoded
    modules = process.get("modules") or []
    if modules:
        view["process"]["modules"] = modules[:MAX_MODULES]
        if len(modules) > MAX_MODULES:
            view["process"]["modules_left_out"] = len(modules) - MAX_MODULES
    if evidence.get("signature"):
        view["signature"] = evidence["signature"]
    if evidence.get("triage"):
        view["triage"] = evidence["triage"]
    dump = evidence.get("dump") or {}
    if dump.get("sha256"):
        # No size: small models took a normal size for a sign of hidden code.
        view["process_dump"] = "SPECTRA took a full dump. spectra_codeinjection and spectra_hollowing read it."
    return view


def risk_score(reply: Dict[str, Any]) -> Optional[int]:
    """The agent's own 0-100 estimate, or None if it gave no usable number. It is not a calibrated probability."""
    value = reply.get("risk_score")
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 100:
        return None
    return round(value)


def _finish(system: str, payload: Dict[str, Any], scanned: Any) -> Tuple[str, str, Dict[str, Any]]:
    hits = injection.scan(scanned)
    payload["evidence"]["instruction_like_text"] = hits
    clean, hidden = redact(payload)
    meta = {"prompt_sha256": prompt_hash(system), "redacted": hidden, "instruction_like_text": hits}
    return system, json.dumps(clean, indent=1, ensure_ascii=False, default=str), meta


def _has_image(evidence: Dict[str, Any]) -> bool:
    return bool((evidence.get("memory_image") or {}).get("usable"))


def _has_dump(evidence: Dict[str, Any]) -> bool:
    return bool((evidence.get("dump") or {}).get("path"))


def agent1_prompt(evidence: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    view = process_view(evidence)
    return _finish(AGENT1_SYSTEM, {"available_checks": checks_module.describe_checks(_has_image(evidence), _has_dump(evidence)),
                                   "evidence": view}, view)


def read_agent1(result: LLMResult, evidence: Dict[str, Any]) -> Dict[str, Any]:
    """Parse Agent 1's reply and work out which checks to run."""
    error, report = "", {}
    try:
        report = parse_json(result.text)
    except ValueError as exc:
        error = str(exc)
    allowed = checks_module.available_checks(_has_image(evidence))
    asked = report.get("recommended_plugins")
    asked = [str(name) for name in asked] if isinstance(asked, list) else []
    chosen: List[str] = []
    for name in asked:
        check_id = checks_module.normalise_check_id(name)
        if check_id in allowed and check_id not in chosen:
            chosen.append(check_id)
    forced = [name for name in checks_module.MEMORY_CHECKS if chosen and name not in chosen]
    return {
        "report": report, "risk_score": risk_score(report), "error": error, "llm": result.record(),
        "checks_requested": asked, "checks_selected": chosen,
        # When nothing usable was chosen all six run. That is not a choice of the agent.
        "selection_fallback": not chosen,
        # Injected code cannot be seen in the metadata that Agent 1 gets, so the memory checks do not depend on its choice.
        "checks_always_run": forced,
        "checks_to_run": chosen + forced if chosen else list(checks_module.SPECTRA_CHECKS),
    }


def agent2_prompt(evidence: Dict[str, Any], check_records: Dict[str, Dict[str, Any]],
                  agent1_report: Optional[Dict[str, Any]]) -> Tuple[str, str, Dict[str, Any]]:
    view = process_view(evidence)
    view["checks"] = [checks_module.for_model(record) for record in check_records.values()]
    payload: Dict[str, Any] = {"evidence": view}
    if agent1_report:
        payload["first_agent_report"] = agent1_report
    return _finish(AGENT2_SYSTEM, payload, view)


def read_agent2(result: LLMResult) -> Dict[str, Any]:
    error, verdict = "", {}
    try:
        verdict = parse_json(result.text)
    except ValueError as exc:
        error = str(exc)
    decision = labels.describe(verdict.get("verdict"))
    if decision["raw_label"] == labels.NO_VERDICT and not error:
        error = f"The model gave no valid verdict label: {decision['model_text']!r}"
    return {"decision": decision, "risk_score": risk_score(verdict), "verdict": verdict, "error": error, "raw_text": result.text if error else "",
            "attack_stage": stage_for(verdict, decision["raw_label"]), "llm": result.record()}


def stage_for(verdict: Dict[str, Any], raw_label: str) -> Dict[str, Any]:
    """Look the mapped techniques up in the local ATT&CK table. No model is involved."""
    if raw_label in (labels.BENIGN, labels.NO_VERDICT):
        return {"stage": "benign" if raw_label == labels.BENIGN else "unknown", "derived_from": []}
    mapping = verdict.get("mitre_mapping")
    ids = [str(m.get("technique_id", "")) for m in mapping if isinstance(m, dict)] if isinstance(mapping, list) else []
    return earliest_stage(ids)


def run_llm_config(config: str, evidence: Dict[str, Any], settings: LLMSettings) -> Dict[str, Any]:
    """
    Run "agent2_only" (all checks, no Agent 1) or "full" (Agent 1 picks the checks).

    The checks are not run again. Their saved results are filtered, so every
    configuration and every repeat sees the same evidence.
    """
    saved = evidence.get("checks") or {}
    out: Dict[str, Any] = {"config": config}
    report = None
    if config == "full":
        system, user, meta = agent1_prompt(evidence)
        agent1 = read_agent1(complete(settings, system, user, AGENT1_MAX_TOKENS, json_mode=True), evidence)
        out["agent1"] = {**agent1, **meta}
        report = agent1["report"]
        wanted = agent1["checks_to_run"]
    elif config == "agent2_only":
        wanted = list(checks_module.SPECTRA_CHECKS)
    else:
        raise ValueError(f"unknown configuration {config}")
    used = {name: saved.get(name) or {"check": name, "status": "not_run", "error": "not in the saved evidence"}
            for name in wanted}
    system, user, meta = agent2_prompt(evidence, used, report)
    out["checks_used"] = list(used)
    out["agent2"] = {**read_agent2(complete(settings, system, user, AGENT2_MAX_TOKENS, json_mode=True)), **meta}
    return out
