"""
SPECTRA DFIR Triage Pipeline (v2)
=================================
Two-agent flow exactly as specified:

  ┌─────────────────────────────────────────────────────────────────────┐
  │ 0. Correlation-DB short-circuit                                      │
  │    If we have a recent high-confidence verdict for this process       │
  │    identity (name + exe path + cmdline hash) we return it instantly.  │
  ├─────────────────────────────────────────────────────────────────────┤
  │ 1. Agent 1 — Legitimacy classifier + custom-plugin generator         │
  │    Input prompt: process metadata + dump info (sha256, size,         │
  │    sampled strings, loaded modules, network connections)              │
  │    Trained context: canonical legitimate Windows processes worldwide │
  │    Output JSON:                                                      │
  │      { "verdict": "legitimate" | "needs_investigation",              │
  │        "confidence": 0.0..1.0,                                       │
  │        "reasoning": "...",                                           │
  │        "custom_plugins": [                                           │
  │          {"name":"windows.malfind","reason":"..."},                  │
  │          {"name":"custom.yara_scan", "pattern":"...","reason":"..."} │
  │        ] }                                                           │
  │    If verdict == "legitimate" → custom_plugins MUST be [].           │
  ├─────────────────────────────────────────────────────────────────────┤
  │ 2. Plugin execution (skipped for legitimate)                          │
  │    Volatility plugins run via vol.exe; custom analyses run inline    │
  │    (string sampling, entropy regions, regex IOC scan, YARA snippet). │
  ├─────────────────────────────────────────────────────────────────────┤
  │ 3. Agent 2 — Verdict aggregator                                       │
  │    Input prompt: Agent 1 output + plugin/analysis results (JSON).    │
  │    Output JSON:                                                      │
  │      { "verdict": "benign" | "suspicious" | "fileless_malware" |     │
  │                   "malicious",                                       │
  │        "confidence": 0.0..1.0,                                       │
  │        "reasoning": "...",                                           │
  │        "matched_techniques": [...],                                  │
  │        "iocs": [...] }                                               │
  ├─────────────────────────────────────────────────────────────────────┤
  │ 4. Persist verdict to correlation DB so future encounters short-     │
  │    circuit via step 0.                                                │
  └─────────────────────────────────────────────────────────────────────┘
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from server.agents.client import call_llm_json, call_llm
    AGENT_CLIENT_AVAILABLE = True
except Exception:
    AGENT_CLIENT_AVAILABLE = False
    call_llm_json = None  # type: ignore
    call_llm = None  # type: ignore

try:
    from server.correlation_db import get_correlation_db
    CORRELATION_DB_AVAILABLE = True
except Exception:
    CORRELATION_DB_AVAILABLE = False
    get_correlation_db = None  # type: ignore

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Knowledge base — used to instruct Agent 1
# ─────────────────────────────────────────────────────────────────────────────

CANONICAL_WINDOWS_PROCESSES = {
    "system", "system idle process", "registry", "memory compression", "secure system",
    "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "lsm.exe", "lsaiso.exe", "svchost.exe", "explorer.exe", "fontdrvhost.exe", "dwm.exe",
    "userinit.exe", "taskhostw.exe", "spoolsv.exe", "searchindexer.exe", "searchprotocolhost.exe",
    "searchfilterhost.exe", "conhost.exe", "runtimebroker.exe", "sihost.exe", "ntoskrnl.exe",
    "audiodg.exe", "wudfhost.exe", "ctfmon.exe", "applicationframehost.exe",
    "msmpeng.exe", "nissrv.exe", "mssense.exe", "securityhealthservice.exe",
    "wuauclt.exe", "tiworker.exe", "trustedinstaller.exe", "ssh-agent.exe",
    "wmiprvse.exe", "dllhost.exe", "rundll32.exe",
}

# Common worldwide legitimate user-mode applications (signed vendors)
COMMON_LEGIT_APPLICATIONS = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe",
    "code.exe", "code - insiders.exe", "devenv.exe", "pycharm64.exe", "idea64.exe",
    "notepad.exe", "notepad++.exe", "wordpad.exe", "excel.exe", "winword.exe",
    "powerpnt.exe", "outlook.exe", "onenote.exe", "teams.exe", "ms-teams.exe",
    "slack.exe", "discord.exe", "zoom.exe", "skype.exe", "whatsapp.exe",
    "spotify.exe", "vlc.exe", "wmplayer.exe", "obs64.exe", "obs32.exe",
    "steam.exe", "epicgameslauncher.exe", "origin.exe", "battle.net.exe",
    "git.exe", "git-bash.exe", "wsl.exe", "wslhost.exe", "docker desktop.exe",
    "python.exe", "pythonw.exe", "node.exe", "java.exe", "javaw.exe", "ruby.exe",
    "powershell.exe", "pwsh.exe", "cmd.exe", "wt.exe", "windowsterminal.exe",
    "7zfm.exe", "winrar.exe", "explorer.exe", "taskmgr.exe", "regedit.exe",
    "1password.exe", "bitwarden.exe", "keeperpasswordmanager.exe",
    "dropbox.exe", "googledrivesync.exe", "googledrivefs.exe", "onedrive.exe",
    "acrord32.exe", "foxitreader.exe", "sumatrapdf.exe",
}

LEGIT_PATH_PREFIXES = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\winsxs\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
    "c:\\programdata\\microsoft\\",
)

# Volatility 3 plugin catalog the executor knows about
KNOWN_VOL_PLUGINS = {
    "windows.pslist", "windows.pstree", "windows.psxview", "windows.cmdline",
    "windows.dlllist", "windows.handles", "windows.malfind", "windows.vadinfo",
    "windows.ldrmodules", "windows.netscan", "windows.netstat",
    "windows.registry.hivelist", "windows.registry.printkey",
    "windows.yarascan", "windows.svcscan", "windows.modules", "windows.modscan",
    "windows.privileges", "windows.getsids", "windows.hashdump",
}

# Custom inline analyses (executed in Python, not via vol.exe)
CUSTOM_ANALYSES = {
    "custom.strings_iocs",     # extract strings + IOC regex sweep
    "custom.entropy_scan",     # entropy across dump regions
    "custom.yara_inline",      # run an LLM-supplied YARA rule against the dump
    "custom.pe_headers",       # PE header validation across embedded PE structures
    "custom.regex_grep",       # generic regex grep with an LLM-supplied pattern
}


# ─────────────────────────────────────────────────────────────────────────────
# Dump introspection — supplies "dump info" to Agent 1
# ─────────────────────────────────────────────────────────────────────────────

def _sha256_file(path: str, chunk_size: int = 1024 * 1024) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(chunk_size), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,}")
URL_RE      = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
IP_RE       = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
REGKEY_RE   = re.compile(r"(?i)(HKEY_[A-Z_]+|HKLM|HKCU)\\[\w\\\- ]{4,}")
B64_RE      = re.compile(r"\b[A-Za-z0-9+/]{60,}={0,2}\b")


def introspect_dump(dump_path: str, max_strings: int = 200, sample_bytes: int = 64 * 1024 * 1024) -> Dict[str, Any]:
    """Cheap dump introspection — sample a few regions, extract printable strings,
    classify common IOCs. NOT a full Volatility analysis."""
    info: Dict[str, Any] = {
        "exists": False,
        "size_bytes": 0,
        "sha256": "",
        "sampled_strings": [],
        "urls": [],
        "ips": [],
        "registry_keys": [],
        "base64_blobs": [],
    }
    if not dump_path:
        return info
    p = Path(dump_path)
    if not p.exists():
        return info
    info["exists"] = True
    info["size_bytes"] = p.stat().st_size
    info["sha256"] = _sha256_file(dump_path)

    sample = b""
    try:
        size = info["size_bytes"]
        with open(dump_path, "rb") as f:
            # Read head, middle, tail samples to cover layout
            head_n = min(sample_bytes // 3, size)
            sample += f.read(head_n)
            if size > head_n * 3:
                f.seek(size // 2)
                sample += f.read(sample_bytes // 3)
                f.seek(max(0, size - head_n))
                sample += f.read(head_n)
    except Exception as exc:
        logger.debug(f"dump sample read failed: {exc}")
        return info

    strings: List[str] = []
    try:
        for m in PRINTABLE_RE.finditer(sample):
            try:
                s = m.group().decode("ascii", errors="ignore")
                if 6 <= len(s) <= 256:
                    strings.append(s)
                    if len(strings) >= max_strings * 4:
                        break
            except Exception:
                continue
    except Exception:
        pass

    info["sampled_strings"] = strings[:max_strings]
    text_blob = " ".join(strings[:max_strings * 4])
    info["urls"] = sorted(set(URL_RE.findall(text_blob)))[:30]
    info["ips"] = sorted({ip for ip in IP_RE.findall(text_blob) if not (ip.startswith("0.") or ip.startswith("127."))})[:30]
    info["registry_keys"] = sorted(set(REGKEY_RE.findall(text_blob)))[:30]
    info["base64_blobs"] = [b[:80] + "…" if len(b) > 80 else b for b in (B64_RE.findall(text_blob))[:5]]
    return info


# ─────────────────────────────────────────────────────────────────────────────
# Prompts
# ─────────────────────────────────────────────────────────────────────────────

AGENT1_SYSTEM = """You are SPECTRA Agent 1 — Process Legitimacy & Custom-Plugin Selector.

Knowledge:
* You are deeply familiar with all canonical Windows system processes (e.g. svchost.exe,
  lsass.exe, csrss.exe, services.exe, wininit.exe, smss.exe, dwm.exe, explorer.exe,
  fontdrvhost.exe, runtimebroker.exe, sihost.exe, conhost.exe, audiodg.exe, taskhostw.exe,
  spoolsv.exe, msmpeng.exe, nissrv.exe, trustedinstaller.exe, wuauclt.exe) and their
  expected: install paths under C:\\Windows\\System32 (or SysWOW64 / WinSxS), parent-process
  hierarchy, signing authority (Microsoft Windows Publisher), and command-line patterns.
* You are also familiar with worldwide signed user-mode applications: browsers (Chrome,
  Edge, Firefox, Brave), Office (Word, Excel, PowerPoint, Outlook, Teams), developer
  tools (VS Code, IntelliJ, PyCharm, git, node, python, java, docker), messaging
  (Slack, Discord, Zoom, WhatsApp), security tools (1Password, Bitwarden, Defender),
  media (VLC, Spotify, OBS), and gaming (Steam, Epic, Battle.net).
* You understand fileless malware indicators: anomalous parent-child, suspicious
  exec paths (Temp/AppData/ProgramData), code-injection API calls, process-hollowing
  RWX VAD regions, encoded PowerShell, LOLBINs masquerading as system tools, suspicious
  network beacons, registry persistence keys.

Your job, given a process record + memory-dump introspection:
  1. Decide whether the process is LEGITIMATE (a known signed Windows or worldwide
     app running from its expected path with expected parent / cmdline / signing) or
     whether it NEEDS INVESTIGATION (anything else, including unsigned binaries,
     unfamiliar names, system process names running from wrong paths, anomalous parents,
     suspicious cmdlines, or any dump indicators consistent with fileless malware).
  2. If LEGITIMATE: return verdict="legitimate" and custom_plugins=[]. No plugins run.
  3. If NEEDS INVESTIGATION: design a custom plugin set ON THE SPOT that will be most
     effective at confirming or refuting maliciousness for THIS specific process.
     You may pick from Volatility 3 plugins (windows.pslist, windows.pstree, windows.psxview,
     windows.cmdline, windows.dlllist, windows.handles, windows.malfind, windows.vadinfo,
     windows.ldrmodules, windows.netscan, windows.netstat, windows.registry.hivelist,
     windows.registry.printkey, windows.yarascan, windows.svcscan, windows.modules,
     windows.modscan, windows.privileges, windows.getsids) AND/OR custom analyses:
       custom.strings_iocs   — extract strings + IOC regex sweep (provide regex if needed)
       custom.entropy_scan   — entropy across regions (flag regions > threshold)
       custom.yara_inline    — supply a YARA rule under "yara_rule"
       custom.pe_headers     — validate embedded PE structures
       custom.regex_grep     — supply a literal regex under "pattern"
     Pick the MINIMAL set that proves/disproves the suspicion for THIS process.

Output STRICT JSON, no markdown fences:
{
  "verdict": "legitimate" | "needs_investigation",
  "confidence": 0.0..1.0,
  "reasoning": "<one short paragraph citing specific evidence>",
  "process_classification": "<short label e.g. 'signed windows system process', 'unsigned masquerade', 'lolbin abuse', etc.>",
  "custom_plugins": [
    {"name":"windows.malfind","reason":"check for RWX VAD pages indicating injection"},
    {"name":"custom.yara_inline","reason":"scan for reflective loader signatures","yara_rule":"rule reflective {...}"}
  ]
}
"""


AGENT2_SYSTEM = """You are SPECTRA Agent 2 — Final Verdict Aggregator.

You receive:
  * The process record
  * Agent 1's classification JSON
  * The output of every plugin / custom analysis Agent 1 requested (may be empty for legit cases)

Decide a final verdict.  Allowed labels:
  * benign            — confirmed legitimate, no malicious indicators.
  * suspicious        — unusual behaviour but not conclusively malicious.
  * fileless_malware  — strong evidence of fileless techniques (in-memory PE, encoded
                        PowerShell + injection, LOLBIN-only execution, no on-disk binary).
  * malicious         — confirmed malicious activity not specifically fileless.

If Agent 1 said the process is legitimate AND no plugin output contradicts it, return
"benign".  Otherwise weigh the evidence and pick the strongest applicable label.

Output STRICT JSON, no markdown:
{
  "verdict": "benign" | "suspicious" | "fileless_malware" | "malicious",
  "confidence": 0.0..1.0,
  "reasoning": "<short paragraph>",
  "matched_techniques": ["T1059.001", "T1055", ...],
  "iocs": [{"kind":"ip|domain|url|sha256|string|regkey","value":"..."}],
  "recommended_action": "<short imperative>"
}
"""


# ─────────────────────────────────────────────────────────────────────────────
# Deterministic fallback for when no LLM key is available
# ─────────────────────────────────────────────────────────────────────────────

def _deterministic_agent1(record: Dict[str, Any], dump_info: Dict[str, Any]) -> Dict[str, Any]:
    name = (record.get("name") or "").lower()
    path = (record.get("path") or "").lower()
    parent = (record.get("parentName") or record.get("parent_name") or "").lower()
    cmdline = (record.get("commandLine") or "").lower()

    in_known_legit = (name in CANONICAL_WINDOWS_PROCESSES) or (name in COMMON_LEGIT_APPLICATIONS)
    in_legit_path = any(path.startswith(p) for p in LEGIT_PATH_PREFIXES) if path else False
    encoded_ps = any(t in cmdline for t in ("-encodedcommand", "frombase64string", " -enc ", "iex ", "invoke-expression"))
    suspicious_path = path and not in_legit_path

    if in_known_legit and in_legit_path and not encoded_ps:
        return {
            "verdict": "legitimate",
            "confidence": 0.85,
            "reasoning": f"{name} matches a known process identity running from {path or 'kernel'} with no suspicious cmdline indicators.",
            "process_classification": "known signed system/application",
            "custom_plugins": [],
        }

    plugins: List[Dict[str, Any]] = [
        {"name": "windows.cmdline", "reason": "Verify cmdline at memory time vs spawn time."},
        {"name": "windows.pstree", "reason": "Inspect parent/child anomalies."},
    ]
    if encoded_ps:
        plugins.append({"name": "windows.malfind", "reason": "Encoded PowerShell — check for injected code regions."})
        plugins.append({"name": "custom.strings_iocs", "reason": "Extract decoded payload strings + IOC sweep."})
    if suspicious_path:
        plugins.append({"name": "windows.dlllist", "reason": "Suspicious exec path — check loaded module origins."})
    if dump_info.get("ips"):
        plugins.append({"name": "windows.netscan", "reason": "Dump strings include IP candidates — confirm active connections."})
    if name not in CANONICAL_WINDOWS_PROCESSES and name not in COMMON_LEGIT_APPLICATIONS:
        plugins.append({"name": "windows.psxview", "reason": "Unknown process — confirm not hidden from enumerators."})

    return {
        "verdict": "needs_investigation",
        "confidence": 0.6,
        "reasoning": "No high-confidence identity match; running targeted plugins.",
        "process_classification": "unknown / requires verification",
        "custom_plugins": plugins,
    }


def _deterministic_agent2(record: Dict[str, Any], agent1: Dict[str, Any], plugin_results: Dict[str, Any]) -> Dict[str, Any]:
    if agent1.get("verdict") == "legitimate":
        return {
            "verdict": "benign",
            "confidence": min(0.95, max(0.7, float(agent1.get("confidence", 0.85)))),
            "reasoning": f"Agent 1 confirmed canonical identity ({agent1.get('process_classification','')}); no plugin contradictions.",
            "matched_techniques": [],
            "iocs": [],
            "recommended_action": "Continue monitoring.",
        }
    # Aggregate
    score = 0
    techs: List[str] = []
    iocs: List[Dict[str, str]] = []
    reasoning_bits: List[str] = []
    for pname, pres in (plugin_results or {}).items():
        text = ""
        if isinstance(pres, dict):
            out = pres.get("output", "")
            text = out if isinstance(out, str) else json.dumps(out, default=str)
        lower = text.lower()
        if "malfind" in pname and "page_execute_readwrite" in lower:
            score += 35; techs.append("T1055.012"); reasoning_bits.append("malfind RWX regions detected.")
        if "psxview" in pname and "false" in lower:
            score += 20; reasoning_bits.append("psxview visibility anomaly.")
        if "strings_iocs" in pname:
            for ip in IP_RE.findall(text):
                iocs.append({"kind": "ip", "value": ip})
        if any(t in lower for t in ("-encodedcommand", "frombase64string")):
            score += 25; techs.append("T1059.001"); reasoning_bits.append("Encoded PowerShell content in memory.")
        if "netscan" in pname:
            for ip in IP_RE.findall(text):
                if not (ip.startswith("0.") or ip.startswith("127.")):
                    iocs.append({"kind": "ip", "value": ip})
    if score >= 70:
        verdict = "fileless_malware" if "T1059.001" in techs else "malicious"
    elif score >= 35:
        verdict = "suspicious"
    else:
        verdict = "suspicious" if agent1.get("verdict") == "needs_investigation" else "benign"
    return {
        "verdict": verdict,
        "confidence": min(0.97, 0.5 + score / 200.0),
        "reasoning": " ".join(reasoning_bits) or "Insufficient evidence to convict; flagged for review.",
        "matched_techniques": sorted(set(techs)),
        "iocs": iocs[:30],
        "recommended_action": "Manual analyst review." if verdict != "benign" else "Continue monitoring.",
    }


# ─────────────────────────────────────────────────────────────────────────────
# LLM wrappers with deterministic fallback
# ─────────────────────────────────────────────────────────────────────────────

def call_agent1(api_key: str, record: Dict[str, Any], dump_info: Dict[str, Any]) -> Dict[str, Any]:
    if not (api_key and AGENT_CLIENT_AVAILABLE):
        return _deterministic_agent1(record, dump_info)
    user_msg = json.dumps({
        "process": {
            "pid": record.get("pid"),
            "name": record.get("name"),
            "exe_path": record.get("path"),
            "cmdline": record.get("commandLine"),
            "ppid": record.get("ppid"),
            "parent_name": record.get("parentName") or record.get("parent_name"),
            "owner": record.get("owner"),
            "signed": record.get("signed"),
            "cpu_percent": record.get("cpuUsage"),
            "memory_mb": record.get("memoryUsage"),
            "network_connections": record.get("networkConnections") or [],
            "create_time": record.get("createTime"),
        },
        "dump_info": dump_info,
    }, default=str)
    try:
        out = call_llm_json(api_key, AGENT1_SYSTEM, user_msg, max_tokens=1500, temperature=0.0)
        return _normalise_agent1(out)
    except Exception as exc:
        logger.warning(f"Agent 1 LLM failed, using deterministic fallback: {exc}")
        return _deterministic_agent1(record, dump_info)


def call_agent2(api_key: str, record: Dict[str, Any], agent1: Dict[str, Any], plugin_results: Dict[str, Any]) -> Dict[str, Any]:
    if not (api_key and AGENT_CLIENT_AVAILABLE):
        return _deterministic_agent2(record, agent1, plugin_results)
    user_msg = json.dumps({
        "process": {k: record.get(k) for k in ("pid", "name", "path", "commandLine", "ppid", "parentName")},
        "agent1": agent1,
        "plugin_results": {
            pname: {
                "status": (pres.get("status") if isinstance(pres, dict) else "ok"),
                "output": (pres.get("output") if isinstance(pres, dict) else str(pres))[:6000]
                          if isinstance((pres.get("output") if isinstance(pres, dict) else str(pres)), str)
                          else json.dumps(pres.get("output"), default=str)[:6000],
            } for pname, pres in (plugin_results or {}).items()
        },
    }, default=str)
    try:
        out = call_llm_json(api_key, AGENT2_SYSTEM, user_msg, max_tokens=1200, temperature=0.0)
        return _normalise_agent2(out)
    except Exception as exc:
        logger.warning(f"Agent 2 LLM failed, using deterministic fallback: {exc}")
        return _deterministic_agent2(record, agent1, plugin_results)


def _normalise_agent1(raw: Dict[str, Any]) -> Dict[str, Any]:
    verdict = str(raw.get("verdict") or "needs_investigation").lower().strip()
    if verdict not in ("legitimate", "needs_investigation"):
        verdict = "needs_investigation"
    try:
        conf = float(raw.get("confidence") or 0.0)
    except Exception:
        conf = 0.0
    custom = raw.get("custom_plugins") or []
    if not isinstance(custom, list):
        custom = []
    cleaned: List[Dict[str, Any]] = []
    for item in custom:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        if name not in KNOWN_VOL_PLUGINS and name not in CUSTOM_ANALYSES:
            # Unrecognised plugin — skip rather than execute arbitrary commands
            continue
        cleaned.append(item)
    if verdict == "legitimate":
        cleaned = []
    return {
        "verdict": verdict,
        "confidence": max(0.0, min(1.0, conf)),
        "reasoning": str(raw.get("reasoning") or ""),
        "process_classification": str(raw.get("process_classification") or ""),
        "custom_plugins": cleaned,
    }


def _normalise_agent2(raw: Dict[str, Any]) -> Dict[str, Any]:
    verdict = str(raw.get("verdict") or "benign").lower().strip()
    if verdict not in ("benign", "suspicious", "malicious", "fileless_malware"):
        verdict = "suspicious"
    try:
        conf = float(raw.get("confidence") or 0.0)
    except Exception:
        conf = 0.0
    techs = raw.get("matched_techniques") or []
    if not isinstance(techs, list):
        techs = []
    iocs = raw.get("iocs") or []
    if not isinstance(iocs, list):
        iocs = []
    return {
        "verdict": verdict,
        "confidence": max(0.0, min(1.0, conf)),
        "reasoning": str(raw.get("reasoning") or ""),
        "matched_techniques": [str(t) for t in techs if t],
        "iocs": [
            {"kind": str(i.get("kind", "string")), "value": str(i.get("value", ""))}
            for i in iocs if isinstance(i, dict) and i.get("value")
        ],
        "recommended_action": str(raw.get("recommended_action") or ""),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Plugin / custom-analysis executors
# ─────────────────────────────────────────────────────────────────────────────

def execute_plugin_request(
    plugin_spec: Dict[str, Any],
    dump_path: str,
    vol_exe: Optional[str],
) -> Dict[str, Any]:
    """Run a single plugin request from Agent 1.

    Supported:
      * windows.*  → vol.exe -f <dump> <plugin>
      * custom.*   → inline Python analyses
    """
    name = str(plugin_spec.get("name") or "").strip()
    started = time.time()
    if not name:
        return {"status": "error", "output": "missing plugin name", "duration_ms": 0}

    if name.startswith("windows."):
        if not (vol_exe and Path(vol_exe).exists()):
            return {"status": "skipped", "output": "vol.exe not found", "duration_ms": 0}
        cmd = [vol_exe, "-f", dump_path, name]
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
            )
            ok = res.returncode == 0
            return {
                "status": "ok" if ok else "error",
                "output": (res.stdout or "") + (f"\nSTDERR: {res.stderr}" if res.stderr else ""),
                "returncode": res.returncode,
                "duration_ms": int((time.time() - started) * 1000),
            }
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "output": "plugin exceeded 5 min", "duration_ms": int((time.time() - started) * 1000)}
        except Exception as exc:
            return {"status": "error", "output": str(exc), "duration_ms": int((time.time() - started) * 1000)}

    if name == "custom.strings_iocs":
        info = introspect_dump(dump_path, max_strings=500)
        return {
            "status": "ok",
            "output": json.dumps({
                "urls": info["urls"], "ips": info["ips"], "registry_keys": info["registry_keys"],
                "base64_blobs": info["base64_blobs"],
                "string_count": len(info["sampled_strings"]),
                "string_sample": info["sampled_strings"][:50],
            }, default=str),
            "duration_ms": int((time.time() - started) * 1000),
        }

    if name == "custom.entropy_scan":
        return {"status": "ok", "output": json.dumps(_entropy_scan(dump_path)), "duration_ms": int((time.time() - started) * 1000)}

    if name == "custom.yara_inline":
        rule = plugin_spec.get("yara_rule") or ""
        return _run_inline_yara(dump_path, rule, started)

    if name == "custom.pe_headers":
        return {"status": "ok", "output": json.dumps(_pe_header_scan(dump_path)), "duration_ms": int((time.time() - started) * 1000)}

    if name == "custom.regex_grep":
        pattern = plugin_spec.get("pattern") or ""
        return _regex_grep(dump_path, pattern, started)

    return {"status": "skipped", "output": f"unknown plugin: {name}", "duration_ms": int((time.time() - started) * 1000)}


def _entropy_scan(dump_path: str, block_size: int = 1024 * 1024, max_blocks: int = 64) -> Dict[str, Any]:
    """Sample entropy of up to max_blocks 1MB blocks across the dump."""
    import math
    try:
        p = Path(dump_path)
        if not p.exists():
            return {"error": "not found"}
        size = p.stat().st_size
        if size == 0:
            return {"error": "empty"}
        step = max(block_size, size // max(1, max_blocks))
        flagged: List[Dict[str, Any]] = []
        with open(dump_path, "rb") as f:
            for offset in range(0, size, step):
                f.seek(offset)
                block = f.read(block_size)
                if not block:
                    break
                freq = [0] * 256
                for b in block:
                    freq[b] += 1
                ent = 0.0
                total = len(block)
                for c in freq:
                    if c:
                        p_ = c / total
                        ent -= p_ * math.log2(p_)
                if ent >= 7.5:
                    flagged.append({"offset": offset, "entropy": round(ent, 2)})
        return {"flagged_high_entropy_blocks": flagged[:50], "sampled": True}
    except Exception as exc:
        return {"error": str(exc)}


def _run_inline_yara(dump_path: str, rule_text: str, started: float) -> Dict[str, Any]:
    if not rule_text:
        return {"status": "skipped", "output": "no yara_rule supplied", "duration_ms": int((time.time() - started) * 1000)}
    try:
        import yara  # type: ignore
    except Exception:
        return {"status": "skipped", "output": "python-yara not available", "duration_ms": int((time.time() - started) * 1000)}
    try:
        rules = yara.compile(source=rule_text)
        matches = rules.match(dump_path, timeout=120)
        return {
            "status": "ok",
            "output": json.dumps([
                {"rule": m.rule, "tags": list(m.tags), "string_count": len(m.strings)}
                for m in (matches or [])
            ]),
            "duration_ms": int((time.time() - started) * 1000),
        }
    except Exception as exc:
        return {"status": "error", "output": str(exc), "duration_ms": int((time.time() - started) * 1000)}


def _pe_header_scan(dump_path: str, max_hits: int = 32) -> Dict[str, Any]:
    """Find MZ headers in the dump and validate the PE structure at each."""
    try:
        import pefile  # type: ignore
    except Exception:
        pefile = None  # type: ignore
    try:
        p = Path(dump_path)
        if not p.exists():
            return {"error": "not found"}
        hits: List[Dict[str, Any]] = []
        with open(dump_path, "rb") as f:
            data = f.read(min(p.stat().st_size, 64 * 1024 * 1024))  # cap to 64 MB sample
        idx = 0
        while True:
            mz = data.find(b"MZ", idx)
            if mz == -1 or len(hits) >= max_hits:
                break
            idx = mz + 1
            try:
                pe_off = int.from_bytes(data[mz + 0x3c: mz + 0x40], "little") if mz + 0x40 <= len(data) else -1
                if pe_off < 0 or mz + pe_off + 4 > len(data) or data[mz + pe_off: mz + pe_off + 4] != b"PE\x00\x00":
                    continue
                entry: Dict[str, Any] = {"offset": mz, "pe_offset": pe_off, "valid_pe": True}
                if pefile is not None:
                    try:
                        pe = pefile.PE(data=data[mz: mz + 1024 * 1024], fast_load=True)
                        entry["machine"] = hex(pe.FILE_HEADER.Machine)
                        entry["timestamp"] = pe.FILE_HEADER.TimeDateStamp
                        entry["n_sections"] = pe.FILE_HEADER.NumberOfSections
                    except Exception:
                        entry["valid_pe"] = False
                hits.append(entry)
            except Exception:
                continue
        return {"pe_hits": hits}
    except Exception as exc:
        return {"error": str(exc)}


def _regex_grep(dump_path: str, pattern: str, started: float, max_matches: int = 200) -> Dict[str, Any]:
    if not pattern:
        return {"status": "skipped", "output": "no pattern supplied", "duration_ms": int((time.time() - started) * 1000)}
    try:
        rx = re.compile(pattern.encode("utf-8"), re.IGNORECASE)
    except Exception as exc:
        return {"status": "error", "output": f"bad regex: {exc}", "duration_ms": int((time.time() - started) * 1000)}
    matches: List[str] = []
    try:
        size = Path(dump_path).stat().st_size
        with open(dump_path, "rb") as f:
            data = f.read(min(size, 128 * 1024 * 1024))
        for m in rx.finditer(data):
            try:
                matches.append(m.group().decode("utf-8", errors="replace"))
                if len(matches) >= max_matches:
                    break
            except Exception:
                continue
    except Exception as exc:
        return {"status": "error", "output": str(exc), "duration_ms": int((time.time() - started) * 1000)}
    return {"status": "ok", "output": json.dumps({"matches": matches[:max_matches]}), "duration_ms": int((time.time() - started) * 1000)}


# ─────────────────────────────────────────────────────────────────────────────
# Top-level orchestrator
# ─────────────────────────────────────────────────────────────────────────────

def _cmdline_hash(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", errors="replace")).hexdigest()


def _try_db_cache(record: Dict[str, Any], min_confidence: float = 0.85) -> Optional[Dict[str, Any]]:
    """Return a cached verdict if the same process identity has a recent high-confidence
    verdict in the correlation DB. None otherwise."""
    if not CORRELATION_DB_AVAILABLE:
        return None
    try:
        db = get_correlation_db()
        history = db.lookup_process_history(
            name=record.get("name", ""),
            exe_path=record.get("path", ""),
            cmdline=record.get("commandLine", ""),
        )
        verdicts = history.get("recent_verdicts") or []
        if not verdicts:
            return None
        latest = verdicts[0]
        try:
            conf = float(latest.get("confidence") or 0.0)
        except Exception:
            conf = 0.0
        if conf < min_confidence:
            return None
        return {
            "verdict": latest.get("verdict"),
            "confidence": conf,
            "reasoning": f"Cached verdict from prior session ({latest.get('created_at','')}): {latest.get('reasoning','')}",
            "matched_techniques": [],
            "iocs": [],
            "recommended_action": "Served from correlation database (historical match).",
            "_db_cache_hit": True,
            "_seen_count": history.get("process", {}).get("times_observed", 0),
        }
    except Exception as exc:
        logger.debug(f"db cache lookup failed: {exc}")
        return None


def _persist_verdict(record: Dict[str, Any], agent1: Dict[str, Any], agent2: Dict[str, Any], dump_info: Dict[str, Any]):
    if not CORRELATION_DB_AVAILABLE:
        return
    try:
        db = get_correlation_db()
        process_id = db.upsert_process(
            name=record.get("name", ""),
            exe_path=record.get("path", ""),
            cmdline=record.get("commandLine", ""),
            parent_name=record.get("parentName") or record.get("parent_name") or "",
            exe_sha256=dump_info.get("sha256") or "",
        )
        verdict_id = db.record_verdict(
            process_id=process_id,
            dump_id=None,
            verdict=str(agent2.get("verdict") or "benign"),
            confidence=float(agent2.get("confidence") or 0.0),
            analysis_method="metadata_only" if agent1.get("verdict") == "legitimate" else "hybrid",
            plugins_used=[str(p.get("name")) for p in agent1.get("custom_plugins", []) if isinstance(p, dict)],
            features=agent1,
            reasoning=str(agent2.get("reasoning") or ""),
            matched_techniques=list(agent2.get("matched_techniques") or []),
        )
        for ioc in (agent2.get("iocs") or [])[:50]:
            try:
                ioc_id = db.upsert_ioc(str(ioc.get("kind") or "string"), str(ioc.get("value") or ""))
                db.link_ioc_to_verdict(ioc_id, verdict_id)
            except Exception:
                continue
    except Exception as exc:
        logger.warning(f"correlation db persist failed: {exc}")


def run_triage(
    record: Dict[str, Any],
    dump_path: Optional[str] = None,
    api_key: str = "",
    use_llm: bool = True,
    vol_exe: Optional[str] = None,
    plugin_runner: Optional[Callable[[str, str], Dict[str, Any]]] = None,  # back-compat, ignored
    cache_min_confidence: float = 0.85,
    skip_cache: bool = False,
) -> Dict[str, Any]:
    """Run the full two-agent DFIR pipeline.

    Flow:
      0. Try the correlation DB cache (unless skip_cache=True).
      1. Introspect the dump (sha, sample strings, IOC sweep).
      2. Agent 1: legitimacy + custom plugin design.
      3. If legitimate: skip plugins. Else: execute the custom plugins.
      4. Agent 2: final verdict.
      5. Persist verdict in DB.
    """
    started = time.time()
    effective_api_key = api_key if (api_key and use_llm) else ""

    # Step 0 — DB cache
    if not skip_cache:
        cached = _try_db_cache(record, min_confidence=cache_min_confidence)
        if cached:
            return {
                "pid": record.get("pid"),
                "name": record.get("name"),
                "stage": "db_cache_hit",
                "agent1": {
                    "verdict": "legitimate" if cached["verdict"] == "benign" else "needs_investigation",
                    "confidence": cached["confidence"],
                    "reasoning": cached["reasoning"],
                    "custom_plugins": [],
                },
                "plugin_results": {},
                "verdict": cached,
                "duration_ms": int((time.time() - started) * 1000),
            }

    # Step 1 — dump introspection
    dump_info = introspect_dump(dump_path or "")

    # Step 2 — Agent 1
    agent1 = call_agent1(effective_api_key, record, dump_info)

    # Step 3 — plugin execution
    plugin_results: Dict[str, Any] = {}
    if agent1.get("verdict") == "needs_investigation":
        plugins = agent1.get("custom_plugins") or []
        if dump_path and Path(dump_path).exists():
            for plugin in plugins[:8]:  # cap to keep latency bounded
                key = str(plugin.get("name") or "")
                if not key:
                    continue
                plugin_results[key] = execute_plugin_request(plugin, dump_path, vol_exe)
        else:
            for plugin in plugins[:8]:
                key = str(plugin.get("name") or "")
                plugin_results[key] = {"status": "skipped", "output": "no dump available", "duration_ms": 0}

    # Step 4 — Agent 2
    agent2 = call_agent2(effective_api_key, record, agent1, plugin_results)

    # Step 5 — persist
    _persist_verdict(record, agent1, agent2, dump_info)

    return {
        "pid": record.get("pid"),
        "name": record.get("name"),
        "stage": "two_agent_pipeline",
        "dump_info": {k: v for k, v in dump_info.items() if k != "sampled_strings"},
        "dump_strings_sample": dump_info.get("sampled_strings", [])[:30],
        "agent1": agent1,
        "plugin_results": plugin_results,
        "verdict": agent2,
        "duration_ms": int((time.time() - started) * 1000),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Legacy convenience exports (kept so existing imports don't break)
# ─────────────────────────────────────────────────────────────────────────────

def classify_legitimacy(record: Dict[str, Any]) -> Dict[str, Any]:
    res = _deterministic_agent1(record, {})
    return {
        "legitimate": res["verdict"] == "legitimate",
        "confidence": res["confidence"],
        "reasons": [res["reasoning"]],
        "anomalies": [],
    }


def extract_features(record: Dict[str, Any]) -> Dict[str, Any]:
    """Legacy stub — kept for any callers that imported it."""
    return _deterministic_agent1(record, {})


def recommend_plugins(features: Dict[str, Any], api_key: str = "", use_llm: bool = True) -> Dict[str, Any]:
    """Legacy stub — kept for any callers that imported it."""
    return {"plugins": [p.get("name") for p in features.get("custom_plugins", []) if isinstance(p, dict)], "source": "legacy_compat", "rationale": ""}


def aggregate_verdict(record, legitimacy, features, plugin_results, api_key="", use_llm=True):
    """Legacy stub — delegates to Agent 2."""
    return _deterministic_agent2(record, features, plugin_results)
