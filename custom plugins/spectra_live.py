"""
Spectra live psutil-based plugin runner.

Provides a working live fallback for the six custom "spectra_*" plugins
when Volatility cannot run (no kernel symbols, missing dump, etc.).

Exposes two callables expected by server/plugin_start.py:

    is_symbol_error(stderr: str) -> bool
    run_live_plugin(plugin_key: str, pid: int) -> dict

Each plugin returns a JSON-serializable dict with at least:
    {
      "plugin": <name>,
      "findings": [...],
      "total_findings": int,
      "summary": <one-line text>,
    }
"""

from __future__ import annotations

import os
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

try:
    import psutil
except Exception:
    psutil = None  # type: ignore

try:
    import winreg  # type: ignore
except Exception:
    winreg = None  # type: ignore


# ──────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────

_SYMBOL_PATTERNS = (
    "symbol table",
    "unsatisfied requirement",
    "no suitable",
    "kdbg",
    "kernel symbol",
    "ntkrnlmp",
    "pdb",
    "wrong kernel",
)


def is_symbol_error(stderr: str) -> bool:
    """Return True when Volatility failed due to missing/invalid kernel symbols."""
    if not stderr:
        return False
    lower = stderr.lower()
    return any(p in lower for p in _SYMBOL_PATTERNS)


def _safe_proc(pid: int) -> Optional["psutil.Process"]:
    if not psutil or not pid:
        return None
    try:
        return psutil.Process(pid)
    except Exception:
        return None


def _proc_summary(p: "psutil.Process") -> Dict[str, Any]:
    """Light-weight metadata pull that won't raise on AccessDenied."""
    info: Dict[str, Any] = {"pid": p.pid}
    for attr, default in (("name", ""), ("exe", ""), ("cmdline", []),
                          ("ppid", 0), ("username", ""), ("create_time", 0.0)):
        try:
            val = getattr(p, attr)()
            info[attr] = val if val is not None else default
        except Exception:
            info[attr] = default
    return info


def _expected_parents() -> Dict[str, List[str]]:
    """Known canonical parent relationships used to flag chain anomalies."""
    return {
        "svchost.exe":   ["services.exe"],
        "lsass.exe":     ["wininit.exe"],
        "winlogon.exe":  ["smss.exe"],
        "csrss.exe":     ["smss.exe"],
        "services.exe":  ["wininit.exe"],
        "explorer.exe":  ["userinit.exe", "explorer.exe"],
        "taskhostw.exe": ["svchost.exe"],
        "spoolsv.exe":   ["services.exe"],
    }


def _expected_paths() -> Dict[str, List[str]]:
    """Canonical install paths used to flag execution-path deviations."""
    sysroot = os.environ.get("SystemRoot", r"C:\Windows").lower()
    return {
        "svchost.exe":   [os.path.join(sysroot, "system32").lower()],
        "lsass.exe":     [os.path.join(sysroot, "system32").lower()],
        "winlogon.exe":  [os.path.join(sysroot, "system32").lower()],
        "csrss.exe":     [os.path.join(sysroot, "system32").lower()],
        "services.exe":  [os.path.join(sysroot, "system32").lower()],
        "explorer.exe":  [sysroot],
        "spoolsv.exe":   [os.path.join(sysroot, "system32").lower()],
        "taskhostw.exe": [os.path.join(sysroot, "system32").lower()],
        "smss.exe":      [os.path.join(sysroot, "system32").lower()],
    }


def _all_procs() -> List["psutil.Process"]:
    if not psutil:
        return []
    return list(psutil.process_iter(attrs=["pid", "name", "exe", "ppid", "username"]))


# ──────────────────────────────────────────────────────────────────────────
# Individual plugin implementations
# ──────────────────────────────────────────────────────────────────────────

def _plugin_parentchild(pid: int) -> Dict[str, Any]:
    """Detect anomalous parent-child relationships for the target PID
    (or all processes when pid=0)."""
    findings: List[Dict[str, Any]] = []
    expected = _expected_parents()
    procs = _all_procs()
    by_pid = {int(p.info.get("pid") or 0): p for p in procs}

    def _check(child: "psutil.Process") -> None:
        try:
            name = (child.info.get("name") or "").lower()
            ppid = int(child.info.get("ppid") or 0)
        except Exception:
            return
        if not name:
            return
        parent = by_pid.get(ppid)
        try:
            parent_name = (parent.info.get("name") or "").lower() if parent else "(terminated)"
        except Exception:
            parent_name = "(unknown)"

        expected_list = expected.get(name)
        if expected_list and parent_name not in expected_list:
            findings.append({
                "pid": child.info.get("pid"),
                "name": name,
                "ppid": ppid,
                "actual_parent": parent_name,
                "expected_parent": expected_list,
                "severity": "HIGH",
                "reason": f"{name} should be spawned by {expected_list[0]} but was spawned by {parent_name}",
            })

    if pid:
        target = by_pid.get(pid)
        if target:
            _check(target)
    else:
        for proc in procs:
            _check(proc)

    return {
        "plugin": "spectra_parentchild",
        "findings": findings,
        "total_findings": len(findings),
        "total_processes_flagged": len(findings),
        "summary": f"Parent-child analysis: {len(findings)} anomalous chain(s) detected.",
    }


def _plugin_execpath(pid: int) -> Dict[str, Any]:
    """Detect processes running from unexpected paths."""
    findings: List[Dict[str, Any]] = []
    expected = _expected_paths()
    procs = _all_procs()

    def _check(p: "psutil.Process") -> None:
        info = _proc_summary(p)
        name = (info.get("name") or "").lower()
        exe = (info.get("exe") or "").lower()
        if not name or not exe:
            return
        canonical = expected.get(name)
        if not canonical:
            return
        if not any(exe.startswith(root) for root in canonical):
            findings.append({
                "pid": info["pid"],
                "name": name,
                "path": exe,
                "expected_paths": canonical,
                "severity": "HIGH",
                "reason": f"{name} expected under {canonical[0]} but running from {exe}",
            })

    if pid:
        proc = _safe_proc(pid)
        if proc:
            _check(proc)
    else:
        for proc in procs:
            _check(proc)

    return {
        "plugin": "spectra_execpath",
        "findings": findings,
        "total_findings": len(findings),
        "total_processes_flagged": len(findings),
        "summary": f"Execution path analysis: {len(findings)} path deviation(s) detected.",
    }


_PERSISTENCE_KEYS = (
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU"),
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM"),
    (r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "HKLM"),
)


def _plugin_regmonitor(pid: int) -> Dict[str, Any]:
    """Enumerate common Windows persistence registry locations."""
    findings: List[Dict[str, Any]] = []
    if winreg is None:
        return {
            "plugin": "spectra_regmonitor",
            "findings": [],
            "total_findings": 0,
            "total_processes_flagged": 0,
            "summary": "Registry monitor unavailable (winreg not loaded).",
        }

    roots = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
    for sub, root_name in _PERSISTENCE_KEYS:
        try:
            with winreg.OpenKey(roots[root_name], sub) as key:
                idx = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, idx)
                    except OSError:
                        break
                    findings.append({
                        "hive": root_name,
                        "key": sub,
                        "value_name": name,
                        "value_data": str(value)[:500],
                        "severity": "MEDIUM",
                        "reason": "Autorun entry — review for unfamiliar persistence",
                    })
                    idx += 1
        except OSError:
            continue

    return {
        "plugin": "spectra_regmonitor",
        "findings": findings,
        "total_findings": len(findings),
        "total_processes_flagged": len(findings),
        "summary": f"Registry monitor: {len(findings)} autorun entry/entries observed.",
    }


_INJECTION_TOOLS = ("powershell.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe",
                    "mshta.exe", "wscript.exe", "cscript.exe")


def _plugin_codeinjection(pid: int) -> Dict[str, Any]:
    """Heuristic shellcode / LOLBin indicators on the live system."""
    findings: List[Dict[str, Any]] = []
    procs = [_safe_proc(pid)] if pid else _all_procs()

    for proc in procs:
        if proc is None:
            continue
        try:
            info = _proc_summary(proc)
        except Exception:
            continue
        name = (info.get("name") or "").lower()
        cmd = " ".join(info.get("cmdline") or []).lower()
        reasons: List[str] = []

        if name in _INJECTION_TOOLS:
            if any(tok in cmd for tok in ("-enc", "-encodedcommand", "frombase64string",
                                          "downloadstring", "invoke-expression", "iex ",
                                          "reflection.assembly")):
                reasons.append("LOLBin invoked with encoded / in-memory payload pattern")

        if "rundll32" in name and ("javascript:" in cmd or "\\appdata\\" in cmd):
            reasons.append("rundll32 invoking AppData payload or javascript: URI")

        if reasons:
            findings.append({
                "pid": info["pid"],
                "name": name,
                "cmdline": cmd[:400],
                "severity": "HIGH",
                "reason": "; ".join(reasons),
            })

    return {
        "plugin": "spectra_codeinjection",
        "findings": findings,
        "total_findings": len(findings),
        "total_processes_flagged": len(findings),
        "summary": f"Code-injection heuristics: {len(findings)} suspicious invocation(s).",
    }


def _plugin_hollowing(pid: int) -> Dict[str, Any]:
    """Flag system processes whose on-disk image path is missing or has been
    relocated — a common process-hollowing signal."""
    findings: List[Dict[str, Any]] = []
    expected = _expected_paths()
    procs = [_safe_proc(pid)] if pid else _all_procs()

    for proc in procs:
        if proc is None:
            continue
        info = _proc_summary(proc)
        name = (info.get("name") or "").lower()
        exe = info.get("exe") or ""
        if not name:
            continue

        # On-disk image missing
        if exe and not os.path.exists(exe):
            findings.append({
                "pid": info["pid"],
                "name": name,
                "path": exe,
                "severity": "HIGH",
                "reason": "Image path no longer exists on disk — possible hollowing",
            })
            continue

        # System process running from a non-canonical directory
        if name in expected and exe:
            roots = expected[name]
            if not any(exe.lower().startswith(r) for r in roots):
                findings.append({
                    "pid": info["pid"],
                    "name": name,
                    "path": exe,
                    "severity": "MEDIUM",
                    "reason": f"System process running from {exe} (expected under {roots[0]})",
                })

    return {
        "plugin": "spectra_hollowing",
        "findings": findings,
        "total_findings": len(findings),
        "total_processes_flagged": len(findings),
        "summary": f"Process hollowing heuristics: {len(findings)} indicator(s).",
    }


_PRIVATE_RX = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|127\.|169\.254\.|::1|fe80:)")


def _plugin_netactivity(pid: int) -> Dict[str, Any]:
    """Enumerate live socket connections for the target (or every) process."""
    findings: List[Dict[str, Any]] = []
    if not psutil:
        return {
            "plugin": "spectra_netactivity",
            "findings": [],
            "total_findings": 0,
            "total_processes_flagged": 0,
            "summary": "Net activity unavailable (psutil missing).",
        }

    try:
        if pid:
            connections = psutil.Process(pid).net_connections(kind="inet")
        else:
            connections = psutil.net_connections(kind="inet")
    except Exception as exc:
        return {
            "plugin": "spectra_netactivity",
            "findings": [],
            "total_findings": 0,
            "total_processes_flagged": 0,
            "summary": f"Net activity enumeration failed: {exc}",
        }

    for conn in connections:
        try:
            laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else ""
            raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else ""
            status = conn.status or ""
            owner_pid = conn.pid or pid
            external = bool(conn.raddr and not _PRIVATE_RX.match(conn.raddr.ip))
            findings.append({
                "pid": owner_pid,
                "local": laddr,
                "remote": raddr,
                "status": status,
                "external": external,
                "severity": "MEDIUM" if external and status == "ESTABLISHED" else "LOW",
                "reason": "External established connection" if external and status == "ESTABLISHED" else "Observed socket",
            })
        except Exception:
            continue

    return {
        "plugin": "spectra_netactivity",
        "findings": findings,
        "total_findings": len(findings),
        "total_processes_flagged": len(findings),
        "summary": f"Network activity: {len(findings)} connection(s) enumerated.",
    }


# ──────────────────────────────────────────────────────────────────────────
# Dispatcher
# ──────────────────────────────────────────────────────────────────────────

_PLUGINS = {
    "spectra_parentchild":   _plugin_parentchild,
    "spectra_execpath":      _plugin_execpath,
    "spectra_regmonitor":    _plugin_regmonitor,
    "spectra_codeinjection": _plugin_codeinjection,
    "spectra_hollowing":     _plugin_hollowing,
    "spectra_netactivity":   _plugin_netactivity,
}


def run_live_plugin(plugin_key: str, pid: int = 0) -> Dict[str, Any]:
    """Dispatch to the matching plugin. Accepts either `spectra_xxx` or
    fully-qualified `spectra_xxx.SpectraXxx` keys (case-insensitive)."""
    base = (plugin_key or "").strip().lower().split(".")[0]
    fn = _PLUGINS.get(base)
    if fn is None:
        return {
            "plugin": plugin_key,
            "findings": [],
            "total_findings": 0,
            "total_processes_flagged": 0,
            "summary": f"No live implementation available for plugin '{plugin_key}'.",
            "error": "unknown_plugin",
        }
    try:
        result = fn(int(pid) if pid else 0)
        result.setdefault("timestamp", datetime.now().isoformat())
        return result
    except Exception as exc:
        return {
            "plugin": plugin_key,
            "findings": [],
            "total_findings": 0,
            "total_processes_flagged": 0,
            "summary": f"Live plugin '{plugin_key}' raised: {exc}",
            "error": str(exc),
        }
