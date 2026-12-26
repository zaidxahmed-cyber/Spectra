"""
Live-host versions of the six SPECTRA checks.

They read the running system with psutil and winreg. They do NOT read memory,
so two of them are only stand-ins ("proxies") for the memory check of the same
name:

  spectra_codeinjection  reads the command line, not process memory
  spectra_hollowing      reads the image path on disk, not the mapped image

The matching Volatility 3 plugins in this folder do the real memory analysis.
Both versions judge what they find with the rules in spectra_rules.py.

    run_live_plugin(plugin_key, pid) -> dict
    is_symbol_error(stderr) -> bool
"""

from __future__ import annotations

import importlib.util
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    import psutil
except Exception:
    psutil = None  # type: ignore

try:
    import winreg  # type: ignore
except Exception:
    winreg = None  # type: ignore


def _load_rules():
    # The folder name has a space in it, so it cannot be imported as a package.
    spec = importlib.util.spec_from_file_location("spectra_rules", Path(__file__).with_name("spectra_rules.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rules = _load_rules()

_SYMBOL_PATTERNS = ("symbol table", "unsatisfied requirement", "no suitable", "kdbg",
                    "kernel symbol", "ntkrnlmp", "pdb", "wrong kernel")


def is_symbol_error(stderr: str) -> bool:
    """Return True when Volatility failed because kernel symbols are missing."""
    lower = (stderr or "").lower()
    return any(pattern in lower for pattern in _SYMBOL_PATTERNS)


class TargetGone(Exception):
    """The examined process exited or cannot be opened."""


def _attr(proc, name: str, default: Any) -> Any:
    try:
        value = getattr(proc, name)()
        return default if value is None else value
    except Exception:
        return default


def _targets(pid: int) -> List["psutil.Process"]:
    if psutil is None:
        raise RuntimeError("psutil is not installed")
    if not pid:
        return list(psutil.process_iter())
    try:
        return [psutil.Process(pid)]
    except psutil.Error as exc:
        raise TargetGone(f"process {pid} is not running") from exc


def _tag(proc, found: Dict[str, Any], **detail: Any) -> Dict[str, Any]:
    return {"pid": proc.pid, "name": _attr(proc, "name", ""), **found, **detail}


def _parent_name(proc) -> Optional[str]:
    """Name of the real parent, or None if it exited (psutil handles PID reuse)."""
    try:
        parent = proc.parent()
        return parent.name() if parent else None
    except Exception:
        return None


def _check_parentchild(pid: int) -> List[Dict[str, Any]]:
    out = []
    for proc in _targets(pid):
        parent = _parent_name(proc)
        found = rules.assess_parent(_attr(proc, "name", ""), parent)
        if found:
            out.append(_tag(proc, found, ppid=_attr(proc, "ppid", 0), actual_parent=parent or "(exited)"))
    return out


def _check_execpath(pid: int) -> List[Dict[str, Any]]:
    out = []
    for proc in _targets(pid):
        path = _attr(proc, "exe", "")
        found = rules.assess_path(_attr(proc, "name", ""), path)
        if found:
            out.append(_tag(proc, found, path=path))
    return out


def _check_codeinjection(pid: int) -> List[Dict[str, Any]]:
    out = []
    for proc in _targets(pid):
        cmdline = " ".join(_attr(proc, "cmdline", []))
        for found in rules.assess_cmdline(_attr(proc, "name", ""), cmdline):
            out.append(_tag(proc, found, cmdline=cmdline[:400]))
    return out


def _check_hollowing(pid: int) -> List[Dict[str, Any]]:
    out = []
    for proc in _targets(pid):
        path = _attr(proc, "exe", "")
        # psutil returns names such as "Registry" for kernel processes with no image.
        if path and ("\\" in path or "/" in path) and not os.path.exists(path):
            out.append(_tag(proc, rules.finding("HIGH", "The program file no longer exists on disk"), path=path))
    return out


def _connections(proc) -> list:
    # psutil 6 renamed connections() to net_connections().
    read = proc.net_connections if hasattr(proc, "net_connections") else proc.connections
    return read(kind="inet")


def _check_netactivity(pid: int) -> List[Dict[str, Any]]:
    out = []
    for proc in _targets(pid):
        try:
            connections = _connections(proc)
        except psutil.Error:
            if pid:
                raise
            continue
        for conn in connections:
            remote = conn.raddr.ip if conn.raddr else ""
            found = rules.assess_connection(remote, conn.status or "", _attr(proc, "name", ""), conn.raddr.port if conn.raddr else 0)
            out.append(_tag(
                proc, found,
                local=f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "",
                remote=f"{remote}:{conn.raddr.port}" if conn.raddr else "",
                status=conn.status or "",
            ))
    return out


_RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
_IFEO = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
_USER_COM = r"Software\Classes\CLSID"


def _values(key) -> List[Tuple[str, str]]:
    out, index = [], 0
    while True:
        try:
            name, value, _ = winreg.EnumValue(key, index)
        except OSError:
            return out
        out.append((name, str(value)))
        index += 1


def _subkeys(key) -> List[str]:
    out, index = [], 0
    while True:
        try:
            out.append(winreg.EnumKey(key, index))
        except OSError:
            return out
        index += 1


def _read(root, path: str) -> List[Tuple[str, str]]:
    try:
        with winreg.OpenKey(root, path) as key:
            return _values(key)
    except OSError:
        return []


def _list(root, path: str) -> List[str]:
    try:
        with winreg.OpenKey(root, path) as key:
            return _subkeys(key)
    except OSError:
        return []


def _autoruns() -> List[Tuple[str, str, str]]:
    """Return (location, value name, value) for registry entries that can start a program."""
    user, machine = winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE
    out = []
    for label, root, path in (
        ("HKCU", user, _RUN), ("HKCU", user, _RUN + "Once"),
        ("HKLM", machine, _RUN), ("HKLM", machine, _RUN + "Once"),
        ("HKLM", machine, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ):
        out += [(f"{label}\\{path}", name, value) for name, value in _read(root, path)]
    for name, value in _read(machine, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"):
        if name.lower() in ("shell", "userinit"):
            out.append((r"HKLM\...\Winlogon", name, value))
    for program in _list(machine, _IFEO):
        for name, value in _read(machine, f"{_IFEO}\\{program}"):
            if name.lower() == "debugger":
                out.append((f"HKLM\\{_IFEO}\\{program}", name, value))
    for clsid in _list(user, _USER_COM):
        for server in ("InprocServer32", "LocalServer32"):
            for name, value in _read(user, f"{_USER_COM}\\{clsid}\\{server}"):
                if not name:
                    out.append((f"HKCU\\{_USER_COM}\\{clsid}\\{server}", "(default)", value))
    return out


def _check_regmonitor(pid: int) -> List[Dict[str, Any]]:
    if winreg is None:
        raise RuntimeError("the registry can only be read on Windows")
    name = path = ""
    if pid:
        proc = _targets(pid)[0]
        name, path = _attr(proc, "name", ""), _attr(proc, "exe", "")
    out = []
    for location, value_name, value in _autoruns():
        found = rules.assess_autorun(os.path.expandvars(value), name, path)
        out.append({"pid": pid or None, **found, "key": location, "value_name": value_name, "value_data": value[:500]})
    return out


_CHECKS: Dict[str, Tuple[Callable[[int], List[Dict[str, Any]]], str]] = {
    "spectra_parentchild": (_check_parentchild, "Parent-child"),
    "spectra_execpath": (_check_execpath, "Execution path"),
    "spectra_regmonitor": (_check_regmonitor, "Registry persistence"),
    "spectra_codeinjection": (_check_codeinjection, "Suspicious command line (proxy for code injection)"),
    "spectra_hollowing": (_check_hollowing, "Missing program file (proxy for process hollowing)"),
    "spectra_netactivity": (_check_netactivity, "Network activity"),
}


def run_live_plugin(plugin_key: str, pid: int = 0) -> Dict[str, Any]:
    """Run one check. A check that could not run returns "error", never a clean result."""
    key = (plugin_key or "").strip().lower().split(".")[0]
    result: Dict[str, Any] = {"plugin": key, "source": "live_host", "findings": [], "total_findings": 0,
                              "timestamp": datetime.now().isoformat()}
    if key not in _CHECKS:
        return {**result, "summary": f"There is no live check called {plugin_key}.", "error": "unknown_plugin"}
    check, title = _CHECKS[key]
    try:
        findings = check(int(pid or 0))
    except Exception as exc:
        return {**result, "summary": f"{title}: check failed.", "error": f"{type(exc).__name__}: {exc}"}
    raised = sum(1 for f in findings if f["severity"] in ("HIGH", "MEDIUM"))
    result.update(findings=findings, total_findings=len(findings),
                  summary=f"{title}: {raised} suspicious finding(s) on the running system.")
    return result
