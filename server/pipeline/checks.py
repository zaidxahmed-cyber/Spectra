"""
Runs SPECTRA's checks and says honestly where each result came from.

With a full RAM image, a check runs as a Volatility 3 plugin. Without one, or if
Volatility fails, the six SPECTRA checks fall back to the live host and the
record says so ("source", "proxy", "fallback_reason").

Per-process dumps from ProcDump are never given to Volatility. Its Windows
plugins start from kernel structures, which only a full image holds.
"""

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

# The app gives each plugin 30 s and then reads the live system instead. The evaluation runner has no
# live system to fall back to, so it passes a longer limit.
VOL_TIMEOUT_S = int(os.getenv("SPECTRA_VOL_TIMEOUT", "30"))
MAX_FINDINGS_FOR_MODEL = 40
_SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

SPECTRA_CHECKS: Dict[str, Dict[str, Any]] = {
    "spectra_parentchild": {
        "plugin": "spectra_parentchild.SpectraParentChild", "title": "Parent-child relationship",
        "memory": "Compares the parent process with the one Windows would use.",
        "live": "Compares the parent process with the one Windows would use.", "live_is_proxy": False},
    "spectra_execpath": {
        "plugin": "spectra_execpath.SpectraExecPath", "title": "Execution path",
        "memory": "Tests for system names in the wrong folder and programs in user-writable folders.",
        "live": "Tests for system names in the wrong folder and programs in user-writable folders.", "live_is_proxy": False},
    "spectra_regmonitor": {
        "plugin": "spectra_regmonitor.SpectraRegMonitor", "title": "Registry persistence",
        "memory": "Reads autorun and debugger keys from the registry hives in memory.",
        "live": "Reads autorun, debugger and per-user COM keys from the live registry.", "live_is_proxy": False},
    "spectra_codeinjection": {
        "plugin": "spectra_codeinjection.SpectraCodeInjection", "title": "Code injection",
        "memory": "Finds private executable-and-writable memory, and PE headers inside it.",
        "live": "PROXY: only looks for encoded or in-memory commands in the command line. Reads no memory.",
        "live_is_proxy": True},
    "spectra_hollowing": {
        "plugin": "spectra_hollowing.SpectraHollowing", "title": "Process hollowing",
        "memory": "Compares the image the process claims to run with the one mapped at its image base.",
        "live": "PROXY: only tests whether the program file still exists on disk. Reads no memory.",
        "live_is_proxy": True},
    "spectra_netactivity": {
        "plugin": "spectra_netactivity.SpectraNetActivity", "title": "Network activity",
        "memory": "Lists the sockets of the process, including closed ones still in memory.",
        "live": "Lists the open sockets of the process.", "live_is_proxy": False},
}

# Standard Volatility plugins that Agent 1 may pick as well. They need a RAM image.
VOLATILITY_CHECKS: Dict[str, Dict[str, str]] = {
    "windows.malfind": {"plugin": "windows.malware.malfind.Malfind", "title": "Volatility malfind",
                        "memory": "Raw malfind output: suspicious memory regions and their protection."},
    "windows.ldrmodules": {"plugin": "windows.malware.ldrmodules.LdrModules", "title": "Volatility ldrmodules",
                           "memory": "Finds modules that are mapped but hidden from the loader lists."},
    "windows.cmdline": {"plugin": "windows.cmdline.CmdLine", "title": "Volatility cmdline",
                        "memory": "Command line as stored in process memory."},
}


def app_root() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parents[2]


def plugins_dir() -> Path:
    return app_root() / "custom plugins"


def normalise_check_id(name: Any) -> str:
    """Accept "spectra_x", "spectra_x.SpectraX", "windows.malfind" and "windows.malfind.Malfind"."""
    key = str(name or "").strip().lower()
    if key.split(".")[0] in SPECTRA_CHECKS:
        return key.split(".")[0]
    for check_id, info in VOLATILITY_CHECKS.items():
        if key == check_id or key == info["plugin"].lower() or key.startswith(check_id + "."):
            return check_id
    return ""


def available_checks(has_memory_image: bool) -> List[str]:
    return list(SPECTRA_CHECKS) + (list(VOLATILITY_CHECKS) if has_memory_image else [])


def describe_checks(has_memory_image: bool) -> List[Dict[str, Any]]:
    out = []
    for check_id in available_checks(has_memory_image):
        info = SPECTRA_CHECKS.get(check_id) or VOLATILITY_CHECKS[check_id]
        out.append({"id": check_id, "title": info["title"],
                    "source": "memory_image" if has_memory_image else "live_host",
                    "what_it_does": info["memory"] if has_memory_image else info["live"]})
    return out


def volatility_command() -> List[str]:
    """How to start Volatility 3, or an empty list if it is not installed."""
    override = os.getenv("VOL3_PATH", "").strip()
    if override:
        return [override]
    if getattr(sys, "frozen", False):
        # spectra.exe carries Volatility and runs it when called with --vol.
        return [sys.executable, "--vol"]
    if importlib.util.find_spec("volatility3"):
        return [sys.executable, "-c", "import sys; sys.argv[0] = 'vol'; from volatility3.cli import main; main()"]
    found = shutil.which("vol")
    return [found] if found else []


def _no_window() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)


def run_volatility(plugin: str, image: str, pid: Optional[int], timeout: int = VOL_TIMEOUT_S) -> Dict[str, Any]:
    """Run one plugin and return {"rows", "error", "command", "returncode"}."""
    base = volatility_command()
    if not base:
        return {"rows": None, "error": "Volatility 3 is not installed", "command": "", "returncode": None}
    command = base + ["-q", "-r", "json", "-p", str(plugins_dir())]
    if os.getenv("SPECTRA_SYMBOLS"):
        command += ["-s", os.environ["SPECTRA_SYMBOLS"]]
    if os.getenv("SPECTRA_VOL_OFFLINE") == "1":
        command.append("--offline")
    command += ["-f", image, plugin]
    if pid:
        command += ["--pid", str(pid)]
    shown = subprocess.list2cmdline(["vol"] + command[len(base):])
    try:
        done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, creationflags=_no_window())
    except subprocess.TimeoutExpired:
        return {"rows": None, "error": f"Volatility did not finish in {timeout} s", "command": shown, "returncode": None}
    except OSError as exc:
        return {"rows": None, "error": f"Volatility could not start: {exc}", "command": shown, "returncode": None}
    error = (done.stderr or "").strip()[-1500:]
    try:
        rows = json.loads(done.stdout) if done.returncode == 0 else None
    except ValueError:
        rows = None
    if rows is None and not error:
        error = f"Volatility returned code {done.returncode} without a readable result"
    return {"rows": rows, "error": "" if rows is not None else error, "command": shown, "returncode": done.returncode}


def _live_module():
    spec = importlib.util.spec_from_file_location("spectra_live", plugins_dir() / "spectra_live.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _finding(row: Dict[str, Any]) -> Dict[str, Any]:
    return {"pid": row.get("PID"), "name": row.get("Process"), "severity": row.get("Severity"),
            "reason": row.get("Reason"), "detail": row.get("Detail")}


def run_check(name: str, pid: int, memory_image: str = "", image_problem: str = "",
              allow_live: bool = True, timeout: int = VOL_TIMEOUT_S) -> Dict[str, Any]:
    """
    Run one check for one process.

    memory_image   path of a full RAM image taken while the process was running
    image_problem  why there is no usable image; saved as the fallback reason
    allow_live     False when the process is gone, e.g. analysis on another PC
    """
    check_id = normalise_check_id(name)
    record: Dict[str, Any] = {"check": check_id or str(name), "status": "failed", "source": None, "proxy": False,
                              "findings": [], "summary": "", "error": "", "fallback_reason": "",
                              "command": "", "duration_s": 0.0}
    if not check_id:
        return {**record, "status": "not_run", "error": f"Unknown check {name}"}
    info = SPECTRA_CHECKS.get(check_id) or VOLATILITY_CHECKS[check_id]
    record["title"] = info["title"]
    started = time.perf_counter()
    problem = image_problem or "no full memory image was taken"

    if memory_image:
        ran = run_volatility(info["plugin"], memory_image, pid, timeout)
        rows = ran["rows"]
        problem = ran["error"]
        if rows is not None and check_id in SPECTRA_CHECKS:
            if any(row.get("Severity") == "INFO" for row in rows):
                record["findings"] = [_finding(row) for row in rows]
            else:
                rows, problem = None, f"process {pid} is not in the memory image"
        elif rows is not None:
            # An empty result can mean "clean" or "no such process". The command line row tells which.
            if not rows and not run_volatility(VOLATILITY_CHECKS["windows.cmdline"]["plugin"], memory_image, pid, timeout)["rows"]:
                rows, problem = None, f"process {pid} is not in the memory image"
            else:
                record["findings"] = rows
        if rows is not None:
            raised = sum(1 for f in record["findings"] if f.get("severity") in ("HIGH", "MEDIUM"))
            record.update(status="ok", source="memory_image", command=ran["command"],
                          summary=f"{info['title']}: {raised} suspicious finding(s) in the memory image."
                          if check_id in SPECTRA_CHECKS else f"{info['title']}: {len(rows)} row(s).")
            record["duration_s"] = round(time.perf_counter() - started, 3)
            return record
        record["command"] = ran["command"]

    record["fallback_reason"] = problem
    if check_id in SPECTRA_CHECKS and allow_live:
        live = _live_module().run_live_plugin(check_id, pid)
        record.update(source="live_host", proxy=info["live_is_proxy"], command=f"live:{check_id}",
                      findings=live["findings"], summary=live["summary"], error=live.get("error", ""),
                      status="failed" if live.get("error") else "ok")
    else:
        record.update(status="not_run", error=problem)
    record["duration_s"] = round(time.perf_counter() - started, 3)
    return record


def _without_memory_bytes(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Content of memory stays on this computer. Addresses, protections and names may be sent."""
    out = {k: v for k, v in finding.items() if k not in ("Hexdump", "Disasm")}
    if isinstance(out.get("detail"), str):
        out["detail"] = re.sub(r"\s*first bytes [0-9a-f]*", "", out["detail"])
    return out


def for_model(record: Dict[str, Any]) -> Dict[str, Any]:
    """The part of a check record that a model sees: worst findings first, with a cap."""
    findings = sorted(record.get("findings") or [], key=lambda f: _SEVERITY_ORDER.get(str(f.get("severity")), 1))
    out = {key: record.get(key) for key in ("check", "title", "status", "source", "proxy", "summary", "error")}
    if record.get("status") == "ok":
        out.pop("error")
    out["findings"] = [_without_memory_bytes(f) for f in findings[:MAX_FINDINGS_FOR_MODEL]]
    if len(findings) > MAX_FINDINGS_FOR_MODEL:
        out["findings_left_out"] = len(findings) - MAX_FINDINGS_FOR_MODEL
    return out
