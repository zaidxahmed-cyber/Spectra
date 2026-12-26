"""
Collects everything SPECTRA knows about one process into one JSON document.

The document is the unit of the evaluation: it is recorded once, next to the
sample, and every configuration, model and repeat is judged from the same copy.
"""

import hashlib
import os
import platform
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import psutil

from server.pipeline import checks as checks_module
from server.pipeline import triage

SCHEMA = "spectra-evidence/1"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _powershell(script: str, timeout: int, **env: str) -> str:
    """Run fixed PowerShell text. Values go in through the environment, never into the script."""
    done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, text=True, timeout=timeout, env={**os.environ, **env},
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return done.stdout.strip()


def signature(path: str) -> Dict[str, str]:
    """Authenticode status: Signed, Unsigned, Invalid (and why), or Unknown."""
    if os.name != "nt" or not path or not os.path.exists(path):
        return {"status": "Unknown", "signer": ""}
    try:
        text = _powershell("$s = Get-AuthenticodeSignature -LiteralPath $env:SPECTRA_FILE;"
                           "$s.Status; if ($s.SignerCertificate) { $s.SignerCertificate.Subject }", 30, SPECTRA_FILE=path)
    except (OSError, subprocess.SubprocessError):
        return {"status": "Unknown", "signer": ""}
    status, _, signer = text.partition("\n")
    status = status.strip()
    names = {"Valid": "Signed", "NotSigned": "Unsigned", "": "Unknown"}
    return {"status": names.get(status, f"Invalid ({status})"), "signer": signer.strip()}


def _get(proc: psutil.Process, name: str, default: Any = "") -> Any:
    try:
        value = getattr(proc, name)()
        return default if value is None else value
    except Exception:
        return default


def connections(proc: psutil.Process) -> List[Dict[str, str]]:
    read = proc.net_connections if hasattr(proc, "net_connections") else proc.connections  # renamed in psutil 6
    try:
        found = read(kind="inet")
    except psutil.Error:
        return []
    return [{"local": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
             "remote": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "", "status": c.status or ""} for c in found]


def process_metadata(pid: int, cpu_seconds: float = 0.5, with_modules: bool = True) -> Dict[str, Any]:
    """Read one live process. Raises psutil.NoSuchProcess if it is gone."""
    proc = psutil.Process(pid)
    data: Dict[str, Any] = {
        "pid": pid, "name": proc.name(), "path": _get(proc, "exe"), "command_line": " ".join(_get(proc, "cmdline", [])),
        "ppid": _get(proc, "ppid", 0), "owner": _get(proc, "username"),
        "create_time": datetime.fromtimestamp(proc.create_time(), timezone.utc).isoformat(),
        "create_time_epoch": proc.create_time(),
    }
    try:
        parent = proc.parent()
    except psutil.Error:
        parent = None
    data["parent_name"] = _get(parent, "name") if parent else ""
    data["parent_path"] = _get(parent, "exe") if parent else ""
    # As in the Process Monitor: 100 means one full core, and higher values are cut to 100.
    try:
        data["cpu_percent"] = round(min(100.0, proc.cpu_percent(interval=cpu_seconds or None)), 1)
        data["memory_mb"] = round(proc.memory_info().rss / 1048576, 1)
    except psutil.Error:
        data.setdefault("cpu_percent", 0.0)
        data["memory_mb"] = 0.0
    data["connections"] = connections(proc)
    if with_modules:
        try:
            data["modules"] = sorted({m.path for m in proc.memory_maps() if m.path and not m.path.startswith("[")})
        except Exception:
            data["modules"] = []
    return data


def triage_result(process: Dict[str, Any], signature_status: str) -> Dict[str, Any]:
    result = triage.score(process.get("name", ""), process.get("path", ""), process.get("cpu_percent", 0),
                          process.get("memory_mb", 0), process.get("connections", []))
    result["band"] = triage.band(result["score"], process.get("path", ""), signature_status)
    return result


def dump_features(dump_path: str, process: Dict[str, Any]) -> Dict[str, Any]:
    """Features for the two rule baselines. None means "not measured"."""
    from server import detection_utils as du
    dump, pid = Path(dump_path), int(process["pid"])
    extractor, detector = du.FeatureExtractor(), du.HeuristicDetector()
    features: Dict[str, Any] = {"yara_rules_hit": None}
    if du.YARA_AVAILABLE:
        with tempfile.TemporaryDirectory() as folder:
            rules = Path(folder) / "rules.yar"
            rules.write_text(du.DEFAULT_YARA, encoding="utf-8")
            try:
                compiled = du.yara.compile(str(rules))
                features["yara_rules_hit"] = sorted(m.rule for m in compiled.match(str(dump)))
            except du.yara.Error as exc:
                features["yara_error"] = str(exc)
    features["pe_headers"] = len(extractor.scan_pe_headers(dump))
    features["high_entropy_regions"] = len(extractor.entropy_scan(dump))
    features["path_deviation"] = bool(detector.detect_exec_path_deviation(process.get("path", ""), process.get("name", "")).get("deviation"))
    features["registry_persistence"] = bool(detector.detect_registry_persistence())
    features["injection_heuristic"] = bool(detector.detect_code_injection(pid).get("injection"))
    features["hollowing_heuristic"] = bool(detector.detect_process_hollowing(dump, pid, extractor).get("hollowing"))
    features["suspicious_network"] = bool(detector.detect_suspicious_network(pid, extractor).get("network_suspicious"))
    return features


def image_problem(image: Optional[Dict[str, Any]], create_time_epoch: Optional[float]) -> str:
    """Why a RAM image cannot be used for a process, or "" if it can.

    An image taken before the process started would show a different process
    under the same PID, or none.
    """
    if not image or not image.get("path"):
        return "no full memory image was taken"
    if not os.path.exists(image["path"]):
        return "the memory image file is missing"
    started = image.get("started_at_epoch")
    if started is None:
        return "the time of the memory image is unknown, so it cannot be tied to this process"
    if create_time_epoch and started < create_time_epoch:
        return "the memory image is older than the process"
    return ""


def run_checks(pid: int, image: Optional[Dict[str, Any]] = None, create_time_epoch: Optional[float] = None,
               names: Optional[List[str]] = None, allow_live: bool = True) -> Dict[str, Dict[str, Any]]:
    problem = image_problem(image, create_time_epoch)
    path = "" if problem else image["path"]
    wanted = names or checks_module.available_checks(bool(path))
    return {name: checks_module.run_check(name, pid, path, problem, allow_live) for name in wanted}


def _version(module: str) -> str:
    from importlib import metadata
    try:
        return metadata.version(module)
    except metadata.PackageNotFoundError:
        return "not installed"


def code_version() -> Dict[str, Any]:
    root = Path(__file__).resolve().parents[2]
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, timeout=10).stdout.strip()
        changed = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=root,
                                 capture_output=True, text=True, timeout=30).stdout.strip()
        return {"commit": commit or "unknown", "uncommitted_changes": bool(changed)}
    except (OSError, subprocess.SubprocessError):
        return {"commit": "unknown", "uncommitted_changes": None}


def environment() -> Dict[str, Any]:
    """Machine facts for the paper's setup section. Holds no host or user name."""
    return {
        "os": platform.system(), "os_version": platform.version(), "os_release": platform.release(),
        "architecture": platform.machine(), "cpu_count": psutil.cpu_count(),
        "ram_gb": round(psutil.virtual_memory().total / 1024 ** 3, 1), "python": sys.version.split()[0],
        "packages": {name: _version(name) for name in ("psutil", "volatility3", "yara-python", "openai", "anthropic")},
        "code": code_version(),
    }
