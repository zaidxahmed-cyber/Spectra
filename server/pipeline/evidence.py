"""
Collects everything SPECTRA knows about one process into one JSON document.

The document is the unit of the evaluation: it is recorded once, next to the
sample, and every configuration, model and repeat is judged from the same copy.
"""

import hashlib
import json
import logging
import os
import platform
import subprocess
import sys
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


logger = logging.getLogger(__name__)

_SIGNATURE_SCRIPT = (
    "[Console]::OutputEncoding = [Text.Encoding]::UTF8;"
    "$paths = [Console]::In.ReadToEnd() | ConvertFrom-Json;"
    "$out = foreach ($p in $paths) { $s = Get-AuthenticodeSignature -LiteralPath $p;"
    " @{ path = $p; status = [string]$s.Status; signer = [string]$s.SignerCertificate.Subject } };"
    "ConvertTo-Json -Compress -InputObject @($out)")


def signatures(paths: List[str]) -> Dict[str, Dict[str, str]]:
    """Authenticode status per file: Signed, Unsigned, Invalid (and why), or Unknown."""
    out = {path: {"status": "Unknown", "signer": ""} for path in paths}
    files = [path for path in paths if path and os.path.exists(path)]
    if os.name != "nt" or not files:
        return out
    # A PowerShell 7 parent passes on its module folder, and then Windows PowerShell cannot load Get-AuthenticodeSignature.
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    try:
        # The paths go in as data on standard input, never into the script.
        done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _SIGNATURE_SCRIPT],
                              input=json.dumps(files).encode("ascii"), capture_output=True, env=env,
                              timeout=30 + 2 * len(files), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        found = json.loads(done.stdout.decode("utf-8-sig", errors="replace"))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        logger.warning("Signatures could not be read: %s", exc)
        return out
    if done.stderr.strip():
        logger.warning("PowerShell said while reading signatures: %s", done.stderr.decode("utf-8", errors="replace")[-500:])
    names = {"Valid": "Signed", "NotSigned": "Unsigned", "": "Unknown"}
    for item in found:
        status = str(item.get("status") or "")
        out[item["path"]] = {"status": names.get(status, f"Invalid ({status})"), "signer": str(item.get("signer") or "")}
    return out


def signature(path: str) -> Dict[str, str]:
    return signatures([path])[path]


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
               names: Optional[List[str]] = None, allow_live: bool = True,
               timeout: int = checks_module.VOL_TIMEOUT_S) -> Dict[str, Dict[str, Any]]:
    problem = image_problem(image, create_time_epoch)
    path = "" if problem else image["path"]
    wanted = names or checks_module.available_checks(bool(path))
    return {name: checks_module.run_check(name, pid, path, problem, allow_live, timeout) for name in wanted}


def _version(module: str) -> str:
    from importlib import metadata
    try:
        return metadata.version(module)
    except metadata.PackageNotFoundError:
        return "not installed"


def code_files() -> List[str]:
    """Files that decide a result: the pipeline, the plugins and the runner."""
    root = Path(__file__).resolve().parents[2]
    found = [p for folder in ("server", "custom plugins", "tools") for p in (root / folder).rglob("*")
             if p.suffix in (".py", ".yar", ".json") and "__pycache__" not in p.parts]
    return sorted(p.relative_to(root).as_posix() for p in found)


def code_version() -> Dict[str, Any]:
    """The commit, from git or from the VERSION.json of a downloaded folder, and whether files changed since."""
    root = Path(__file__).resolve().parents[2]
    if not (root / ".git").exists():
        try:
            version = json.loads((root / "VERSION.json").read_text(encoding="utf-8"))
            files = {name: sha256_file(str(root / name)) for name in code_files()}
            return {"commit": version["commit"], "uncommitted_changes": files != version["files"]}
        except (OSError, ValueError, KeyError):
            return {"commit": "unknown", "uncommitted_changes": None}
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
