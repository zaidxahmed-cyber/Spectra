"""
Heuristic triage: three yes/no criteria, a 0-100 score and a risk band.

The Process Monitor and the evaluation runner both use this file, so a process
is flagged by the same rule in the app and in the paper's numbers.

"Flagged" means that at least one criterion is true, i.e. the score is above 0.
"""

import re
from typing import Any, Dict, List

NAME_POINTS, RESOURCE_POINTS, NETWORK_POINTS = 35, 30, 35
CPU_LIMIT_PERCENT, MEMORY_LIMIT_MB = 50, 300
BANDS = (("potentially_malicious", 70), ("suspicious", 40), ("unknown", 15))
TRUSTED_FOLDERS = ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\",
                   "c:\\program files\\", "c:\\program files (x86)\\")
_USER_FOLDERS = ("\\temp\\", "\\appdata\\", "\\downloads\\", "\\users\\public\\", "\\tmp\\", "\\public\\")
_SYSTEM_NAMES = ("svchost", "csrss", "lsass", "winlogon", "services", "smss",
                 "explorer", "taskmgr", "cmd", "conhost", "dwm")


def in_trusted_folder(path: str) -> bool:
    return (path or "").strip('"').replace("/", "\\").lower().startswith(TRUSTED_FOLDERS)


def unusual_name(name: str, path: str = "") -> bool:
    stem = (name or "").lower().rsplit(".", 1)[0]
    if not stem:
        return False
    # Vendor binaries such as nvcontainer64 end in an architecture suffix.
    base = re.sub(r"(32|64)$", "", stem)
    if len(stem) <= 3 or len(stem) >= 28 or stem.count("_") >= 3:
        return True
    if base and sum(c.isdigit() for c in base) / len(base) > 0.4:
        return True
    if re.search(r"[a-z]{2,}\d+[a-z]+\d+", base) or re.search(r"[bcdfghjklmnpqrstvwxyz]{6,}", base):
        return True
    if any(s in base for s in _SYSTEM_NAMES) and any(c.isdigit() for c in base):
        return True
    lowered = (path or "").lower()
    if lowered and not in_trusted_folder(lowered):
        return lowered.startswith("\\\\") or any(part in lowered for part in _USER_FOLDERS)
    return False


def high_resource(cpu_percent: float, memory_mb: float) -> bool:
    return (cpu_percent or 0) > CPU_LIMIT_PERCENT or (memory_mb or 0) > MEMORY_LIMIT_MB


def _remote_ip(remote: str) -> str:
    """Take the address out of "1.2.3.4:443", "[fe80::1]:443" or "fe80::1:443"."""
    host = (remote or "").rsplit(":", 1)[0] if ":" in (remote or "") else (remote or "")
    return host.strip("[]")


def non_localhost_connection(connections: List[Dict[str, Any]]) -> bool:
    for connection in connections or []:
        ip = _remote_ip(connection.get("remote", ""))
        if ip and ip not in ("::1", "::", "0.0.0.0", "*") and not ip.startswith(("127.", "::ffff:127.")):
            return True
    return False


def score(name: str, path: str, cpu_percent: float, memory_mb: float,
          connections: List[Dict[str, Any]]) -> Dict[str, Any]:
    criteria = {
        "unusual_name": unusual_name(name, path),
        "high_resource_usage": high_resource(cpu_percent, memory_mb),
        "unusual_network_activity": non_localhost_connection(connections),
    }
    points = (NAME_POINTS * criteria["unusual_name"] + RESOURCE_POINTS * criteria["high_resource_usage"]
              + NETWORK_POINTS * criteria["unusual_network_activity"])
    return {"score": points, "criteria": criteria, "flagged": points > 0}


def band(points: int, path: str, signature: str) -> str:
    """Risk band. A signed program in a trusted folder never goes above "unknown"."""
    trusted = in_trusted_folder(path)
    if signature == "Signed" and trusted:
        return "benign" if points < BANDS[2][1] else "unknown"
    for name, minimum in BANDS:
        if points >= minimum:
            return name
    if signature == "Unsigned" or (path and not trusted):
        return "unknown"
    return "benign"
