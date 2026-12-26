"""
Features that only the two rule baselines read ("rules" and "rules_features").

Changing anything here, or in baseline_rules.yar, changes the baselines. Do not
tune either of them on the test samples.
"""

import collections
import math
import os
from pathlib import Path
from typing import Any, Dict, List

import psutil

try:
    import yara
except ImportError:
    yara = None

try:
    import winreg
except ImportError:  # not Windows
    winreg = None

RULES_FILE = Path(__file__).with_name("baseline_rules.yar")
PE_SCAN_BYTES = 2 * 1024 * 1024
ENTROPY_SCAN_BYTES = 1024 * 1024
ENTROPY_WINDOW = 4096
ENTROPY_THRESHOLD = 7.5
COMMON_PORTS = (80, 443, 53, 123, 135, 445)
_SYSTEM_FOLDERS = ("c:\\windows\\system32", "c:\\windows\\syswow64")
_AUTORUN_TRUSTED = ("c:\\windows", "c:\\program files", "c:\\program files (x86)")


def _head(path: Path, size: int) -> bytes:
    with path.open("rb") as handle:
        return handle.read(size)


def count_pe_headers(path: Path) -> int:
    data, found, index = _head(path, PE_SCAN_BYTES), 0, 0
    while (index := data.find(b"MZ", index)) != -1:
        if index + 0x40 < len(data):
            pe = index + int.from_bytes(data[index + 0x3C:index + 0x40], "little")
            found += data[pe:pe + 4] == b"PE\x00\x00"
        index += 2
    return found


def _entropy(chunk: bytes) -> float:
    return -sum(n / len(chunk) * math.log2(n / len(chunk)) for n in collections.Counter(chunk).values())


def count_high_entropy_regions(path: Path) -> int:
    data = _head(path, ENTROPY_SCAN_BYTES)
    return sum(1 for offset in range(0, len(data), ENTROPY_WINDOW)
               if _entropy(data[offset:offset + ENTROPY_WINDOW]) > ENTROPY_THRESHOLD)


def path_deviation(path: str, name: str) -> bool:
    path, name = (path or "").lower(), (name or "").lower()
    if not path:
        return False
    if any(b in name for b in ("dllhost.exe", "rundll32.exe", "svchost.exe", "mshta.exe", "regsvr32.exe")) \
            and not path.startswith(_SYSTEM_FOLDERS):
        return True
    return path.startswith(("c:\\users\\", "c:\\temp", "c:\\windows\\temp")) and not any(
        part in path for part in ("\\appdata\\local\\", "\\appdata\\roaming\\", "\\program files"))


def _suspicious_autorun(value: str) -> bool:
    value = value.lower()
    if "-enc " in value or "frombase64string" in value or ("powershell" in value and "-enc" in value):
        return True
    return not value.startswith(_AUTORUN_TRUSTED) and (
        "\\users\\" in value or "\\appdata\\" in value or value.strip().endswith(".ps1"))


def registry_persistence() -> bool:
    """Looks at the whole machine, not only at the examined process."""
    if winreg is None:
        return False
    run = r"Software\Microsoft\Windows\CurrentVersion\Run"
    for hive, subkey in ((winreg.HKEY_CURRENT_USER, run), (winreg.HKEY_LOCAL_MACHINE, run),
                         (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
                         (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services")):
        try:
            with winreg.OpenKey(hive, subkey) as key:
                values = [winreg.EnumValue(key, i)[1] for i in range(winreg.QueryInfoKey(key)[1])]
        except OSError:
            continue
        if any(isinstance(v, str) and _suspicious_autorun(v) for v in values):
            return True
    return False


def _mapped_files(pid: int) -> List[str]:
    try:
        return [m.path or "" for m in psutil.Process(pid).memory_maps()]
    except (psutil.Error, OSError):
        return []


def suspicious_network(connections: List[Dict[str, Any]]) -> bool:
    ports = [c["remote"].rsplit(":", 1)[-1] for c in connections if c.get("remote")]
    return sum(1 for p in ports if p.isdigit() and int(p) > 1024 and int(p) not in COMMON_PORTS) >= 2


def dump_features(dump_path: str, process: Dict[str, Any]) -> Dict[str, Any]:
    """None means "not measured"."""
    dump = Path(dump_path)
    files = _mapped_files(int(process["pid"]))
    features: Dict[str, Any] = {"yara_rules_hit": None}
    if yara is not None:
        try:
            features["yara_rules_hit"] = sorted(m.rule for m in yara.compile(str(RULES_FILE)).match(str(dump)))
        except yara.Error as exc:
            features["yara_error"] = str(exc)
    features["pe_headers"] = count_pe_headers(dump)
    features["high_entropy_regions"] = count_high_entropy_regions(dump)
    features["path_deviation"] = path_deviation(process.get("path", ""), process.get("name", ""))
    features["registry_persistence"] = registry_persistence()
    features["injection_heuristic"] = sum(1 for f in files if not f or f == "[anon]" or f.startswith("\\Device\\")) >= 3
    features["hollowing_heuristic"] = bool(features["pe_headers"]) and any(f and not os.path.exists(f) for f in files)
    features["suspicious_network"] = suspicious_network(process.get("connections") or [])
    return features
