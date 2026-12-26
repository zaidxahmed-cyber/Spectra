"""
SPECTRA Malware Detection System - Detection Utilities (OOP Implementation)
Refactored from functional to Object-Oriented Programming
"""
import sys
import os
import json
import time
import hashlib
import subprocess
import threading
import logging
import math
import re
import collections
import shutil
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

# Robust config import — works when run as 'server.detection_utils' (PyInstaller/api_server)
# AND when imported directly from the server/ directory.

# Define defaults at module level
PROCDUMP_PATH     = "tools/procdump.exe"
VOLATILITY_PY     = "tools/vol.exe"
VOL_PLUGINS       = ["windows.pslist", "windows.cmdline", "windows.malfind",
                     "windows.netscan", "windows.yarascan"]
DUMP_METHOD       = "procdump"
PROCDUMP_MODE     = "-ma"
PROCDUMP_TIMEOUT  = 60
PROCDUMP_RETRIES  = 1
PROCDUMP_BACKOFF  = 1.0
MIN_PID           = 4
SKIP_PROCESS_NAMES = {"system", "idle"}
YARA_WEIGHT       = 6.0
PE_HIT_WEIGHT     = 2.0
ENTROPY_WEIGHT    = 1.5
MALFIND_WEIGHT    = 5.0
SUSPICIOUS_SCORE_THRESHOLD = 6.0
ENTROPY_THRESHOLD = 7.5
ENTROPY_CHUNK_MB  = 1
MIN_SUSPICION_FOR_DUMP = 0
MAX_DUMP_WORKERS  = 4
DEFAULT_YARA      = ""
WMI_EVENT_POLL_MS = 2000

config = None

try:
    from server import config as _cfg
    from server.config import *  # packaged / started via api_server.py
    config = _cfg
except (ImportError, ModuleNotFoundError):
    try:
        import config as _cfg  # type: ignore
        from config import *   # started directly from server/ dir
        config = _cfg
    except (ImportError, ModuleNotFoundError):
        # Fallback config object
        class _FallbackConfig:
            REKALL_PATH = ""
            FEATURE_ENGINES = ['volatility']
        config = _FallbackConfig()
        from pathlib import Path as _Path
        import os as _os
        ANALYSIS_DIR = _Path(_os.getcwd()) / "SpectraAnalysis"

if config is None:
    class _FallbackConfig:
        REKALL_PATH = ""
        FEATURE_ENGINES = ['volatility']
    config = _FallbackConfig()


# Import MITRE ATT&CK detection module - works both in dev and PyInstaller bundle
MITRE_AVAILABLE = False
detect_mitre_techniques = None
determine_attack_stage = None
generate_feature_explanations = None
try:
    from server.mitre_detection import detect_mitre_techniques, determine_attack_stage, generate_feature_explanations
    MITRE_AVAILABLE = True
except (ImportError, ModuleNotFoundError):
    try:
        from mitre_detection import detect_mitre_techniques, determine_attack_stage, generate_feature_explanations
        MITRE_AVAILABLE = True
    except (ImportError, ModuleNotFoundError):
        logging.warning("MITRE detection module not available - using stubs")
        def detect_mitre_techniques(proc_rec, analysis_data):
            return []
        def determine_attack_stage(mitre_techniques):
            return "benign"
        def generate_feature_explanations(proc_rec, analysis_data, mitre_techniques):
            return []

# System / process libs
try:
    import psutil
except Exception:
    pass

# WMI optional (richer process info)
try:
    import wmi
    import pythoncom
    WMI_AVAILABLE = True
except Exception:
    WMI_AVAILABLE = False

# YARA optional
try:
    import yara
    YARA_AVAILABLE = True
except Exception:
    YARA_AVAILABLE = False

# Windows registry helper (read-only)
try:
    import winreg
    WINREG_AVAILABLE = True
except Exception:
    WINREG_AVAILABLE = False


# =========================================================================
# UTILITY CLASSES
# =========================================================================

class Utils:
    """Utility helper methods"""
    
    @staticmethod
    def ts() -> str:
        """Return full timestamp"""
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    @staticmethod
    def ts_short() -> str:
        """Return short timestamp for filenames"""
        return datetime.now().strftime("%Y%m%d_%H%M%S")
    
    @staticmethod
    def sha256_of_file(path: Path) -> str:
        """Calculate SHA256 hash of file"""
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    
    @staticmethod
    def safe_proc_filename(pid: int, name: str) -> str:
        """Generate safe filename for process"""
        safe = re.sub(r'[^A-Za-z0-9_\-\.]', '_', (name or "proc"))
        return f"{pid}_{safe}_{Utils.ts_short()}"
    
    @staticmethod
    def is_trusted_path(path: str) -> bool:
        """Check if path is in trusted system directories"""
        if not path:
            return False
        l = path.lower()
        trusted_prefixes = [
            "c:\\windows\\system32",
            "c:\\windows\\syswow64",
            "c:\\program files",
            "c:\\program files (x86)",
            "c:\\windows"
        ]
        return any(l.startswith(p) for p in trusted_prefixes)


# =========================================================================
# PROCESS COLLECTOR CLASS
# =========================================================================

class ProcessCollector:
    """Handles process collection using psutil and WMI"""
    
    def __init__(self):
        self.logger = logging.getLogger(self.__class__.__name__)
    
    def collect_processes_psutil(self) -> List[Dict[str, Any]]:
        """Collect system processes using psutil"""
        processes = []
        for p in psutil.process_iter(attrs=['pid', 'name', 'exe', 'cmdline', 'ppid', 'create_time', 'cpu_percent', 'memory_info']):
            try:
                info = p.info
                # Get CPU and memory usage
                try:
                    cpu_usage = p.cpu_percent(interval=0.1)
                except:
                    cpu_usage = 0.0
                
                try:
                    mem_info = p.memory_info()
                    memory_usage = mem_info.rss / (1024 * 1024)  # Convert to MB
                except:
                    memory_usage = 0.0
                
                process_data = {
                    "pid": int(info.get("pid") or 0),
                    "name": str(info.get("name") or ""),
                    "path": str(info.get("exe") or ""),
                    "cpuUsage": round(cpu_usage, 1),
                    "memoryUsage": round(memory_usage, 1),
                    "suspicionScore": 0,
                    "status": "running",
                    "ppid": int(info.get("ppid") or 0),
                    "createTime": int(info.get("create_time")) if info.get("create_time") else None
                }
                processes.append(process_data)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        
        return processes
    
    def is_candidate(self, proc: Dict[str, Any]) -> bool:
        """Determine if process is a candidate for analysis"""
        pid = proc.get("pid", 0)
        if pid < MIN_PID:
            return False
        
        name = (proc.get("name") or "").lower()
        if name in SKIP_PROCESS_NAMES:
            return False
        
        return True


# =========================================================================
# MEMORY DUMPER CLASS (ProcDump)
# =========================================================================

class MemoryDumper:
    """Handles memory dump creation using ProcDump"""
    
    def __init__(self):
        self.logger = logging.getLogger(self.__class__.__name__)
        self.procdump_path = PROCDUMP_PATH
        self.mode = PROCDUMP_MODE
        self.timeout = PROCDUMP_TIMEOUT
        self.retries = PROCDUMP_RETRIES
        self.backoff = PROCDUMP_BACKOFF
    
    def run_procdump(self, pid: int, name: str, out_dir: Path) -> Optional[Dict[str, Any]]:
        """Execute ProcDump to create memory dump.
        Naming convention: {name}_{pid}.dmp  (consistent with api_server.py)
        Paper: ProcDump invoked with -ma flag via Python subprocess module.
        """
        safe_name = re.sub(r'[^A-Za-z0-9_\-\.]', '_', (name or "proc"))
        dump_filename = f"{safe_name}_{pid}.dmp"
        dump_path = out_dir / dump_filename
        cmd = [self.procdump_path, "-accepteula", self.mode, str(pid), str(dump_path)]
        
        attempt = 0
        last_err = None
        
        while attempt <= self.retries:
            attempt += 1
            try:
                proc = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                    timeout=self.timeout
                )
                
                if dump_path.exists() and dump_path.stat().st_size > 0:
                    sha = Utils.sha256_of_file(dump_path)
                    return {
                        "pid": pid,
                        "name": name,
                        "dump_path": str(dump_path),
                        "sha256": sha,
                        "size": dump_path.stat().st_size
                    }
                else:
                    stderr = proc.stderr.decode(errors="ignore") if proc.stderr else ""
                    last_err = f"rc={proc.returncode} stderr={stderr[:400]}"
                    
            except subprocess.TimeoutExpired:
                last_err = "timeout"
            except FileNotFoundError:
                self.logger.error(f"ProcDump not found at {self.procdump_path}")
                return None
            except Exception as e:
                last_err = str(e)
            
            time.sleep(self.backoff)
        
        self.logger.warning(f"ProcDump failed for PID {pid} ({name}): {last_err}")
        return None


# =========================================================================
# VOLATILITY ANALYZER CLASS
# =========================================================================

class VolatilityAnalyzer:
    """Handles Volatility framework analysis"""
    
    def __init__(self):
        self.logger = logging.getLogger(self.__class__.__name__)
        self.volatility_path = VOLATILITY_PY
        self.plugins = VOL_PLUGINS
    
    def run_plugins(self, dump_path: Path, out_dir: Path, yara_file: Path = None) -> Dict[str, Any]:
        """Run Volatility plugins on memory dump.
        Per the Argus paper, plugins are run unconditionally on every suspected process dump.
        Plugins: pslist, cmdline, malfind, netscan, yarascan.
        Output is stored as JSON files and then the text content is also extracted
        so regex patterns from Table 3 of the paper can be applied.
        """
        results = {}
        vol_out_dir = out_dir / "vol_outputs"
        vol_out_dir.mkdir(parents=True, exist_ok=True)

        # vol.exe path — if it's an exe wrapper, invoke directly; otherwise use sys.executable
        vol_path = str(self.volatility_path)
        is_exe = vol_path.lower().endswith(".exe")

        for plugin in self.plugins:
            safe_plugin = plugin.replace(".", "_")
            out_file = vol_out_dir / f"{dump_path.stem}_{safe_plugin}.json"

            if is_exe:
                cmd = [
                    vol_path,
                    "-f", str(dump_path),
                    plugin,
                    "--output=json",
                    "--output-file", str(out_file)
                ]
            else:
                cmd = [
                    sys.executable,
                    vol_path,
                    "-f", str(dump_path),
                    plugin,
                    "--output=json",
                    "--output-file", str(out_file)
                ]

            # yarascan requires the YARA rules file
            if "yarascan" in plugin and yara_file and yara_file.exists():
                cmd += ["--yara-file", str(yara_file)]

            try:
                proc = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                    timeout=300
                )

                if out_file.exists() and out_file.stat().st_size > 50:
                    results[plugin] = str(out_file)
                else:
                    stderr = proc.stderr.decode(errors="ignore") if proc.stderr else ""
                    try:
                        with open(out_file, "w", encoding="utf-8") as fh:
                            json.dump({"error": stderr.strip()}, fh, indent=2)
                        results[plugin] = str(out_file)
                    except Exception:
                        results[plugin] = {"error": stderr.strip()}

            except subprocess.TimeoutExpired:
                results[plugin] = {"error": "timeout"}
            except Exception as e:
                results[plugin] = {"error": str(e)}

        return results

    def extract_features_from_outputs(self, vol_outputs: Dict[str, Any]) -> dict:
        """Parse actual Volatility JSON output files and run Table-3 regex patterns.
        This is the correct pipeline: Volatility JSON → text extraction → regex features.
        Previously extract_volatility_features() was only called on synthetic proxy text;
        now it runs on real Volatility output.
        """
        combined_text_parts = []

        for plugin, val in vol_outputs.items():
            if not isinstance(val, str):
                continue
            try:
                p = Path(val)
                if not p.exists() or p.stat().st_size < 10:
                    continue
                raw = p.read_text(encoding="utf-8", errors="ignore")
                # JSON output from Volatility — flatten to plain text for regex
                try:
                    parsed = json.loads(raw)
                    # Recursively dump all string values so regex can find them
                    combined_text_parts.append(_flatten_json_to_text(parsed))
                except json.JSONDecodeError:
                    # Already text format
                    combined_text_parts.append(raw)
            except Exception:
                continue

        combined_text = "\n".join(combined_text_parts)
        return extract_volatility_features(combined_text)


# =========================================================================
# FEATURE EXTRACTOR CLASS
# =========================================================================

class FeatureExtractor:
    """Handles feature extraction from memory dumps and processes"""
    
    def __init__(self):
        self.logger = logging.getLogger(self.__class__.__name__)
    
    def scan_pe_headers(self, path: Path, max_scan_mb: int = 2) -> List[Dict[str, Any]]:
        """Scan for PE headers in memory dump"""
        findings = []
        try:
            size = path.stat().st_size
            read_len = min(size, max_scan_mb * 1024 * 1024)
            with path.open("rb") as fh:
                data = fh.read(read_len)
            
            idx = 0
            while True:
                idx = data.find(b"MZ", idx)
                if idx == -1:
                    break
                try:
                    if idx + 0x40 < len(data):
                        e_lfanew = int.from_bytes(data[idx+0x3C:idx+0x40], "little")
                        pe_offset = idx + e_lfanew
                        if pe_offset + 4 < len(data) and data[pe_offset:pe_offset+4] == b"PE\x00\x00":
                            findings.append({"mz_offset": idx, "pe_offset": pe_offset})
                except Exception:
                    pass
                idx += 2
        except Exception as e:
            self.logger.debug(f"PE scan error for {path}: {str(e)}")
        
        return findings
    
    def entropy_scan(self, path: Path, max_scan_mb: int = ENTROPY_CHUNK_MB, win: int = 4096) -> List[Dict[str, Any]]:
        """Scan for high entropy regions in memory dump"""
        hits = []
        try:
            max_scan = min(path.stat().st_size, max_scan_mb * 1024 * 1024)
            with path.open("rb") as fh:
                data = fh.read(max_scan)
            
            for offset in range(0, len(data), win):
                chunk = data[offset:offset+win]
                if not chunk:
                    break
                
                freq = collections.Counter(chunk)
                ent = 0.0
                for v in freq.values():
                    p = v / len(chunk)
                    ent -= p * math.log2(p)
                
                if ent > ENTROPY_THRESHOLD:
                    hits.append({"offset": offset, "entropy": round(ent, 3)})
        except Exception as e:
            self.logger.debug(f"Entropy scan error for {path}: {str(e)}")
        
        return hits
    
    def yara_scan_file(self, path: Path, yara_rules_path: Path) -> List[Dict[str, Any]]:
        """Scan file with YARA rules"""
        hits = []
        if not YARA_AVAILABLE or not yara_rules_path.exists():
            return hits
        
        try:
            rules = yara.compile(str(yara_rules_path))
            matches = rules.match(str(path))
            for m in matches:
                hits.append({"rule": m.rule})
        except Exception as e:
            self.logger.debug(f"YARA error scanning {path}: {str(e)}")
        
        return hits
    
    def get_parent_chain(self, pid: int, depth: int = 6) -> List[Dict[str, Any]]:
        """Get parent process chain"""
        chain = []
        try:
            p = psutil.Process(pid)
            steps = 0
            while p and steps < depth:
                try:
                    exe = p.exe()
                except Exception:
                    exe = ""
                chain.append({"pid": p.pid, "name": p.name(), "exe": exe})
                try:
                    p = p.parent()
                except Exception:
                    break
                steps += 1
        except Exception:
            pass
        
        return chain
    
    def get_open_connections(self, pid: int) -> List[Dict[str, Any]]:
        """Get network connections for process"""
        conns = []
        try:
            p = psutil.Process(pid)
            read = p.net_connections if hasattr(p, "net_connections") else p.connections  # renamed in psutil 6
            for c in read(kind='inet'):
                try:
                    laddr = "%s:%s" % (c.laddr.ip, c.laddr.port) if c.laddr else ""
                except Exception:
                    laddr = ""
                try:
                    raddr = "%s:%s" % (c.raddr.ip, c.raddr.port) if c.raddr else ""
                except Exception:
                    raddr = ""
                conns.append({
                    "fd": c.fd,
                    "family": str(c.family),
                    "type": str(c.type),
                    "laddr": laddr,
                    "raddr": raddr,
                    "status": c.status
                })
        except Exception:
            pass
        
        return conns
    
    def get_loaded_modules(self, pid: int) -> List[str]:
        """Get loaded modules for process"""
        mods = []
        try:
            p = psutil.Process(pid)
            for m in p.memory_maps():
                try:
                    if m.path:
                        mods.append(m.path)
                except Exception:
                    continue
        except Exception:
            pass
        
        return mods


# =========================================================================
# HEURISTIC DETECTOR CLASS
# =========================================================================

class HeuristicDetector:
    """Handles heuristic-based malware detection"""
    
    def __init__(self):
        self.logger = logging.getLogger(self.__class__.__name__)
    
    def detect_parent_child_anomaly(self, proc_rec: Dict[str, Any], snapshot: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Detect parent-child process anomalies"""
        result = {"anomaly": False, "reason": None}
        try:
            child_name = (proc_rec.get("Name") or "").lower()
            parent_pid = proc_rec.get("ParentProcessId")
            parent = next((p for p in snapshot if p.get("ProcessId") == parent_pid), None)
            
            script_bins = {
                "mshta.exe", "wscript.exe", "cscript.exe",
                "powershell.exe", "pwsh.exe", "regsvr32.exe", "rundll32.exe"
            }
            
            if child_name in script_bins and parent:
                parent_name = (parent.get("Name") or "").lower()
                allowed_parents = {
                    "explorer.exe", "svchost.exe", "services.exe",
                    "taskeng.exe", "taskhostw.exe", "cmd.exe",
                    "powershell.exe", "mmc.exe"
                }
                if parent_name not in allowed_parents:
                    result["anomaly"] = True
                    result["reason"] = f"{child_name} spawned by unusual parent {parent_name} (pid {parent_pid})"
        except Exception:
            pass
        
        return result
    
    def detect_exec_path_deviation(self, exe_path: str, name: str) -> Dict[str, Any]:
        """Detect execution path deviations"""
        out = {"deviation": False, "reason": None}
        if not exe_path:
            return out
        
        name_l = (name or "").lower()
        path_l = exe_path.lower()
        
        sys_bins = {"dllhost.exe", "rundll32.exe", "svchost.exe", "mshta.exe", "regsvr32.exe"}
        for b in sys_bins:
            if b in name_l:
                trusted = ["c:\\windows\\system32", "c:\\windows\\syswow64"]
                if not any(path_l.startswith(tp) for tp in trusted):
                    out["deviation"] = True
                    out["reason"] = f"{name} running from unusual path: {exe_path}"
                    return out
        
        if any(path_l.startswith(p) for p in ["c:\\users\\", "c:\\temp", "c:\\windows\\temp"]):
            if not any(p in path_l for p in ("\\appdata\\local\\", "\\appdata\\roaming\\", "\\program files")):
                out["deviation"] = True
                out["reason"] = f"{name} running from user/temp path: {exe_path}"
        
        return out
    
    def detect_registry_persistence(self) -> Dict[str, Any]:
        """Detect registry persistence mechanisms"""
        suspicious = {}
        if not WINREG_AVAILABLE:
            return suspicious
        
        keys_to_check = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services")
        ]
        
        for hive, subkey in keys_to_check:
            try:
                handle = winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ)
            except Exception:
                continue
            
            try:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(handle, i)
                    except OSError:
                        break
                    i += 1
                    
                    if isinstance(val, str):
                        v = val.lower()
                        if "-enc " in v or "frombase64string" in v or ("powershell" in v and ("-encodedcommand" in v or "-enc" in v)):
                            suspicious.setdefault(f"{hive}\\{subkey}", []).append({name: val})
                        elif not Utils.is_trusted_path(v) and ("\\users\\" in v or "\\appdata\\" in v or v.strip().endswith(".ps1")):
                            suspicious.setdefault(f"{hive}\\{subkey}", []).append({name: val})
            except Exception:
                pass
            
            try:
                winreg.CloseKey(handle)
            except Exception:
                pass
        
        return suspicious
    
    def detect_process_hollowing(self, dump_path: Path, pid: int, feature_extractor: 'FeatureExtractor') -> Dict[str, Any]:
        """Detect process hollowing heuristics"""
        out = {"hollowing": False, "reason": None}
        try:
            pe_hits = feature_extractor.scan_pe_headers(dump_path)
            modules = feature_extractor.get_loaded_modules(pid)
            
            missing_files = []
            for m in modules:
                if not m:
                    continue
                try:
                    if not os.path.exists(m):
                        missing_files.append(m)
                except Exception:
                    continue
            
            if pe_hits and missing_files:
                out["hollowing"] = True
                out["reason"] = f"PE headers found in memory and modules missing on-disk: {missing_files[:3]}"
        except Exception:
            pass
        
        return out
    
    def detect_code_injection(self, pid: int) -> Dict[str, Any]:
        """Detect code injection heuristics"""
        out = {"injection": False, "reason": None}
        try:
            p = psutil.Process(pid)
            anon_regions = 0
            for m in p.memory_maps():
                try:
                    mp = getattr(m, "path", "")
                    if not mp or mp == '[anon]' or (isinstance(mp, str) and mp.startswith("\\Device\\")):
                        anon_regions += 1
                except Exception:
                    continue
            
            if anon_regions >= 3:
                out["injection"] = True
                out["reason"] = f"Multiple anonymous memory regions ({anon_regions})"
        except Exception:
            pass
        
        return out
    
    def detect_suspicious_network(self, pid: int, feature_extractor: 'FeatureExtractor') -> Dict[str, Any]:
        """Detect suspicious network activity"""
        out = {"network_suspicious": False, "reason": None, "connections": []}
        try:
            conns = feature_extractor.get_open_connections(pid)
            out["connections"] = conns
            
            suspicious_count = 0
            for c in conns:
                r = c.get("raddr") or ""
                if not r:
                    continue
                
                parts = r.rsplit(":", 1)
                if len(parts) == 2:
                    rip, rport = parts[0], parts[1]
                else:
                    rip, rport = parts[0], ""
                
                try:
                    port = int(rport) if rport else 0
                except:
                    port = 0
                
                if port not in (80, 443, 53, 123, 135, 445) and port > 1024:
                    suspicious_count += 1
            
            if suspicious_count >= 2 and len(conns) > 0:
                out["network_suspicious"] = True
                out["reason"] = f"{suspicious_count} outbound connections to uncommon ports"
        except Exception:
            pass
        
        return out
    
    def calculate_suspicion_score(self, proc: Dict[str, Any]) -> int:
        """Calculate score strictly from unusual name, high resource, and unusual network activity."""
        score = 0

        name = (proc.get("name") or "").lower().replace(".exe", "")
        path = (proc.get("path") or "").lower()
        cpu_usage = float(proc.get("cpuUsage") or 0)
        memory_usage = float(proc.get("memoryUsage") or 0)

        unusual_name = False
        if name:
            unusual_name = len(name) <= 3
            digit_ratio = sum(1 for char in name if char.isdigit()) / max(1, len(name))
            if digit_ratio > 0.4:
                unusual_name = True
            if any(base in name for base in ["svchost", "csrss", "lsass", "winlogon", "services", "smss"]) and any(char.isdigit() for char in name):
                unusual_name = True
            if path and not Utils.is_trusted_path(path) and any(token in path for token in ["\\users\\", "\\appdata\\", "\\temp", "\\downloads\\"]):
                unusual_name = True

        high_resource = cpu_usage > 50 or memory_usage > 300

        unusual_network = False
        pid = int(proc.get("pid") or 0)
        if pid:
            try:
                for conn in psutil.Process(pid).connections(kind="inet"):
                    remote = getattr(conn, "raddr", None)
                    ip = getattr(remote, "ip", "")
                    if ip and ip not in ("127.0.0.1", "::1"):
                        unusual_network = True
                        break
            except Exception:
                pass

        if unusual_name:
            score += 35
        if high_resource:
            score += 30
        if unusual_network:
            score += 35

        return min(score, 100)


# =========================================================================
# MALWARE DETECTOR CLASS (Main Orchestrator)
# =========================================================================

class MalwareDetector:
    """Main orchestrator class for malware detection pipeline"""
    
    def __init__(self):
        self.logger = logging.getLogger(self.__class__.__name__)
        self.memory_dumper = MemoryDumper()
        self.volatility_analyzer = VolatilityAnalyzer()
        self.feature_extractor = FeatureExtractor()
        self.heuristic_detector = HeuristicDetector()
    
    def analyze_dump(self, dump_info: Dict[str, Any], iter_folder: Path) -> Dict[str, Any]:
        """Analyze memory dump with full detection pipeline"""
        dump_path = Path(dump_info["dump_path"])
        result = {
            "pid": dump_info.get("pid"),
            "name": dump_info.get("name"),
            "dump_path": str(dump_path),
            "sha256": dump_info.get("sha256"),
            "size": dump_info.get("size"),
            "timestamp": Utils.ts()
        }
        
        # Prepare YARA rules
        yara_file = iter_folder / "yara_rules.yar"
        try:
            custom_rules_path = ANALYSIS_DIR / "YARA" / "custom_rules.yar"
            if custom_rules_path.exists():
                shutil.copy(custom_rules_path, yara_file)
            elif not yara_file.exists():
                with yara_file.open("w", encoding="utf-8") as fh:
                    fh.write(DEFAULT_YARA)
        except Exception as e:
            self.logger.warning(f"Failed to prepare YARA rules: {e}")
        
        # Feature extraction
        yara_hits = self.feature_extractor.yara_scan_file(dump_path, yara_file) if yara_file.exists() and YARA_AVAILABLE else []
        pe_hits = self.feature_extractor.scan_pe_headers(dump_path)
        entropy_hits = self.feature_extractor.entropy_scan(dump_path)
        
        # Calculate initial score
        score = 0.0
        score += len(yara_hits) * YARA_WEIGHT
        score += len(pe_hits) * PE_HIT_WEIGHT
        score += len(entropy_hits) * ENTROPY_WEIGHT
        
        # Get process info
        pid = dump_info.get("pid")
        exe_path_checked = ""
        try:
            proc = psutil.Process(int(pid))
            exe_path_checked = proc.exe() if proc.exe() else ""
        except Exception:
            exe_path_checked = ""
        
        # Heuristic detection
        exec_path_dev = self.heuristic_detector.detect_exec_path_deviation(exe_path_checked, dump_info.get("name"))
        registry_susp = self.heuristic_detector.detect_registry_persistence()
        injection = self.heuristic_detector.detect_code_injection(pid)
        hollow = self.heuristic_detector.detect_process_hollowing(dump_path, pid, self.feature_extractor)
        network = self.heuristic_detector.detect_suspicious_network(pid, self.feature_extractor)
        
        # Volatility analysis — run UNCONDITIONALLY on all suspected processes.
        # Per the Argus paper, Volatility is the PRIMARY analysis tool, not conditional.
        vol_outputs = self.volatility_analyzer.run_plugins(
            dump_path, iter_folder / "dumps", yara_file=yara_file
        )

        # Extract features from REAL Volatility JSON output (Table 3 regex patterns)
        vol_regex_features = self.volatility_analyzer.extract_features_from_outputs(vol_outputs)

        # Boost score for VAD PAGE_EXECUTE_READWRITE found in real Volatility output
        if "PAGE_EXECUTE_READWRITE" in vol_regex_features.get("vad_protection", []):
            score += 3.0

        # Check malfind results
        malfind_flag = False
        try:
            mal_out = vol_outputs.get("windows.malfind")
            if isinstance(mal_out, str):
                p = Path(mal_out)
                if p.exists() and p.stat().st_size > 50:
                    try:
                        with p.open("r", encoding="utf-8") as fh:
                            j = json.load(fh)
                            # malfind returns rows — any rows = injection found
                            if j and (isinstance(j, list) or
                                      (isinstance(j, dict) and j.get("rows"))):
                                malfind_flag = True
                    except Exception:
                        malfind_flag = True
        except Exception:
            malfind_flag = False

        if malfind_flag:
            score += MALFIND_WEIGHT
        
        # Adjust score based on heuristics
        if exec_path_dev.get("deviation"):
            score += 1.5
        if registry_susp:
            score += 2.0
        if injection.get("injection"):
            score += 2.0
        if hollow.get("hollowing"):
            score += 2.5
        if network.get("network_suspicious"):
            score += 1.5
        
        # Count medium indicators
        medium_indicators = 0
        medium_indicators += 1 if exec_path_dev.get("deviation") else 0
        medium_indicators += 1 if registry_susp else 0
        medium_indicators += 1 if injection.get("injection") else 0
        medium_indicators += 1 if network.get("network_suspicious") else 0
        medium_indicators += 1 if len(pe_hits) > 0 else 0
        medium_indicators += 1 if len(entropy_hits) > 0 else 0
        
        # Determine label
        label = "benign"
        reasons = []
        
        if len(yara_hits) > 0:
            label = "suspicious"
            reasons.append("yara_hits")
        elif malfind_flag:
            label = "suspicious"
            reasons.append("malfind")
        elif score >= SUSPICIOUS_SCORE_THRESHOLD and medium_indicators >= 2:
            label = "suspicious"
            reasons.append("high_score_and_multiple_indicators")
        
        if Utils.is_trusted_path(exe_path_checked) and not yara_hits and not malfind_flag and score < (SUSPICIOUS_SCORE_THRESHOLD / 2) and medium_indicators < 2:
            label = "benign"
            reasons = ["trusted_path_no_indicators"]
        
        # Store analysis results
        result["analysis"] = {
            "yara_hits": yara_hits,
            "pe_hits": pe_hits,
            "entropy_hits": entropy_hits,
            "vol_outputs": vol_outputs,
            "vol_regex_features": vol_regex_features,   # Real Volatility output parsed features
            "malfind_flag": malfind_flag,
            "exec_path_deviation": exec_path_dev,
            "registry_persistence": registry_susp,
            "injection_heuristic": injection,
            "hollowing_heuristic": hollow,
            "network_heuristic": network,
            "exe_path_checked": exe_path_checked
        }
        
        # MITRE ATT&CK Detection
        if MITRE_AVAILABLE:
            try:
                proc_rec = {
                    "ProcessId": pid,
                    "Name": dump_info.get("name"),
                    "CommandLine": "",
                    "ExecutablePath": exe_path_checked
                }
                
                mitre_techniques = detect_mitre_techniques(proc_rec, result["analysis"])
                attack_stage = determine_attack_stage(mitre_techniques)
                feature_explanations = generate_feature_explanations(proc_rec, result["analysis"], mitre_techniques)
                
                result["mitre_techniques"] = mitre_techniques
                result["attack_stage"] = attack_stage
                result["explained_features"] = feature_explanations
                
                # Adjust score based on attack stage
                if attack_stage == "final":
                    score += 10.0
                    reasons.append("final_stage_attack")
                elif attack_stage == "operational":
                    score += 5.0
                    reasons.append("operational_stage_attack")
                elif attack_stage == "pre-operational":
                    score += 3.0
                    reasons.append("pre_operational_stage_attack")
                
                # Re-evaluate label
                if attack_stage in ["operational", "final"] and label == "benign":
                    label = "suspicious"
                    reasons.append("advanced_attack_stage")
                    
            except Exception as e:
                self.logger.warning(f"MITRE detection failed for PID {pid}: {e}")
                result["mitre_techniques"] = []
                result["attack_stage"] = "benign"
                result["explained_features"] = []
        
        result["score"] = round(score, 2)
        result["label"] = label
        result["reasons"] = reasons
        
        return result
    
    def analyze_process(self, proc_info: Dict[str, Any], iter_folder: Path) -> Dict[str, Any]:
        """
        Main entry point for analyzing a process.
        Performs memory dump and full analysis pipeline.
        """
        pid = proc_info.get("pid") or proc_info.get("ProcessId")
        name = proc_info.get("name") or proc_info.get("Name")
        
        dumps_dir = iter_folder / "dumps"
        dumps_dir.mkdir(parents=True, exist_ok=True)
        
        # Run ProcDump
        dump_info = self.memory_dumper.run_procdump(pid, name, dumps_dir)
        
        if not dump_info:
            # Save dump failure info
            fail_result = {
                "pid": pid,
                "name": name,
                "label": "dump_failed",
                "score": 0,
                "reasons": ["dump_failed"],
                "mitre_techniques": [],
                "attack_stage": "benign",
                "timestamp": Utils.ts()
            }
            
            # Save to features folder
            fail_file = iter_folder / "features" / f"{Utils.safe_proc_filename(pid, name)}_dump_failed.json"
            try:
                with fail_file.open("w", encoding="utf-8") as fh:
                    json.dump(fail_result, fh, indent=2)
            except Exception as e:
                self.logger.warning(f"Failed to write dump failure file: {e}")
            
            return fail_result
        
        # Analyze Dump
        analysis = self.analyze_dump(dump_info, iter_folder)
        
        # Add runtime info
        parent_chain = self.feature_extractor.get_parent_chain(pid, depth=6)
        connections = self.feature_extractor.get_open_connections(pid)
        modules = self.feature_extractor.get_loaded_modules(pid)
        analysis["runtime_info"] = {
            "parent_chain": parent_chain,
            "connections": connections,
            "modules": modules
        }
        
        # Save features to appropriate folder
        features_dir = iter_folder / "features" / ("suspicious" if analysis["label"] == "suspicious" else "benign")
        features_dir.mkdir(parents=True, exist_ok=True)
        feature_file = features_dir / f"{Utils.safe_proc_filename(pid, name)}_features.json"
        
        try:
            with feature_file.open("w", encoding="utf-8") as fh:
                json.dump(analysis, fh, indent=2)
            self.logger.info(f"Saved features for PID {pid} to {feature_file}")
        except Exception as e:
            self.logger.warning(f"Failed to write feature file for PID {pid}: {e}")
        
        return analysis


# =========================================================================
# ADDITIONAL FEATURE EXTRACTION ENGINES
# =========================================================================

class RekallAnalyzer:
    """Runs Rekall memory analysis plugins (if installed)"""

    def __init__(self):
        self.logger = logging.getLogger(self.__class__.__name__)
        self.rekall_path = getattr(config, 'REKALL_PATH', '') if hasattr(config, 'REKALL_PATH') else ''

    def run(self, dump_path: Path) -> Dict[str, Any]:
        """Run Rekall plugins on a dump file.  Returns empty dict if not available."""
        if not self.rekall_path or not Path(self.rekall_path).exists():
            return {"available": False}
        results: Dict[str, Any] = {"available": True, "plugins": {}}
        plugins = ["pslist", "malfind", "netscan"]
        for plugin in plugins:
            try:
                proc = subprocess.run(
                    [self.rekall_path, "-f", str(dump_path), plugin, "--output=json"],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    creationflags=subprocess.CREATE_NO_WINDOW
                )
                if proc.returncode == 0:
                    try:
                        results["plugins"][plugin] = json.loads(proc.stdout)
                    except json.JSONDecodeError:
                        results["plugins"][plugin] = proc.stdout[:2000]
            except Exception as e:
                results["plugins"][plugin] = {"error": str(e)}
        return results


class StringsAnalyzer:
    """Extract ASCII/Unicode strings and score suspicious patterns (URLs, IPs, encoded commands)"""

    SUSPICIOUS_PATTERNS = [
        (re.compile(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'), 'url_with_ip', 3),
        (re.compile(r'powershell.*-enc', re.I), 'encoded_powershell', 5),
        (re.compile(r'cmd\.exe\s+/c', re.I), 'cmd_execution', 2),
        (re.compile(r'FromBase64String|Convert\.FromBase64', re.I), 'base64_decode', 4),
        (re.compile(r'Invoke-Expression|IEX\s', re.I), 'invoke_expression', 4),
        (re.compile(r'DownloadString|WebClient|Invoke-WebRequest', re.I), 'download_intent', 4),
        (re.compile(r'HKLM\\|HKCU\\|CurrentVersion\\Run', re.I), 'registry_access', 2),
        (re.compile(r'mimikatz|sekurlsa|lsadump', re.I), 'credential_tool', 6),
        (re.compile(r'net\s+user\s+/add', re.I), 'user_creation', 3),
    ]

    def __init__(self):
        self.logger = logging.getLogger(self.__class__.__name__)

    def run(self, dump_path: Path, max_scan_mb: int = 5) -> Dict[str, Any]:
        """Extract strings and flag suspicious content"""
        result = {"total_strings": 0, "suspicious_strings": [], "score_contribution": 0.0}
        try:
            max_read = min(dump_path.stat().st_size, max_scan_mb * 1024 * 1024)
            with dump_path.open('rb') as f:
                data = f.read(max_read)

            # Extract printable ASCII strings (length >= 6)
            ascii_strings = re.findall(rb'[\x20-\x7e]{6,}', data)
            result["total_strings"] = len(ascii_strings)

            total_score = 0.0
            for s in ascii_strings:
                try:
                    text = s.decode('ascii', errors='ignore')
                except:
                    continue
                for pattern, tag, weight in self.SUSPICIOUS_PATTERNS:
                    if pattern.search(text):
                        result["suspicious_strings"].append({
                            "tag": tag,
                            "match": text[:200],
                            "weight": weight
                        })
                        total_score += weight
                        break  # one tag per string

            result["score_contribution"] = round(total_score, 2)
        except Exception as e:
            self.logger.debug(f"StringsAnalyzer error: {e}")
        return result


class CustomPEAnalyzer:
    """Analyze PE section entropy and header anomalies from memory dumps"""

    def __init__(self):
        self.logger = logging.getLogger(self.__class__.__name__)

    def run(self, dump_path: Path) -> Dict[str, Any]:
        """Scan for PE headers and compute section-level entropy"""
        result = {"pe_headers_found": 0, "high_entropy_sections": 0, "sections": []}
        try:
            max_read = min(dump_path.stat().st_size, 10 * 1024 * 1024)
            with dump_path.open('rb') as f:
                data = f.read(max_read)

            idx = 0
            while True:
                idx = data.find(b"MZ", idx)
                if idx == -1:
                    break
                try:
                    if idx + 0x40 < len(data):
                        e_lfanew = int.from_bytes(data[idx + 0x3C:idx + 0x40], "little")
                        pe_off = idx + e_lfanew
                        if pe_off + 4 < len(data) and data[pe_off:pe_off + 4] == b"PE\x00\x00":
                            result["pe_headers_found"] += 1
                            # Compute entropy of 4KB after PE header
                            section_data = data[pe_off:pe_off + 4096]
                            if len(section_data) > 0:
                                freq = collections.Counter(section_data)
                                ent = 0.0
                                for v in freq.values():
                                    p_val = v / len(section_data)
                                    ent -= p_val * math.log2(p_val)
                                result["sections"].append({"offset": pe_off, "entropy": round(ent, 3)})
                                if ent > 7.0:
                                    result["high_entropy_sections"] += 1
                except Exception:
                    pass
                idx += 2
        except Exception as e:
            self.logger.debug(f"CustomPEAnalyzer error: {e}")
        return result


def run_all_engines(dump_path_str: Optional[str]) -> Dict[str, Any]:
    """Run all configured feature extraction engines on a dump and merge results."""
    engines_cfg = getattr(config, 'FEATURE_ENGINES', ['volatility'])
    results: Dict[str, Any] = {}

    if not dump_path_str:
        return results

    dp = Path(dump_path_str)
    if not dp.exists():
        return results

    if 'strings' in engines_cfg:
        try:
            results['strings'] = StringsAnalyzer().run(dp)
        except Exception as e:
            results['strings'] = {"error": str(e)}

    if 'custom_pe' in engines_cfg:
        try:
            results['custom_pe'] = CustomPEAnalyzer().run(dp)
        except Exception as e:
            results['custom_pe'] = {"error": str(e)}

    if 'rekall' in engines_cfg:
        try:
            results['rekall'] = RekallAnalyzer().run(dp)
        except Exception as e:
            results['rekall'] = {"error": str(e)}

    return results


# =========================================================================
# JSON FLATTENER — converts Volatility JSON output to searchable plain text
# =========================================================================

def _flatten_json_to_text(obj, depth: int = 0) -> str:
    """Recursively extract all string values from a Volatility JSON structure.
    Volatility3 --output=json produces nested dicts/lists of rows.
    We need plain text so that the Table-3 regex patterns can run on it.
    """
    if depth > 20:
        return ""
    parts = []
    if isinstance(obj, str):
        parts.append(obj)
    elif isinstance(obj, (int, float)):
        parts.append(str(obj))
    elif isinstance(obj, dict):
        for v in obj.values():
            parts.append(_flatten_json_to_text(v, depth + 1))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            parts.append(_flatten_json_to_text(item, depth + 1))
    return " ".join(parts)


# =========================================================================
# VOLATILITY REGEX FEATURE EXTRACTOR (Table 3 patterns)
# =========================================================================

# Compiled regex patterns matching Table 3 from the research paper
_VOL_RE = {
    # Execution paths: Windows-style paths (C:\...\file.exe etc.)
    "execution_paths": re.compile(
        r'[a-zA-Z]:[/\\](?:[^\\/:"*?<>|\r\n]+[/\\])*[^\\/:"*?<>|\r\n]+(?:\.[^\\/:"*?<>|\r\n]+)?'
    ),
    # Registry hives and their sub-keys
    "registry_keys": re.compile(
        r'\b(HKCC|HKLM|HKCU|HKCR|HKU|HKEY_CLASSES_ROOT|HKEY_CURRENT_USER|'
        r'HKEY_LOCAL_MACHINE|HKEY_USERS|HKEY_CURRENT_CONFIG)'
        r'(?:[\\\/][A-Za-z0-9\-_. ]+)+',
        re.IGNORECASE
    ),
    # VAD protection flags
    "vad_protection": re.compile(
        r'VAD protection:\s*(PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_READ|'
        r'PAGE_EXECUTE|PAGE_READWRITE|PAGE_READONLY|PAGE_NOACCESS|'
        r'PAGE_WRITECOPY|PAGE_EXECUTE_WRITECOPY)',
        re.IGNORECASE
    ),
    # URLs (hxxp/http/https variants)
    "urls": re.compile(
        r'h[tx][tx]ps?://[^\s\r\n<>"\'\]]+',
        re.IGNORECASE
    ),
    # Source IPs:  "src ip a.b.c.d:port"
    "src_ips": re.compile(
        r'src\s+ip\s+(\b(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b)',
        re.IGNORECASE
    ),
    # Destination IPs: "dst ip a.b.c.d:port"
    "dst_ips": re.compile(
        r'dst\s+ip\s+(\b(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b)',
        re.IGNORECASE
    ),
}


def extract_volatility_features(vol_text: str) -> dict:
    """Extract structured key features from raw Volatility text output.

    Implements the regex extraction logic described in the research paper
    (Table 3 & Table 4). Input is any concatenated Volatility plugin output;
    returns a dict with lists of extracted matches per category.
    """
    if not vol_text:
        return {}

    results: Dict[str, Any] = {
        "execution_paths": [],
        "registry_keys":   [],
        "vad_protection":  [],
        "urls":            [],
        "src_ips":         [],
        "dst_ips":         [],
    }

    # ── Execution paths ──────────────────────────────────────────────────────
    for m in _VOL_RE["execution_paths"].finditer(vol_text):
        path = m.group(0).strip()
        if len(path) > 6 and path not in results["execution_paths"]:
            results["execution_paths"].append(path)

    # ── Registry keys ────────────────────────────────────────────────────────
    for m in _VOL_RE["registry_keys"].finditer(vol_text):
        key = m.group(0).strip()
        if key not in results["registry_keys"]:
            results["registry_keys"].append(key)

    # ── VAD protection flags ─────────────────────────────────────────────────
    for m in _VOL_RE["vad_protection"].finditer(vol_text):
        flag = m.group(1).upper()
        if flag not in results["vad_protection"]:
            results["vad_protection"].append(flag)

    # ── URLs ─────────────────────────────────────────────────────────────────
    for m in _VOL_RE["urls"].finditer(vol_text):
        url = m.group(0).rstrip('.')
        if url not in results["urls"]:
            results["urls"].append(url)

    # ── Source IPs ───────────────────────────────────────────────────────────
    for m in _VOL_RE["src_ips"].finditer(vol_text):
        ip = m.group(1)
        if ip not in results["src_ips"]:
            results["src_ips"].append(ip)

    # ── Destination IPs ──────────────────────────────────────────────────────
    for m in _VOL_RE["dst_ips"].finditer(vol_text):
        ip = m.group(1)
        if ip not in results["dst_ips"]:
            results["dst_ips"].append(ip)

    # Remove empty categories
    return {k: v for k, v in results.items() if v}


def build_volatility_text_from_proc(proc_info: dict, analysis_data: dict) -> str:
    """Synthesise a text block from in-memory proc & analysis data so that
    extract_volatility_features can parse it even when no dump file exists."""
    parts = []
    path = proc_info.get("path") or proc_info.get("exe") or ""
    if path:
        parts.append(path)

    cmd = proc_info.get("commandLine") or proc_info.get("CommandLine") or ""
    if cmd:
        parts.append(cmd)

    # Registry persistence keys
    for reg_path, entries in (analysis_data.get("registry_persistence") or {}).items():
        parts.append(reg_path)
        for entry in entries:
            for v in entry.values():
                parts.append(str(v))

    # Injection / VAD flag hint
    if (analysis_data.get("injection_heuristic") or {}).get("injection"):
        parts.append("VAD protection: PAGE_EXECUTE_READWRITE")

    # Network connections  →  src ip / dst ip
    for conn in (analysis_data.get("network_heuristic") or {}).get("connections", []):
        laddr = conn.get("laddr", "")
        raddr = conn.get("raddr", "")
        if laddr:
            parts.append(f"src ip {laddr}")
        if raddr:
            parts.append(f"dst ip {raddr}")

    # Volatility plugin outputs (if any text files were produced)
    for _key, val in (analysis_data.get("vol_outputs") or {}).items():
        if isinstance(val, str):
            try:
                p = Path(val)
                if p.exists() and p.stat().st_size < 2_000_000:
                    parts.append(p.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                pass

    return "\n".join(parts)


# =========================================================================
# HELPER FUNCTIONS (for backward compatibility with API server)
# =========================================================================

# Create singleton instances
_detector = MalwareDetector()
_heuristic_detector = HeuristicDetector()

def analyze_process(proc_info: Dict[str, Any], iter_folder: Path) -> Dict[str, Any]:
    """Backward compatible function for API server"""
    return _detector.analyze_process(proc_info, iter_folder)

def calculate_suspicion_score(proc: Dict[str, Any]) -> int:
    """Backward compatible function for API server"""
    return _heuristic_detector.calculate_suspicion_score(proc)

def create_iteration_folders(iter_num: int) -> Path:
    """Create iteration folder structure"""
    it = ANALYSIS_DIR / f"iteration{iter_num}"
    it.mkdir(parents=True, exist_ok=True)
    (it / "processes").mkdir(parents=True, exist_ok=True)
    (it / "dumps").mkdir(parents=True, exist_ok=True)
    (it / "features").mkdir(parents=True, exist_ok=True)
    (it / "features" / "benign").mkdir(parents=True, exist_ok=True)
    (it / "features" / "suspicious").mkdir(parents=True, exist_ok=True)
    
    yara_file = it / "yara_rules.yar"
    try:
        if not yara_file.exists():
            with yara_file.open("w", encoding="utf-8") as fh:
                fh.write(DEFAULT_YARA)
    except Exception:
        pass
    
    return it


# =========================================================================
# DEFAULT YARA RULES
# =========================================================================

DEFAULT_YARA = r'''
/*
  SPECTRA YARA rules for fileless malware indicators in process memory dumps.
  Aligned with Argus paper (Singh & Tripathy, Computers & Security, 2025).
  IMPORTANT: filesize conditions removed — ProcDump dumps are 1 MB to 930 MB.
  filesize in YARA refers to the file being scanned (the dump), not matched region.
*/

rule Fileless_PowerShell_Encoded
{
    meta:
        description = "Encoded/obfuscated PowerShell invocations in process memory"
        reference   = "MITRE T1059.001 - Command and Scripting Interpreter: PowerShell"
        confidence  = 8
    strings:
        $s1 = "-EncodedCommand" nocase wide ascii
        $s2 = "EncodedCommand" nocase wide ascii
        $s3 = "FromBase64String" nocase wide ascii
        $s4 = "Invoke-Expression" nocase wide ascii
        $s5 = "IEX " nocase wide ascii
        $s6 = "DownloadString" nocase wide ascii
        $s7 = "-enc " nocase wide ascii
    condition:
        any of ($s*)
}

rule Fileless_MSHTA_WScript_LOLBIN
{
    meta:
        description = "Living-off-the-Land binaries used by fileless malware"
        reference   = "MITRE T1218 - System Binary Proxy Execution"
        confidence  = 7
    strings:
        $mshta   = "mshta.exe" nocase wide ascii
        $wscript = "wscript.exe" nocase wide ascii
        $cscript = "cscript.exe" nocase wide ascii
        $regsvr  = "regsvr32.exe" nocase wide ascii
        $rundll  = "rundll32.exe" nocase wide ascii
        $cert    = "certutil" nocase wide ascii
        $bits    = "bitsadmin" nocase wide ascii
        $msiexec = "msiexec" nocase wide ascii
    condition:
        any of ($mshta, $wscript, $cscript, $regsvr, $rundll, $cert, $bits, $msiexec)
}

rule ReflectiveLoader_API_Names
{
    meta:
        description = "Win32 API names used in reflective loading and process hollowing"
        reference   = "MITRE T1055 - Process Injection"
        confidence  = 9
    strings:
        $a1 = "VirtualAllocEx" wide ascii
        $a2 = "WriteProcessMemory" wide ascii
        $a3 = "CreateRemoteThread" wide ascii
        $a4 = "NtUnmapViewOfSection" wide ascii
        $a5 = "SetWindowsHookEx" wide ascii
        $a6 = "NtCreateSection" wide ascii
        $a7 = "ZwCreateSection" wide ascii
        $a8 = "RtlCreateUserThread" wide ascii
    condition:
        any of ($a*)
}

rule Suspicious_Obfuscation_Base64
{
    meta:
        description = "Long base64 or hex sequences indicating embedded/obfuscated payload"
        reference   = "MITRE T1027 - Obfuscated Files or Information"
        confidence  = 6
    strings:
        $b64    = /[A-Za-z0-9\+\/]{100,}={0,3}/
        $hexstr = /[0-9A-Fa-f]{200,}/
    condition:
        any of ($b64, $hexstr)
}

rule Fileless_Registry_Persistence
{
    meta:
        description = "Registry run key strings used for fileless persistence"
        reference   = "MITRE T1112 - Modify Registry"
        confidence  = 7
    strings:
        $r1 = "CurrentVersion\\Run" nocase wide ascii
        $r2 = "CurrentVersion\\RunOnce" nocase wide ascii
        $r3 = "Winlogon\\Shell" nocase wide ascii
        $r4 = "Winlogon\\Userinit" nocase wide ascii
    condition:
        any of ($r*)
}

rule Fileless_CmdExec_Indicators
{
    meta:
        description = "Command execution patterns found in fileless attack memory"
        reference   = "MITRE T1059 - Command and Scripting Interpreter"
        confidence  = 7
    strings:
        $c1 = "cmd.exe /c" nocase wide ascii
        $c2 = "cmd /c" nocase wide ascii
        $c3 = "WScript.Shell" nocase wide ascii
        $c4 = "Shell.Application" nocase wide ascii
        $c5 = "Invoke-WebRequest" nocase wide ascii
        $c6 = "Net.WebClient" nocase wide ascii
        $c7 = "Start-Process" nocase wide ascii
    condition:
        any of ($c*)
}

/* Neutral baseline rule — never matches */
rule Baseline_Never_Match
{
    meta:
        description = "Neutral baseline"
    condition:
        false
}
'''
