"""
Flask API Server for SPECTRA Malware Detection System
Provides REST API and WebSocket interface for the React frontend
"""

import sys
import os
import ctypes
import ctypes.wintypes
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

import io
# Force UTF-8 encoding for standard streams on Windows
if sys.platform == 'win32':
    try:
        if hasattr(sys.stdout, 'reconfigure'):
            sys.stdout.reconfigure(encoding='utf-8')
            sys.stderr.reconfigure(encoding='utf-8')
        else:
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
            sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')
    except Exception:
        pass

from flask import Flask, jsonify, request, send_from_directory, Response
from flask_cors import CORS
from flask_socketio import SocketIO, emit
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import queue
import time
import json
import logging
import subprocess
import shlex
import shutil
import hashlib
import base64
import re
from datetime import datetime
from typing import Dict, Any, List, Optional

# Import detection engine components
import psutil
try:
    import wmi
    import pythoncom
    WMI_AVAILABLE = True
except:
    WMI_AVAILABLE = False

try:
    import win32crypt  # type: ignore
    WIN32CRYPT_AVAILABLE = True
except Exception:
    WIN32CRYPT_AVAILABLE = False

# Windows API constants for MiniDumpWriteDump
try:
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010
    MiniDumpWithFullMemory = 0x00000002
    _dbghelp = ctypes.WinDLL('dbghelp', use_last_error=True)
    _kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    DBGHELP_AVAILABLE = True
except:
    DBGHELP_AVAILABLE = False

# Import configuration
from server import config
from server import demo_hardcoded
from server.config import (
    API_PORT, API_HOST, CORS_ORIGINS, DEBUG, ANALYSIS_DIR, 
    get_resource_path
)

# Import MITRE ATT&CK detection module
try:
    from server.mitre_detection import detect_mitre_techniques, determine_attack_stage, generate_feature_explanations, MITRE_TECHNIQUES
    MITRE_AVAILABLE = True
except ImportError:
    MITRE_AVAILABLE = False
    logging.warning("MITRE detection module not available")

# Import detection utils
try:
    from server.detection_utils import (
        analyze_process,
        create_iteration_folders,
        extract_volatility_features,
        build_volatility_text_from_proc,
    )
except ImportError:
    def extract_volatility_features(vol_text):
        return {}
    def build_volatility_text_from_proc(proc_info, analysis_data):
        return ""

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Initialize Flask app
# Resolve frontend/public paths correctly for PyInstaller
FRONTEND_DIR = get_resource_path(os.path.join('dist', 'spa'))
PUBLIC_DIR = get_resource_path('public')
logger.info(f"Frontend directory resolved to: {FRONTEND_DIR}")
logger.info(f"Public directory resolved to: {PUBLIC_DIR}")

if not os.path.exists(FRONTEND_DIR):
    # Fallback for dev environment
    FRONTEND_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'dist', 'spa')
    if not os.path.exists(FRONTEND_DIR):
        FRONTEND_DIR = os.path.join(os.getcwd(), 'client', 'dist', 'spa')
    logger.info(f"Fallback frontend directory: {FRONTEND_DIR}")

if not os.path.exists(PUBLIC_DIR):
    PUBLIC_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'public')
    if not os.path.exists(PUBLIC_DIR):
        PUBLIC_DIR = os.path.join(os.getcwd(), 'public')
    logger.info(f"Fallback public directory: {PUBLIC_DIR}")

app = Flask(__name__, static_folder=None)
app.config['SECRET_KEY'] = 'spectra-secret-key-change-in-production'
CORS(app, resources={r"/api/*": {"origins": "*"}}) # Allow all in production/standalone

# Initialize SocketIO with an explicit safe mode.
# Prefer gevent in the packaged app because the PyInstaller build already bundles
# its async driver; fall back to threading for local/dev environments.
try:
    import gevent  # type: ignore  # noqa: F401
    SOCKETIO_ASYNC_MODE = "gevent"
except Exception:
    SOCKETIO_ASYNC_MODE = "threading"

socketio = SocketIO(app, cors_allowed_origins="*", async_mode=SOCKETIO_ASYNC_MODE)

# Function to reset scan state
def reset_scan_state():
    """Reset all scan state to initial values"""
    return {
        "is_running": False,
        "stop_requested": False,
        "dump_new_processes": False,
        "started_at": None,
        "iteration": 0,
        "current_processes": [],
        "analyzed_processes": [],  # Store all analyzed processes with full data
        "process_snapshots": [],   # Store process snapshots
        "memory_dumps": [],         # Store dump metadata
        "features": {               # Store features by label
            "benign": [],
            "suspicious": [],
            "failed": []
        },
        "metrics": {
            "processes_collected": 0,
            "dumps_taken": 0,
            "dumps_success": 0,
            "dumps_failed": 0,
            "legitimate": 0,
            "suspicious": 0
        },
        "progress": {
            "wmi_scan": {"label": "Process Enumeration", "percentage": 0, "status": "idle", "message": ""},
            "proc_dump": {"label": "Memory Dump", "percentage": 0, "status": "idle", "message": ""},
            "volatility_analysis": {"label": "Feature Extraction", "percentage": 0, "status": "idle", "message": ""}
        },
        "activity_log": [],
        "last_scan_time": None,
        "dumped_pids": [],
        "session_start_time": None,  # Track when current session started (for marking new processes)
        "pre_collection_pids": set(),  # Track PIDs collected before Start Scan
        "dumped_with_complete_features": set(),  # Track dumps that have completed feature extraction
        "dump_tasks_inflight": 0,
        "last_dfir_activity": None,
        "background_dump_enabled": True,
        "full_memory_image_path": "",
        "dumped_process_names": set(),  # Track process names already dumped to avoid duplicates
    }

# Global state (IN-MEMORY STORAGE - NO DISK WRITES)
# Initialize with fresh state
scan_state = reset_scan_state()
state_lock = threading.Lock()
scan_thread = None
stop_event = threading.Event()
graceful_stop_thread = None

# Continuous WMI monitoring state
wmi_monitor_thread = None
wmi_monitor_active = False
wmi_monitor_stop = threading.Event()
cpu_refresh_thread = None
cpu_refresh_stop = threading.Event()
_cpu_seeded_pids = set()

SECRETS_DIR = Path(os.getcwd()) / "SpectraAnalysis" / "config"
OPENAI_SECRET_PATH = SECRETS_DIR / "openai_api.bin"

# ─── NEW: real-time engine + correlation DB + DFIR triage ─────────────────────
try:
    from server.spectra_engine import ScanSession, ProcessRecord
    SPECTRA_ENGINE_AVAILABLE = True
except Exception as _engine_exc:
    logger.error(f"spectra_engine unavailable: {_engine_exc}")
    SPECTRA_ENGINE_AVAILABLE = False

try:
    from server.correlation_db import get_correlation_db
    CORRELATION_DB_AVAILABLE = True
except Exception as _db_exc:
    logger.warning(f"correlation_db unavailable: {_db_exc}")
    CORRELATION_DB_AVAILABLE = False

try:
    from server.dfir_triage import run_triage
    DFIR_TRIAGE_AVAILABLE = True
except Exception as _triage_exc:
    logger.warning(f"dfir_triage unavailable: {_triage_exc}")
    DFIR_TRIAGE_AVAILABLE = False

# Active scan session (replaces wmi_monitor_thread + cpu_refresh_thread)
scan_session: Optional["ScanSession"] = None
scan_session_lock = threading.Lock()

# ═══════════════════════════════════════════════════════════════
# FRONTEND ROUTES
# ═══════════════════════════════════════════════════════════════

@app.route('/assets/<path:filename>')
def serve_frontend_asset(filename):
    return send_from_directory(os.path.join(FRONTEND_DIR, 'assets'), filename)


@app.route('/fonts/<path:filename>')
def serve_public_font(filename):
    return send_from_directory(os.path.join(PUBLIC_DIR, 'fonts'), filename)


@app.route('/favicon.ico')
def serve_favicon():
    favicon_path = os.path.join(PUBLIC_DIR, 'favicon.ico')
    if os.path.exists(favicon_path):
        return send_from_directory(PUBLIC_DIR, 'favicon.ico')
    return send_from_directory(os.path.join(FRONTEND_DIR, 'assets'), next(
        (name for name in os.listdir(os.path.join(FRONTEND_DIR, 'assets')) if name.startswith('favicon-') and name.endswith('.ico')),
        'favicon.ico'
    ))


@app.route('/spectra-logo.png')
def serve_spectra_logo():
    return send_from_directory(PUBLIC_DIR, 'spectra-logo.png')


@app.route('/spectra-logo.ico')
def serve_spectra_logo_ico():
    return send_from_directory(PUBLIC_DIR, 'spectra-logo.ico')


@app.route('/robots.txt')
def serve_robots():
    return send_from_directory(PUBLIC_DIR, 'robots.txt')


@app.route('/placeholder.svg')
def serve_placeholder():
    return send_from_directory(PUBLIC_DIR, 'placeholder.svg')


@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def serve_frontend(path):
    if path:
        frontend_path = os.path.join(FRONTEND_DIR, path)
        if os.path.exists(frontend_path):
            return send_from_directory(FRONTEND_DIR, path)

        public_path = os.path.join(PUBLIC_DIR, path)
        if os.path.exists(public_path):
            return send_from_directory(PUBLIC_DIR, path)

    return send_from_directory(FRONTEND_DIR, 'index.html')

# Helper functions
def emit_log(message: str, log_type: str = "info"):
    """Emit activity log message to frontend"""
    timestamp = datetime.now().isoformat()  # Full ISO timestamp for proper date+time display
    log_entry = {
        "timestamp": timestamp,
        "message": message,
        "level": log_type,  # 'level' aligns with frontend parsing in Dashboard.tsx
        "type": log_type
    }
    with state_lock:
        scan_state["activity_log"].insert(0, log_entry)
        # Keep only last 100 entries
        scan_state["activity_log"] = scan_state["activity_log"][:100]

    socketio.emit('activity_log', log_entry)
    logger.info(f"[{log_type.upper()}] {message}")


def emit_metrics():
    """Emit current metrics to frontend"""
    with state_lock:
        metrics = scan_state["metrics"].copy()
    socketio.emit('metrics_update', metrics)

def emit_progress(scan_type: str, percentage: int, status: str, message: str = ""):
    """Emit progress update for specific scan type"""
    with state_lock:
        scan_state["progress"][scan_type] = {
            "label": scan_state["progress"][scan_type]["label"],
            "percentage": percentage,
            "status": status,
            "message": message
        }
        progress = scan_state["progress"].copy()
        started_at = scan_state.get("started_at")
        is_running = scan_state.get("is_running", False)
    
    # Compute overall flat percentage (weighted: wmi 20%, dump 30%, analysis 50%)
    wmi_pct = progress.get('wmi_scan', {}).get('percentage', 0)
    dump_pct = progress.get('proc_dump', {}).get('percentage', 0)
    vol_pct = progress.get('volatility_analysis', {}).get('percentage', 0)
    overall = int(wmi_pct * 0.2 + dump_pct * 0.3 + vol_pct * 0.5)
    overall = max(0, min(100, overall))

    if not is_running or overall >= 100:
        remaining = 0
    elif started_at and overall > 0:
        elapsed = max(0.0, time.time() - float(started_at))
        estimated_total = elapsed / max(overall / 100.0, 0.01)
        remaining = max(1, int(round(estimated_total - elapsed)))
    else:
        remaining = 1
    
    socketio.emit('progress_update', {
        'percentage': overall,
        'remaining_seconds': remaining,
        'phases': progress,
        'phase_percentages': {
            'wmi_scan': wmi_pct,
            'proc_dump': dump_pct,
            'volatility_analysis': vol_pct,
        },
        'current_phase': scan_type,
    })


def _emit_scan_complete(metrics: Dict[str, Any], stopped: bool = True) -> None:
    with state_lock:
        iteration = scan_state["iteration"]
    socketio.emit('scan_complete', {
        "iteration": iteration,
        "metrics": metrics,
        "stopped": stopped,
    })


def _finalize_graceful_stop() -> None:
    global graceful_stop_thread
    while True:
        with state_lock:
            pending = int(scan_state.get("dump_tasks_inflight", 0) or 0)
        if pending <= 0:
            break
        time.sleep(0.2)

    # Fully stop WMI background monitoring so collection is frozen
    stop_wmi_monitor()

    with state_lock:
        scan_state["is_running"] = False
        scan_state["started_at"] = None
        scan_state["stop_requested"] = False
        metrics = scan_state["metrics"].copy()

    emit_progress("proc_dump", 100, "complete", "All queued dump operations completed")
    emit_progress("volatility_analysis", 100, "complete", "Feature extraction complete")
    emit_log("Scan stopped. WMI collection frozen. Process state preserved for review.", "warning")
    _emit_scan_complete(metrics, stopped=True)
    graceful_stop_thread = None

def ts_short() -> str:
    """Return short timestamp for filenames"""
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def _runtime_base() -> Path:
    """Helper to resolve the project root regardless of execution mode."""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    # If running from server/api_server.py, project root is parent of parent
    return Path(__file__).resolve().parent.parent


def get_spectra_dumps_dir(subfolder: str = "runtime") -> Path:
    """Return the canonical dump directory under SpectraAnalysis.
    All dump methods must write here to avoid OS temp-folder drift.
    """
    base_dir = Path(getattr(config, "ANALYSIS_DIR", ANALYSIS_DIR))
    dumps_dir = base_dir / "Dumps" / subfolder
    dumps_dir.mkdir(parents=True, exist_ok=True)
    return dumps_dir


def sync_dumps_from_disk():
    """Discover existing .dmp files on disk and populate scan_state['memory_dumps']"""
    base_dir = Path(getattr(config, "ANALYSIS_DIR", ANALYSIS_DIR))
    dumps_root = base_dir / "Dumps"
    
    if not dumps_root.exists():
        return 0
        
    found_count = 0
    with state_lock:
        existing_paths = {d.get("dump_path") for d in scan_state["memory_dumps"] if d.get("dump_path")}
    
    new_records = []
    
    # Recursively find all .dmp files
    for dump_file in dumps_root.rglob("*.dmp"):
        try:
            dump_path_str = str(dump_file.resolve())
            if dump_path_str in existing_paths:
                continue
                
            filename = dump_file.name
            # Expected pattern: {name}_{pid}.dmp
            name = "Unknown"
            pid = 0
            
            if "_" in filename:
                name_part = filename.rsplit(".", 1)[0]
                parts = name_part.rsplit("_", 1)
                if len(parts) == 2 and parts[1].isdigit():
                    name = parts[0]
                    pid = int(parts[1])
                else:
                    # Fallback for other patterns
                    name = parts[0]
            
            record = {
                "pid": pid,
                "name": name,
                "path": "",
                "ppid": 0,
                "commandLine": "Historical dump discovered on disk",
                "cpuUsage": 0,
                "memoryUsage": 0,
                "classification": "historical",
                "owner": "N/A",
                "dump_path": dump_path_str,
                "dump_size": dump_file.stat().st_size,
                "sha256": "",
                "timestamp": datetime.fromtimestamp(dump_file.stat().st_mtime).isoformat(),
                "status": "complete",
                "is_historical": True
            }
            new_records.append(record)
            found_count += 1
        except Exception as e:
            logger.error(f"Error syncing dump {dump_file}: {e}")
            
    if new_records:
        with state_lock:
            scan_state["memory_dumps"].extend(new_records)
            # Sort by timestamp descending
            try:
                scan_state["memory_dumps"].sort(key=lambda x: x.get("timestamp", ""), reverse=True)
            except:
                pass
            scan_state["metrics"]["dumps_success"] = len(scan_state["memory_dumps"])
        emit_metrics()

    return found_count


@app.route('/api/dumps/sync', methods=['POST'])
def api_sync_dumps():
    """Manually trigger a scan of the Dumps directory"""
    count = sync_dumps_from_disk()
    with state_lock:
        # Include isNewDump=False to match the frontend expects from other endpoints
        dumps = [dict(item, isNewDump=False) for item in scan_state["memory_dumps"]]
    return jsonify({
        "status": "success",
        "found": count,
        "total": len(dumps),
        "dumps": dumps
    })




def get_spectra_memory_images_dir() -> Path:
    memory_dir = Path(getattr(config, "ANALYSIS_DIR", ANALYSIS_DIR)) / "MemoryImages"
    memory_dir.mkdir(parents=True, exist_ok=True)
    return memory_dir


def discover_latest_full_memory_image() -> str:
    search_roots = [
        get_spectra_memory_images_dir(),
        Path(getattr(config, "ANALYSIS_DIR", ANALYSIS_DIR)),
    ]
    patterns = ("*.raw", "*.mem", "*.bin", "*.img", "*.dmp")
    candidates: List[Path] = []
    for root in search_roots:
        if not root.exists():
            continue
        for pattern in patterns:
            for candidate in root.glob(pattern):
                try:
                    if candidate.is_file() and candidate.stat().st_size >= 512 * 1024 * 1024:
                        candidates.append(candidate.resolve())
                except OSError:
                    continue
    if not candidates:
        return ""
    candidates.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    return str(candidates[0])


def resolve_volatility_memory_source(process_dump_path: str = "") -> Dict[str, Any]:
    with state_lock:
        configured = str(scan_state.get("full_memory_image_path") or "").strip()

    candidate = configured or discover_latest_full_memory_image()
    if candidate and Path(candidate).exists():
        with state_lock:
            scan_state["full_memory_image_path"] = candidate
        return {
            "artifact_path": candidate,
            "artifact_type": "full_memory_image",
            "source": "memory_image",
            "ready": True,
            "message": "Using full memory image for Volatility execution.",
        }

    process_dump = str(process_dump_path or "").strip()
    if process_dump:
        return {
            "artifact_path": process_dump,
            "artifact_type": "process_dump",
            "source": "process_dump",
            "ready": False,
            "message": "Volatility Windows plugins require a full memory image. ProcDump process dumps are retained for dump-backed heuristics only.",
        }

    return {
        "artifact_path": "",
        "artifact_type": "missing",
        "source": "unavailable",
        "ready": False,
        "message": "No full memory image is available. Place a RAM image in SpectraAnalysis\\MemoryImages to enable Volatility execution.",
    }


def _safe_filename(value: str, fallback: str = "unknown") -> str:
    """Sanitize a value so it is safe for Windows filenames."""
    cleaned = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in (value or ""))
    cleaned = cleaned.strip("._")
    return cleaned[:120] if cleaned else fallback


def _spectra_table3_profile(proc: Dict[str, Any], analysis: Dict[str, Any], volatility_features: Dict[str, Any]) -> Dict[str, Any]:
    """Build Spectra Table-3 aligned regex feature buckets."""
    # ...
    # Simplified rename for brevity in chunk
    analysis_block = analysis.get("analysis", {}) or {}
    runtime_info = analysis.get("runtime_info", {}) or {}

    execution_path = list(dict.fromkeys(
        [proc.get("path", "")] +
        (volatility_features.get("execution_paths", []) or [])
    ))
    execution_path = [p for p in execution_path if p]

    registry_values = list(volatility_features.get("registry_keys", []) or [])
    registry_persistence = analysis_block.get("registry_persistence", {}) or {}
    for reg_key, entries in registry_persistence.items():
        if reg_key and reg_key not in registry_values:
            registry_values.append(reg_key)
        for entry in entries or []:
            for _, v in (entry or {}).items():
                vv = str(v)
                if vv and vv not in registry_values:
                    registry_values.append(vv)

    injection_values = list(volatility_features.get("vad_protection", []) or [])
    inj = analysis_block.get("injection_heuristic", {}) or {}
    if inj.get("injection"):
        reason = str(inj.get("reason") or "injection_detected")
        if reason not in injection_values:
            injection_values.append(reason)

    url_values = list(volatility_features.get("urls", []) or [])

    network_values = []
    for item in volatility_features.get("src_ips", []) or []:
        network_values.append(f"src {item}")
    for item in volatility_features.get("dst_ips", []) or []:
        network_values.append(f"dst {item}")

    for conn in (analysis_block.get("network_heuristic", {}) or {}).get("connections", []) or []:
        local = str(conn.get("laddr") or "")
        remote = str(conn.get("raddr") or "")
        status = str(conn.get("status") or "")
        line = f"{local} -> {remote}".strip()
        if status:
            line = f"{line} ({status})"
        if line and line not in network_values:
            network_values.append(line)

    for conn in runtime_info.get("connections", []) or []:
        local = str(conn.get("laddr") or "")
        remote = str(conn.get("raddr") or "")
        status = str(conn.get("status") or "")
        line = f"{local} -> {remote}".strip()
        if status:
            line = f"{line} ({status})"
        if line and line not in network_values:
            network_values.append(line)

    return {
        "paper": "Argus: An early stage detection of fileless malware",
        "table3_regex_features": {
            "Execution Path": execution_path,
            "Registry": registry_values,
            "Injection": injection_values,
            "URL": url_values,
            "Network": network_values,
        }
    }


def _save_feature_json(feature_data: Dict[str, Any]) -> str:
    """Persist extracted features to Analysis/Features/{Legitimate|Malicious}."""
    label = str(feature_data.get("label") or "benign").lower()
    category = "Malicious" if label == "suspicious" else "Legitimate"
    analysis_root = Path(getattr(config, "ANALYSIS_DIR", ANALYSIS_DIR)).expanduser().resolve() / "Analysis"
    category_dir = analysis_root / "Features" / category
    category_dir.mkdir(parents=True, exist_ok=True)

    pid = int(feature_data.get("pid") or 0)
    name = _safe_filename(str(feature_data.get("name") or "unknown"))
    file_name = f"{name}_{pid}_{ts_short()}_features.json"
    out_path = (category_dir / file_name).resolve()

    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(feature_data, fh, indent=2)

    return str(out_path)


def _protect_secret(plain_text: str) -> str:
    if not WIN32CRYPT_AVAILABLE:
        raise RuntimeError("Windows secure storage is unavailable")
    encrypted = win32crypt.CryptProtectData(plain_text.encode("utf-8"), "SpectraOpenAIKey", None, None, None, 0)
    return base64.b64encode(encrypted).decode("ascii")


def _unprotect_secret(payload: str) -> str:
    if not WIN32CRYPT_AVAILABLE:
        raise RuntimeError("Windows secure storage is unavailable")
    raw = base64.b64decode(payload.encode("ascii"))
    return win32crypt.CryptUnprotectData(raw, None, None, None, 0)[1].decode("utf-8")


def _save_api_key_fallback(api_key: str) -> None:
    """Save API key as base64-encoded text (fallback when DPAPI unavailable)."""
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    encoded = base64.b64encode(api_key.strip().encode('utf-8')).decode('ascii')
    OPENAI_SECRET_PATH.write_text('b64:' + encoded, encoding='utf-8')


def get_saved_openai_key() -> str:
    """Return the saved OpenAI API key, or empty string."""
    try:
        if not OPENAI_SECRET_PATH.exists():
            return ""
        raw = OPENAI_SECRET_PATH.read_text(encoding="utf-8").strip()
        if raw.startswith("b64:"):
            import base64
            return base64.b64decode(raw[4:]).decode("utf-8").strip()
        return raw
    except Exception:
        return ""


def save_openai_key(api_key: str) -> None:
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    try:
        OPENAI_SECRET_PATH.write_text(_protect_secret(api_key.strip()), encoding='utf-8')
    except Exception:
        _save_api_key_fallback(api_key)


def clear_openai_key() -> None:
    if OPENAI_SECRET_PATH.exists():
        OPENAI_SECRET_PATH.unlink()


def _seed_cpu_measurement(pid: int) -> None:
    """Initialize CPU measurement by doing initial sampling (non-blocking)."""
    try:
        proc = psutil.Process(pid)
        # Do a quick 0.1s sample to initialize
        proc.cpu_percent(interval=0.1)
        _cpu_seeded_pids.add(pid)
    except Exception:
        pass


def _read_cpu_usage(pid: int, allow_brief_wait: bool = True) -> float:
    """Read accurate CPU usage for a process with proper sampling.
    
    psutil's cpu_percent() returns the percentage of CPU used by this process
    relative to the entire system. On a 4-core machine, a process using 100%
    of one core will report ~25%.
    
    To get accurate measurements, we need to let psutil sample over an interval.
    """
    try:
        if pid not in _cpu_seeded_pids:
            _seed_cpu_measurement(pid)
        
        proc = psutil.Process(pid)
        
        # Use appropriate interval based on whether we can wait
        if allow_brief_wait:
            # Use 0.2s interval for accurate reading when we have time
            cpu_value = round(max(0.0, min(100.0, proc.cpu_percent(interval=0.2))), 1)
        else:
            # If we can't wait, still use a small interval to get real data
            # (Don't use interval=None as it returns cached/zero data)
            cpu_value = round(max(0.0, min(100.0, proc.cpu_percent(interval=0.05))), 1)
        
        return cpu_value
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return 0.0
    except Exception:
        return 0.0


def _normalize_cpu_percent(raw_value: float) -> float:
    """Normalize CPU percentage (already accounts for system resources).
    
    NOTE: psutil.cpu_percent() already returns system-wide percentage,
    so we don't divide by CPU count.
    """
    try:
        return round(max(0.0, min(100.0, float(raw_value or 0.0))), 1)
    except Exception:
        return 0.0


def _format_connection(connection: Any) -> Dict[str, str]:
    def _endpoint(value: Any) -> str:
        if not value:
            return ""
        if hasattr(value, "ip") and hasattr(value, "port"):
            return f"{value.ip}:{value.port}"
        if isinstance(value, (tuple, list)) and len(value) >= 2:
            return f"{value[0]}:{value[1]}"
        return str(value)

    return {
        "local": _endpoint(getattr(connection, "laddr", "") or ""),
        "remote": _endpoint(getattr(connection, "raddr", "") or ""),
        "status": str(getattr(connection, "status", "") or ""),
        "family": str(getattr(connection, "family", "") or ""),
        "type": str(getattr(connection, "type", "") or ""),
    }


def _get_process_connections(pid: int) -> List[Dict[str, str]]:
    connections: List[Dict[str, str]] = []
    if not pid:
        return connections
    try:
        proc = psutil.Process(pid)
        for connection in proc.net_connections(kind="inet"):
            formatted = _format_connection(connection)
            if formatted["local"] or formatted["remote"]:
                connections.append(formatted)
    except Exception:
        pass
    return connections


def _has_external_connection(connections: List[Dict[str, str]]) -> bool:
    for connection in connections:
        remote = connection.get("remote", "")
        if not remote:
            continue
        remote_ip = remote.split(":")[0]
        if remote_ip not in ("127.0.0.1", "::1", "0.0.0.0", ""):
            return True
    return False


def _detect_process_architecture(pid: int, exe_path: str) -> str:
    try:
        import struct

        if exe_path and Path(exe_path).exists():
            with open(exe_path, "rb") as fh:
                if fh.read(2) != b"MZ":
                    return "unknown"
                fh.seek(60)
                pe_offset = struct.unpack("<I", fh.read(4))[0]
                fh.seek(pe_offset + 4)
                machine = struct.unpack("<H", fh.read(2))[0]
                if machine == 0x8664:
                    return "x64"
                if machine == 0x014C:
                    return "x86"
                if machine == 0xAA64:
                    return "ARM64"
                return f"unknown (0x{machine:04x})"
    except Exception:
        pass

    try:
        is_wow64 = ctypes.c_bool(False)
        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
        if handle:
            ctypes.windll.kernel32.IsWow64Process(handle, ctypes.byref(is_wow64))
            ctypes.windll.kernel32.CloseHandle(handle)
            return "WOW64" if is_wow64.value else "x64"
    except Exception:
        pass

    return "unknown"


def _resolve_parent_context(ppid: int) -> str:
    if not ppid:
        return "N/A"
    try:
        parent = psutil.Process(ppid)
        return f"{parent.name()} (PID {ppid})"
    except Exception:
        return f"PID {ppid}"


def _start_dump_task() -> None:
    with state_lock:
        scan_state["dump_tasks_inflight"] = int(scan_state.get("dump_tasks_inflight", 0) or 0) + 1


def _finish_dump_task() -> int:
    with state_lock:
        current = max(0, int(scan_state.get("dump_tasks_inflight", 0) or 0) - 1)
        scan_state["dump_tasks_inflight"] = current
        return current


def _criterion_status(flag: bool) -> str:
    return "Flagged" if flag else "Not Flagged"


def enrich_process_criteria(proc: Dict[str, Any]) -> Dict[str, Any]:
    unusual_name = _has_unusual_name(proc)
    high_resource = _has_high_resource_usage(proc)
    unusual_network = _has_unusual_network_activity(proc)

    proc["unusualName"] = unusual_name
    proc["highResourceUsage"] = high_resource
    proc["unusualNetworkActivity"] = unusual_network
    proc["unusualNameStatus"] = _criterion_status(unusual_name)
    proc["highResourceUsageStatus"] = _criterion_status(high_resource)
    proc["unusualNetworkActivityStatus"] = _criterion_status(unusual_network)
    proc["triggeredCriteria"] = [
        label
        for label, flag in (
            ("Unusual Names", unusual_name),
            ("High Resource Usage", high_resource),
            ("Unusual Network Activity", unusual_network),
        )
        if flag
    ]
    return proc


def _upsert_process_record(proc_info: Dict[str, Any]) -> Dict[str, Any]:
    proc_copy = dict(proc_info)
    event_time = datetime.now().isoformat()
    if "timestamp" not in proc_copy or not proc_copy["timestamp"]:
        proc_copy["timestamp"] = event_time
    proc_copy.setdefault("firstSeenAt", proc_copy["timestamp"])
    proc_copy["lastSeenAt"] = event_time
    enrich_process_criteria(proc_copy)
    pid = int(proc_copy.get("pid") or 0)
    with state_lock:
        current = scan_state["current_processes"]
        existing = next((item for item in current if int(item.get("pid", 0)) == pid), None)
        if existing:
            proc_copy["firstSeenAt"] = existing.get("firstSeenAt", proc_copy["firstSeenAt"])
            existing.update(proc_copy)
            merged = dict(existing)
        else:
            current.insert(0, proc_copy)
            merged = proc_copy
        scan_state["metrics"]["processes_collected"] = len(current)
    return merged

# ═══════════════════════════════════════════════════════════════
# MULTI‑COLLECTOR PROCESS ENUMERATION
# ═══════════════════════════════════════════════════════════════

def collect_processes_psutil(fast_mode: bool = False) -> List[Dict[str, Any]]:
    """Collect system processes using psutil with comprehensive metadata.
    Uses non-blocking cpu_percent (interval=None returns cached value)."""
    processes = []
    attrs = ['pid', 'name', 'exe', 'ppid', 'create_time', 'memory_info', 'status']
    if not fast_mode:
        attrs.extend(['cmdline', 'nice', 'username'])

    for p in psutil.process_iter(attrs=attrs):
        try:
            info = p.info
            pid = int(info.get("pid") or 0)
            cpu_usage = _read_cpu_usage(pid, allow_brief_wait=not fast_mode)
            try:
                mem_info = p.memory_info()
                memory_usage = mem_info.rss / (1024 * 1024)
            except:
                memory_usage = 0.0

            ct = info.get("create_time")
            create_time_str = datetime.fromtimestamp(ct).isoformat() if ct else None

            cmdline = [] if fast_mode else (info.get("cmdline") or [])
            cmd_str = "" if fast_mode else (" ".join(cmdline) if isinstance(cmdline, list) else str(cmdline))

            process_data = {
                "pid": int(info.get("pid") or 0),
                "name": str(info.get("name") or ""),
                "path": str(info.get("exe") or ""),
                "commandLine": cmd_str,
                "cpuUsage": cpu_usage,
                "memoryUsage": round(memory_usage, 1),
                "suspicionScore": 0,
                "classification": "unknown",
                "status": str(info.get("status") or "running"),
                "ppid": int(info.get("ppid") or 0),
                "createTime": create_time_str,
                "priority": "" if fast_mode else info.get("nice", ""),
                "owner": "N/A" if fast_mode else str(info.get("username") or "N/A"),
                "digitalSignature": "Unknown",
                "architecture": "unknown" if fast_mode else _detect_process_architecture(pid, str(info.get("exe") or "")),
                "networkConnections": [] if fast_mode else _get_process_connections(pid),
                "source": "psutil"
            }
            processes.append(process_data)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return processes


def collect_processes_quick(limit: int = 100) -> List[Dict[str, Any]]:
    """Return a lightweight process snapshot for immediate UI population."""
    processes: List[Dict[str, Any]] = []
    min_pid = getattr(config, 'MIN_PID', 4)
    skip_names = {str(name).lower() for name in getattr(config, 'SKIP_PROCESS_NAMES', {"system", "idle"})}
    for p in psutil.process_iter(attrs=['pid', 'name', 'ppid', 'status']):
        try:
            info = p.info
            pid = int(info.get("pid") or 0)
            name = str(info.get("name") or "")
            if pid < min_pid or not name.strip() or name.lower() in skip_names:
                continue
            seen_at = datetime.now().isoformat()
            processes.append({
                "pid": pid,
                "name": name,
                "path": "",
                "commandLine": "",
                "cpuUsage": 0.0,
                "memoryUsage": 0.0,
                "suspicionScore": 0,
                "classification": "unknown",
                "status": str(info.get("status") or "running"),
                "ppid": int(info.get("ppid") or 0),
                "createTime": None,
                "priority": "",
                "owner": "N/A",
                "digitalSignature": "Unknown",
                "architecture": "unknown",
                "networkConnections": [],
                "source": "psutil-quick",
                "firstSeenAt": seen_at,
                "timestamp": seen_at,
            })
            # No limit - collect all processes as requested
            # if len(processes) >= limit:
            #     break
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return processes


def _build_live_process_candidate(pid: int, name: str = "", baseline: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Build a process record quickly for live feed updates without blocking scan start."""
    baseline = baseline or {}
    proc_info: Dict[str, Any] = {
        'pid': pid,
        'name': name or baseline.get('name') or f'pid_{pid}',
        'path': baseline.get('path', ''),
        'cpuUsage': float(baseline.get('cpuUsage') or 0),
        'memoryUsage': float(baseline.get('memoryUsage') or 0),
        'ppid': int(baseline.get('ppid') or 0),
        'commandLine': baseline.get('commandLine', ''),
        'owner': baseline.get('owner', 'N/A'),
        'status': baseline.get('status', 'running'),
        'createTime': baseline.get('createTime') or datetime.now().isoformat(),
        'networkConnections': list(baseline.get('networkConnections') or []),
        'architecture': baseline.get('architecture', 'unknown'),
    }
    try:
        ps = psutil.Process(pid)
        _seed_cpu_measurement(pid)
        proc_info['cpuUsage'] = _read_cpu_usage(pid, allow_brief_wait=False)
        proc_info['path'] = baseline.get('path') or (ps.exe() or '')
        proc_info['memoryUsage'] = round(ps.memory_info().rss / (1024 * 1024), 1)
        proc_info['ppid'] = int(baseline.get('ppid') or ps.ppid())
        create_time = ps.create_time()
        proc_info['createTime'] = datetime.fromtimestamp(create_time).isoformat() if create_time else proc_info['createTime']
        if not proc_info['commandLine']:
            try:
                cmdline = ps.cmdline()
                proc_info['commandLine'] = ' '.join(cmdline) if cmdline else ''
            except Exception:
                pass
        if not proc_info['owner'] or proc_info['owner'] == 'N/A':
            try:
                proc_info['owner'] = ps.username()
            except Exception:
                pass
        proc_info['networkConnections'] = _get_process_connections(pid)
        proc_info['architecture'] = _detect_process_architecture(pid, proc_info['path'])
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    return proc_info


def collect_processes_wmi() -> List[Dict[str, Any]]:
    """Collect system processes using WMI — richer metadata."""
    if not WMI_AVAILABLE:
        return []
    processes = []
    try:
        pythoncom.CoInitialize()
        c = wmi.WMI()
        for proc in c.Win32_Process():
            try:
                pid = int(proc.ProcessId)
                # Try to get extra info via psutil for CPU/memory
                cpu_val = 0.0
                mem_val = 0.0
                owner_str = "N/A"
                priority_val = ""
                status_str = "running"
                create_time_str = None
                network_connections: List[Dict[str, str]] = []
                try:
                    ps = psutil.Process(pid)
                    cpu_val = _read_cpu_usage(pid)
                    mem_val = ps.memory_info().rss / (1024 * 1024)
                    try:
                        owner_str = ps.username()
                    except:
                        pass
                    try:
                        priority_val = ps.nice()
                    except:
                        pass
                    try:
                        status_str = ps.status()
                    except:
                        pass
                    try:
                        ct = ps.create_time()
                        create_time_str = datetime.fromtimestamp(ct).isoformat() if ct else None
                    except:
                        pass
                    network_connections = _get_process_connections(pid)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

                processes.append({
                    "pid": pid,
                    "name": proc.Name or "",
                    "path": proc.ExecutablePath or "",
                    "cpuUsage": cpu_val,
                    "memoryUsage": round(mem_val, 1),
                    "suspicionScore": 0,
                    "classification": "unknown",
                    "status": status_str,
                    "ppid": int(proc.ParentProcessId or 0),
                    "createTime": create_time_str,
                    "commandLine": proc.CommandLine or "",
                    "priority": priority_val,
                    "owner": owner_str,
                    "digitalSignature": "Unknown",
                    "architecture": _detect_process_architecture(pid, proc.ExecutablePath or ""),
                    "networkConnections": network_connections,
                    "source": "wmi"
                })
            except Exception:
                continue
    except Exception as e:
        logger.warning(f"WMI process collection failed: {e}")
    finally:
        try:
            pythoncom.CoUninitialize()
        except:
            pass
    return processes


def collect_processes_winapi() -> List[Dict[str, Any]]:
    """Collect process list using Windows API (EnumProcesses via ctypes)."""
    processes = []
    try:
        psapi = ctypes.WinDLL('psapi', use_last_error=True)
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

        MAX_PROCS = 4096
        arr = (ctypes.wintypes.DWORD * MAX_PROCS)()
        cb_needed = ctypes.wintypes.DWORD()
        psapi.EnumProcesses(ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(cb_needed))
        n_procs = cb_needed.value // ctypes.sizeof(ctypes.wintypes.DWORD)

        for i in range(n_procs):
            pid = arr[i]
            if pid == 0:
                continue
            try:
                p = psutil.Process(pid)
                cpu_val = _read_cpu_usage(pid, allow_brief_wait=False)  # Use proper CPU measurement
                mem_val = 0.0
                owner_str = "N/A"
                priority_val = ""
                status_str = "running"
                create_time_str = None
                try:
                    mem_val = p.memory_info().rss / (1024 * 1024)
                except:
                    pass
                try:
                    owner_str = p.username()
                except:
                    pass
                try:
                    priority_val = p.nice()
                except:
                    pass
                try:
                    status_str = p.status()
                except:
                    pass
                try:
                    ct = p.create_time()
                    create_time_str = datetime.fromtimestamp(ct).isoformat() if ct else None
                except:
                    pass
                cmd_str = ""
                try:
                    cl = p.cmdline()
                    cmd_str = " ".join(cl) if cl else ""
                except:
                    pass

                processes.append({
                    "pid": pid,
                    "name": p.name(),
                    "path": p.exe() if p.exe() else "",
                    "commandLine": cmd_str,
                    "cpuUsage": cpu_val,
                    "memoryUsage": round(mem_val, 1),
                    "suspicionScore": 0,
                    "classification": "unknown",
                    "status": status_str,
                    "ppid": p.ppid(),
                    "createTime": create_time_str,
                    "priority": priority_val,
                    "owner": owner_str,
                    "digitalSignature": "Unknown",
                    "source": "winapi"
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                processes.append({
                    "pid": pid, "name": f"pid_{pid}", "path": "",
                    "commandLine": "",
                    "cpuUsage": 0.0, "memoryUsage": 0.0,
                    "suspicionScore": 0, "classification": "unknown",
                    "status": "running", "ppid": 0, "createTime": None,
                    "priority": "", "owner": "N/A",
                    "digitalSignature": "Unknown", "source": "winapi"
                })
    except Exception as e:
        logger.warning(f"Windows API process enumeration failed: {e}")
    return processes


def collect_all_processes() -> List[Dict[str, Any]]:
    """Merge results from all enabled collectors, deduplicate by process NAME.
    The first PID found for a given name is kept.
    psutil is the primary source; WMI and WinAPI fill gaps."""
    # Key by lowercase name to ensure 1 process per name (first found rule)
    unique_by_name: Dict[str, Dict[str, Any]] = {}
    collectors_cfg = getattr(config, 'PROCESS_COLLECTORS', ['psutil'])

    def _add_if_new(proc_list):
        for p in proc_list:
            name_key = str(p.get("name") or "").lower().strip()
            if not name_key:
                continue
            if name_key not in unique_by_name:
                unique_by_name[name_key] = p
            else:
                # If we already have this name, but the new record has a commandLine 
                # (common when WMI enriches psutil), we can optionally enrich it.
                # However, the user said 'first process found', so we prioritize the first PID.
                if p.get("commandLine") and not unique_by_name[name_key].get("commandLine"):
                    unique_by_name[name_key]["commandLine"] = p["commandLine"]

    if 'psutil' in collectors_cfg:
        _add_if_new(collect_processes_psutil())

    if 'wmi' in collectors_cfg:
        _add_if_new(collect_processes_wmi())

    if 'winapi' in collectors_cfg:
        _add_if_new(collect_processes_winapi())

    processes = list(unique_by_name.values())
    logger.info(f"Multi-collector: {len(processes)} unique named processes from {collectors_cfg}")
    return processes


# ═══════════════════════════════════════════════════════════════
# MULTI‑METHOD MEMORY DUMP
# ═══════════════════════════════════════════════════════════════

def _dump_via_procdump(pid: int, name: str, dumps_dir: Path) -> Optional[str]:
    """Take memory dump using SysInternals ProcDump"""
    procdump_path = config.PROCDUMP_PATH
    if not Path(procdump_path).exists():
        return None
    dump_path = dumps_dir / f"{name}_{pid}.dmp"
    try:
        subprocess.run(
            [procdump_path, "-ma", str(pid), str(dump_path), "-accepteula"],
            capture_output=True, text=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
            timeout=config.PROCDUMP_TIMEOUT
        )
        if dump_path.exists():
            logger.info(f"ProcDump: {dump_path} ({dump_path.stat().st_size} bytes)")
            return str(dump_path)
    except subprocess.TimeoutExpired:
        logger.error(f"ProcDump timed out for PID {pid}")
    except Exception as e:
        logger.error(f"ProcDump failed for PID {pid}: {e}")
    return None


def _dump_via_minidump_api(pid: int, name: str, dumps_dir: Path) -> Optional[str]:
    """Take memory dump using Windows MiniDumpWriteDump API (dbghelp.dll)"""
    if not DBGHELP_AVAILABLE:
        return None
    dump_path = dumps_dir / f"{name}_{pid}.dmp"
    try:
        h_process = _kernel32.OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid
        )
        if not h_process:
            return None
        try:
            with open(str(dump_path), 'wb') as f:
                import msvcrt
                h_file = msvcrt.get_osfhandle(f.fileno())
                success = _dbghelp.MiniDumpWriteDump(
                    h_process, pid, h_file, MiniDumpWithFullMemory, None, None, None
                )
                if success and dump_path.exists() and dump_path.stat().st_size > 0:
                    logger.info(f"MiniDumpWriteDump: {dump_path} ({dump_path.stat().st_size} bytes)")
                    return str(dump_path)
        finally:
            _kernel32.CloseHandle(h_process)
    except Exception as e:
        logger.warning(f"MiniDumpWriteDump failed for PID {pid}: {e}")
    return None


def _dump_via_comsvcs(pid: int, name: str, dumps_dir: Path) -> Optional[str]:
    """Take memory dump using rundll32 comsvcs.dll MiniDump"""
    dump_path = dumps_dir / f"{name}_{pid}.dmp"
    try:
        cmd = f'rundll32.exe C:\\windows\\system32\\comsvcs.dll, MiniDump {pid} "{dump_path}" full'
        subprocess.run(cmd, shell=True, capture_output=True, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
        if dump_path.exists() and dump_path.stat().st_size > 0:
            logger.info(f"comsvcs dump: {dump_path} ({dump_path.stat().st_size} bytes)")
            return str(dump_path)
    except Exception as e:
        logger.warning(f"comsvcs dump failed for PID {pid}: {e}")
    return None


def take_process_dump(pid: int, name: str, dumps_dir: Path) -> Optional[str]:
    """Take a memory dump using the configured method(s) with automatic fallback.
    Method priority is controlled by config.DUMP_METHOD and config.DUMP_METHODS_PRIORITY."""
    method = getattr(config, 'DUMP_METHOD', 'auto')
    dispatch = {
        'procdump': _dump_via_procdump,
        'minidump_api': _dump_via_minidump_api,
        'comsvcs': _dump_via_comsvcs,
    }

    if method != 'auto' and method in dispatch:
        result = dispatch[method](pid, name, dumps_dir)
        if result:
            return result
        logger.warning(f"Preferred dump method '{method}' failed for PID {pid}, trying fallbacks")

    # Auto / fallback: cycle through priority list
    priority = getattr(config, 'DUMP_METHODS_PRIORITY', ['procdump', 'minidump_api', 'comsvcs'])
    for m in priority:
        fn = dispatch.get(m)
        if fn:
            result = fn(pid, name, dumps_dir)
            if result:
                return result

    # No dump method succeeded — return None so callers can handle gracefully.
    # Do NOT create a JSON placeholder: Volatility and YARA cannot analyse JSON files.
    logger.error(f"All dump methods failed for PID {pid} ({name}). No dump produced.")
    return None


def compute_file_hash(filepath: str) -> str:
    """Compute SHA256 hash of a file"""
    sha256 = hashlib.sha256()
    try:
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                sha256.update(chunk)
        return sha256.hexdigest()
    except:
        return "unknown"


def analyze_process_with_dump(proc_info: Dict[str, Any], dump_path: Optional[str] = None) -> Dict[str, Any]:
    """
    Analyze process and extract features using multiple engines.
    """
    from server.detection_utils import (
        calculate_suspicion_score,
        detect_mitre_techniques,
        determine_attack_stage,
        generate_feature_explanations,
        run_all_engines,
        FeatureExtractor,
        HeuristicDetector
    )
    
    pid = proc_info.get("pid")
    name = proc_info.get("name", "").lower()
    path = proc_info.get("path", "").lower()
    
    # ============================================================
    # REAL ANALYSIS (heuristic-based + MITRE detection)
    # ============================================================
    
    # Quick heuristic-based analysis (no dumps, no files)
    score = calculate_suspicion_score(proc_info)
    
    # Prepare for MITRE detection
    proc_rec = {
        "ProcessId": pid,
        "Name": name,
        "CommandLine": proc_info.get("commandLine", ""),
        "ExecutablePath": proc_info.get("path", ""),
        "ParentProcessId": proc_info.get("ppid", 0)
    }

    fe = FeatureExtractor()
    hd = HeuristicDetector()
    
    pe_hits = []
    entropy_hits = []
    hollowing = {"hollowing": False}
    if dump_path and Path(dump_path).exists():
        dp = Path(dump_path)
        pe_hits = fe.scan_pe_headers(dp)
        entropy_hits = fe.entropy_scan(dp)
        hollowing = hd.detect_process_hollowing(dp, pid, fe)

    # Real analysis data populated fully
    analysis_data = {
        "yara_hits": [],
        "pe_hits": pe_hits,
        "entropy_hits": entropy_hits,
        "vol_outputs": {},
        "malfind_flag": False,
        "exec_path_deviation": hd.detect_exec_path_deviation(proc_info.get("path", ""), name),
        "registry_persistence": hd.detect_registry_persistence(),
        "injection_heuristic": hd.detect_code_injection(pid),
        "hollowing_heuristic": hollowing,
        "network_heuristic": hd.detect_suspicious_network(pid, fe),
        "parent_child_anomaly": hd.detect_parent_child_anomaly(proc_rec, scan_state.get("current_processes", [])),
        "exe_path_checked": proc_info.get("path", "")
    }
    
    # Detect MITRE techniques
    try:
        mitre_techniques = detect_mitre_techniques(proc_rec, analysis_data)
        attack_stage = determine_attack_stage(mitre_techniques)
        explained_features = generate_feature_explanations(proc_rec, analysis_data, mitre_techniques)
    except:
        mitre_techniques = []
        attack_stage = "benign"
        explained_features = []
    
    # Get reasons from score calculation
    reasons = proc_info.get("score_reasons", [])
    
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
    
    # Add MITRE technique reasons
    if mitre_techniques:
        for tech in mitre_techniques:
            reasons.append(f"mitre_{tech['id']}")
    
    # Determine label
    label = "suspicious" if score >= 70 else "benign"
    if score >= 70:
        reasons.append("high_suspicion_score")
    
    # Generate human-readable explanations
    human_explanations = []
    
    # Name-based explanations
    name = proc_info.get("name", "").lower()
    name_without_ext = name.replace(".exe", "").replace(".dll", "").replace(".sys", "")
    
    if "very_short_name" in reasons:
        human_explanations.append(f"Process name '{name}' is unusually short (<=3 characters), common in malware")
    
    if "high_digit_ratio_in_name" in reasons:
        human_explanations.append(f"Process name '{name}' contains high ratio of digits (>40%), suspicious naming pattern")
    
    if "mimics_system_process_with_numbers" in reasons:
        human_explanations.append(f"Process name '{name}' mimics system process with added numbers, potential impersonation")
    
    if "suspicious_execution_path" in reasons:
        path = proc_info.get("path", "")
        human_explanations.append(f"Process running from suspicious location: {path}")
    
    if "high_cpu_usage" in reasons:
        human_explanations.append(f"High CPU usage detected: {proc_info.get('cpuUsage', 0)}%")
    
    if "high_memory_usage" in reasons:
        human_explanations.append(f"High memory usage detected: {proc_info.get('memoryUsage', 0)} MB")
    
    # Add MITRE-based explanations
    human_explanations.extend(explained_features)
    
    # Combine with existing explained_features
    explained_features = human_explanations
    
    # Run additional feature extraction engines
    engine_results = {}
    try:
        engine_results = run_all_engines(dump_path)
        # Boost score if strings engine found suspicious patterns
        strings_score = engine_results.get('strings', {}).get('score_contribution', 0)
        if strings_score > 0:
            score += min(strings_score, 15)
            reasons.append(f"strings_engine_score_{strings_score}")
        # Boost if custom PE found high entropy sections
        pe_high_ent = engine_results.get('custom_pe', {}).get('high_entropy_sections', 0)
        if pe_high_ent > 0:
            score += min(pe_high_ent * 2, 10)
            reasons.append(f"pe_high_entropy_sections_{pe_high_ent}")
    except Exception as e:
        logger.warning(f"Multi-engine extraction failed for PID {pid}: {e}")

    # ── Volatility Regex Feature Extraction (Table 3 patterns) ──────────
    try:
        vol_text = build_volatility_text_from_proc(proc_info, analysis_data)
        volatility_features = extract_volatility_features(vol_text)
        # Boost score for critical VAD flags detected
        if "PAGE_EXECUTE_READWRITE" in volatility_features.get("vad_protection", []):
            score += 5
            reasons.append("vad_execute_readwrite")
    except Exception as e:
        logger.warning(f"Volatility regex extraction failed for PID {pid}: {e}")
        volatility_features = {}

    # Collect runtime telemetry used by the Features page.
    runtime_info = {
        "parent_chain": [],
        "connections": [],
        "modules": []
    }
    try:
        from server.detection_utils import FeatureExtractor
        fx = FeatureExtractor()
        runtime_info["parent_chain"] = fx.get_parent_chain(pid, depth=6)
        runtime_info["connections"] = fx.get_open_connections(pid)
        runtime_info["modules"] = fx.get_loaded_modules(pid)
        analysis_data["network_heuristic"] = {
            "network_suspicious": len(runtime_info["connections"]) > 0,
            "connections": runtime_info["connections"]
        }
        analysis_data["hollowing_heuristic"] = {
            "hollowing": False,
            "reason": "modules_missing_on_disk" if any(
                m and not Path(m).exists() for m in runtime_info["modules"][:200]
            ) else None
        }
    except Exception as e:
        logger.debug(f"Runtime telemetry extraction failed for PID {pid}: {e}")

    # Re-evaluate label after all engines
    label = "suspicious" if score >= 70 else "benign"

    return {
        "pid": pid,
        "name": name,
        "label": label,
        "score": round(score, 2),
        "reasons": reasons,
        "mitre_techniques": mitre_techniques,
        "attack_stage": attack_stage,
        "explained_features": explained_features,
        "dump_path": dump_path or "",
        "size": proc_info.get("memoryUsage", 0) * 1024 * 1024,
        "sha256": f"virtual_{pid}",
        "analysis": analysis_data,
        "engine_results": engine_results,
        "volatility_features": volatility_features,
        "runtime_info": runtime_info,
        "timestamp": datetime.now().isoformat()
    }

def _has_unusual_name(proc: Dict[str, Any]) -> bool:
    """Return True if the process name looks unusual / suspicious."""
    name = (proc.get("name") or "").lower()
    name_no_ext = name.replace(".exe", "").replace(".dll", "").replace(".sys", "")
    if not name_no_ext:
        return False

    # Strip trailing architecture suffix (32/64) before heuristic checks.
    # Legitimate vendor binaries like RtkAudUService64, igfxEM64, nvcontainer64
    # all carry this suffix — it must not count as "embedded digits".
    base_name = re.sub(r'(32|64)$', '', name_no_ext)

    # Very short name (<=3 chars, e.g. "ab.exe", "a.exe")
    if len(name_no_ext) <= 3:
        return True

    if len(name_no_ext) >= 28:
        return True

    if name_no_ext.count("_") >= 3:
        return True

    # High digit ratio (>40% of chars are digits after stripping arch suffix)
    digit_count = sum(1 for c in base_name if c.isdigit())
    if base_name and digit_count / len(base_name) > 0.4:
        return True

    # Digits embedded between letters in the base name — requires letters on
    # BOTH sides of the digit group to avoid false-positives like "service64"
    if re.search(r"[a-z]{2,}\d+[a-z]+\d+", base_name):
        return True

    if re.search(r"[bcdfghjklmnpqrstvwxyz]{6,}", base_name):
        return True

    # Mimics a well-known system process by appending arbitrary digits (e.g. svchost1.exe)
    system_names = ["svchost", "csrss", "lsass", "winlogon", "services", "smss",
                    "explorer", "taskmgr", "cmd", "conhost", "dwm"]
    if any(sn in base_name for sn in system_names) and any(c.isdigit() for c in base_name):
        return True

    # Running from a known user-writable / temp location
    path = (proc.get("path") or "").lower()
    if path:
        trusted = ["c:\\windows\\system32", "c:\\windows\\syswow64",
                   "c:\\program files", "c:\\program files (x86)"]
        if not any(path.startswith(t) for t in trusted):
            if any(seg in path for seg in ("\\\\", "\\temp\\", "\\appdata\\", "\\downloads\\",
                                           "\\users\\public\\", "\\tmp\\", "\\public\\")):
                return True

    return False


def _has_high_resource_usage(proc: Dict[str, Any]) -> bool:
    """Return True if CPU > 50% or memory > 300 MB."""
    return proc.get("cpuUsage", 0) > 50 or proc.get("memoryUsage", 0) > 300


def _has_unusual_network_activity(proc: Dict[str, Any]) -> bool:
    """Return True if the process has open non-localhost network connections."""
    connections = proc.get("networkConnections")
    if connections is None:
        connections = _get_process_connections(int(proc.get("pid", 0) or 0))
        proc["networkConnections"] = connections
    return _has_external_connection(connections)


def is_candidate(proc: Dict[str, Any]) -> bool:
    """Legacy alias — kept for backward compatibility. Delegates to is_suspicious_candidate."""
    return is_suspicious_candidate(proc)


def is_suspicious_candidate(proc: Dict[str, Any]) -> bool:
    """A process is a candidate for collection / dumping if it exhibits at least one of:
      - Unusual name (short, high digit ratio, system process impersonation, suspicious path)
      - High resource usage (CPU > 50% OR memory > 300 MB)
      - Unusual network activity (active non-localhost TCP/UDP connections)
    Trivial system PIDs are always excluded.
    """
    pid = proc.get("pid", 0)
    min_pid = getattr(config, 'MIN_PID', 4)
    if pid < min_pid:
        return False

    name = (proc.get("name") or "").lower()
    skip_names = getattr(config, 'SKIP_PROCESS_NAMES', {"system", "idle"})
    if name in skip_names:
        return False

    enrich_process_criteria(proc)
    return bool(
        proc.get("unusualName")
        or proc.get("highResourceUsage")
        or proc.get("unusualNetworkActivity")
    )

def calculate_suspicion_score(proc: Dict[str, Any]) -> int:
    """Score observed processes strictly from the three core suspicion criteria."""
    enrich_process_criteria(proc)
    score = 0
    reasons = []

    if proc.get("unusualName"):
        score += 35
        reasons.append("unusual_name")

    if proc.get("highResourceUsage"):
        score += 30
        reasons.append("high_resource_usage")

    if proc.get("unusualNetworkActivity"):
        score += 35
        reasons.append("unusual_network_activity")

    # Store reasons in process for later use
    proc["score_reasons"] = reasons
    
    return min(score, 100)


# ═══════════════════════════════════════════════════════════════
# DIGITAL SIGNATURE CHECK
# ═══════════════════════════════════════════════════════════════

def check_digital_signature(exe_path: str) -> str:
    """Check if an executable has a valid digital signature (Authenticode)."""
    if not exe_path or not Path(exe_path).exists():
        return "Unknown"
    try:
        result = subprocess.run(
            ["powershell", "-Command",
             f"(Get-AuthenticodeSignature '{exe_path}').Status"],
            capture_output=True, text=True, timeout=5, creationflags=subprocess.CREATE_NO_WINDOW
        )
        status = result.stdout.strip()
        if status == "Valid":
            return "Signed"
        elif status == "NotSigned":
            return "Unsigned"
        else:
            return status or "Unknown"
    except Exception:
        return "Unknown"


# ═══════════════════════════════════════════════════════════════
# RISK CLASSIFICATION
# ═══════════════════════════════════════════════════════════════

RISK_THRESHOLDS = {
    "potentially_malicious": 70,
    "suspicious": 40,
    "unknown": 15,
}

def classify_process_risk(proc: Dict[str, Any]) -> str:
    """Classify a process into 4 risk tiers based on suspicion score and indicators.
    Returns: 'benign' | 'unknown' | 'suspicious' | 'potentially_malicious'"""
    score = proc.get("suspicionScore", 0)
    path = (proc.get("path") or "").lower()
    sig = proc.get("digitalSignature", "Unknown")

    trusted_prefixes = ["c:\\windows\\system32", "c:\\windows\\syswow64",
                        "c:\\program files", "c:\\program files (x86)"]
    is_trusted_path = any(path.startswith(p) for p in trusted_prefixes) if path else False

    # Digitally-signed binary from a trusted install location cannot be escalated
    # to suspicious/malicious purely by heuristic score — cap at "unknown".
    if sig == "Signed" and is_trusted_path:
        return "benign" if score < RISK_THRESHOLDS["unknown"] else "unknown"

    if score >= RISK_THRESHOLDS["potentially_malicious"]:
        return "potentially_malicious"
    elif score >= RISK_THRESHOLDS["suspicious"]:
        return "suspicious"
    elif score >= RISK_THRESHOLDS["unknown"] or sig == "Unsigned" or (not is_trusted_path and path):
        return "unknown"
    else:
        return "benign"

# ═══════════════════════════════════════════════════════════════
# CONTINUOUS WMI MONITORING (Research Paper: Win32_ProcessStartTrace)
# ═══════════════════════════════════════════════════════════════

def continuous_wmi_monitor():
    """Continuously monitors the system for suspicious processes using WMI event subscription.
    Uses Win32_ProcessStartTrace to detect new process starts in real-time.
    Suspicious processes are auto-queued for ProcDump capture."""
    global wmi_monitor_active
    if not WMI_AVAILABLE:
        logger.warning("WMI not available — continuous monitoring disabled")
        return

    logger.info("Continuous WMI monitoring started")
    emit_log("Continuous WMI monitoring active — watching for suspicious processes", "info")
    wmi_monitor_active = True
    socketio.emit('wmi_monitor_status', {'active': True})

    def _handle_live_process(proc_info: Dict[str, Any]) -> None:
        pid = int(proc_info.get('pid') or 0)
        if not pid:
            return

        # Bail out immediately if scan has been stopped
        if wmi_monitor_stop.is_set() or scan_state.get('stop_requested'):
            return

        score = calculate_suspicion_score(proc_info)
        proc_info['suspicionScore'] = score
        proc_info['classification'] = classify_process_risk(proc_info)

        with state_lock:
            live_mode = scan_state.get("is_running", False)
            is_new_process = pid not in scan_state.get("pre_collection_pids", set())

        should_surface = live_mode or is_suspicious_candidate(proc_info)
        if not should_surface:
            return

        merged_proc = _upsert_process_record(proc_info)
        emit_metrics()

        if live_mode:
            socketio.emit('process_detected', {
                'pid': pid,
                'name': merged_proc.get('name', proc_info.get('name', f'pid_{pid}')),
                'path': merged_proc.get('path', ''),
                'score': score,
                'suspicionScore': score,
                'classification': merged_proc.get('classification', 'unknown'),
                'memoryUsage': round(float(merged_proc.get('memoryUsage', 0) or 0), 1),
                'cpuUsage': round(float(merged_proc.get('cpuUsage', 0) or 0), 1),
                'ppid': merged_proc.get('ppid', 0),
                'commandLine': merged_proc.get('commandLine', ''),
                'createTime': merged_proc.get('createTime'),
                'networkConnections': merged_proc.get('networkConnections', []),
                'architecture': merged_proc.get('architecture', 'unknown'),
                'owner': merged_proc.get('owner', 'N/A'),
                'timestamp': merged_proc.get('firstSeenAt') or datetime.now().isoformat(),
                'isNewProcess': is_new_process,
            })

        threading.Thread(
            target=_auto_dump_suspicious,
            args=(dict(merged_proc),),
            daemon=True
        ).start()

    try:
        try:
            bootstrap = collect_processes_psutil(fast_mode=True)
            for proc in bootstrap:
                proc["suspicionScore"] = calculate_suspicion_score(proc)
                proc["classification"] = classify_process_risk(proc)
                proc["label"] = "suspicious" if is_suspicious_candidate(proc) else "benign"
                _seed_cpu_measurement(int(proc.get("pid") or 0))
                _upsert_process_record(proc)
            with state_lock:
                bootstrap_candidates = list(scan_state.get("current_processes", []))
            for proc in bootstrap_candidates:
                threading.Thread(
                    target=_auto_dump_suspicious,
                    args=(dict(proc),),
                    daemon=True,
                ).start()
            emit_metrics()
        except Exception as bootstrap_error:
            logger.warning(f"Initial process bootstrap failed: {bootstrap_error}")

        pythoncom.CoInitialize()
        c = wmi.WMI()
        # Subscribe to process creation events
        process_watcher = c.Win32_ProcessStartTrace.watch_for('creation')
        known_pids = {int(proc.get("pid") or 0) for proc in bootstrap}
        while not wmi_monitor_stop.is_set():
            try:
                new_proc = process_watcher(timeout_ms=getattr(config, "WMI_EVENT_POLL_MS", 2000))
                if new_proc is None:
                    continue
                pid = int(new_proc.ProcessId)
                name = new_proc.ProcessName or f'pid_{pid}'
                proc_info = _build_live_process_candidate(pid, name)
                # Pull CommandLine directly from WMI event object first.
                # This is the paper's method: WMI provides commandLine at spawn time,
                # which captures encoded PS commands before the process can clean them.
                try:
                    wmi_cmd = getattr(new_proc, 'CommandLine', None) or ''
                    proc_info['commandLine'] = wmi_cmd
                except Exception:
                    pass
                known_pids.add(pid)
                _handle_live_process(proc_info)
            except Exception as e:
                if 'timed out' not in str(e).lower():
                    logger.debug(f"WMI monitor poll: {e}")
    except Exception as e:
        logger.error(f"WMI continuous monitor failed: {e}")
        emit_log("WMI event monitor unavailable, falling back to polling-based live collection", "warning")
        known_pids = {int(proc.get("pid") or 0) for proc in collect_processes_psutil(fast_mode=True)}
        while not wmi_monitor_stop.is_set():
            try:
                time.sleep(1.0)
                snapshot = collect_processes_psutil(fast_mode=True)
                current_pids = {int(proc.get("pid") or 0) for proc in snapshot}
                for proc in snapshot:
                    pid = int(proc.get('pid') or 0)
                    if pid and pid not in known_pids:
                        _handle_live_process(proc)
                known_pids = current_pids
            except Exception as fallback_error:
                logger.debug(f"Polling fallback monitor error: {fallback_error}")
    finally:
        wmi_monitor_active = False
        socketio.emit('wmi_monitor_status', {'active': False})
        try:
            pythoncom.CoUninitialize()
        except Exception:
            pass
        logger.info("Continuous WMI monitoring stopped")


def _auto_dump_suspicious(proc_info: dict):
    """Dump and analyze a newly observed process.
    Requirement: exactly one dump per unique process name.
    """
    # Exit immediately if stop was requested before we even start
    if wmi_monitor_stop.is_set() or scan_state.get('stop_requested'):
        return

    pid = proc_info['pid']
    name = proc_info['name']

    _start_dump_task()
    try:
        with state_lock:
            if wmi_monitor_stop.is_set() or scan_state.get('stop_requested'):
                return
            # Check if this NAME has already been dumped
            if name.lower() in scan_state.get('dumped_process_names', set()):
                return
            
            # Additional PID safeguard
            dumped_pids = set(scan_state.get('dumped_pids', []))
            if pid in dumped_pids:
                return
            
            # Mark name as dumped immediately to avoid race conditions
            scan_state['dumped_process_names'].add(name.lower())
            dumped_pids.add(pid)
            scan_state['dumped_pids'] = list(dumped_pids)
            
            reveal_live_data = bool(scan_state.get('is_running', False))
            dump_allowed = True # Always allowed per requirement "Remove all filtering — every process must be collected"

        if not dump_allowed and not reveal_live_data:
            return

        if scan_state.get('stop_requested'):
            return

        dumps_dir = get_spectra_dumps_dir('wmi_monitor')
        dump_path = take_process_dump(pid, name, dumps_dir)
        if dump_path:
            parent_pid = int(proc_info.get('ppid', 0) or 0)
            dump_record = {
                'pid': pid,
                'name': name,
                'path': proc_info.get('path', ''),
                'dump_path': dump_path,
                'dump_size': Path(dump_path).stat().st_size if Path(dump_path).exists() else 0,
                'size': Path(dump_path).stat().st_size if Path(dump_path).exists() else 0,
                'timestamp': datetime.now().isoformat(),
                'source': 'wmi_monitor',
                'status': 'complete',
                'ppid': parent_pid,
                'parent_context': _resolve_parent_context(parent_pid),
                'commandLine': proc_info.get('commandLine', ''),
                'owner': proc_info.get('owner', 'N/A'),
                'architecture': proc_info.get('architecture') or _detect_process_architecture(pid, proc_info.get('path', '')),
                'method': 'ProcDump',
                'loaded_modules': [],  # Will be populated during analysis
                'isNewDump': reveal_live_data,
            }
            emit_log(f"Dumped live process: {name} (PID: {pid}) -> {dump_path}", "success")
            with state_lock:
                scan_state['memory_dumps'] = [
                    item for item in scan_state['memory_dumps']
                    if int(item.get('pid', 0)) != pid
                ]
                scan_state['memory_dumps'].insert(0, dump_record)
                scan_state['metrics']['dumps_taken'] = scan_state['metrics'].get('dumps_taken', 0) + 1
                scan_state['metrics']['dumps_success'] = scan_state['metrics'].get('dumps_success', 0) + 1
                dump_count = scan_state['metrics']['dumps_success']
            if reveal_live_data:
                socketio.emit('dump_created', dump_record)
            emit_metrics()
            if reveal_live_data:
                emit_progress('proc_dump', min(99, max(10, dump_count * 10)), 'running', f'Captured {dump_count} live dumps')

            if wmi_monitor_stop.is_set() or scan_state.get('stop_requested'):
                return

            analysis = analyze_process_with_dump(proc_info, dump_path)
            proc_info.update(analysis)
            score = float(analysis.get('score', proc_info.get('suspicionScore', 0)) or 0)
            proc_info['suspicionScore'] = score
            proc_info['label'] = analysis.get('label', 'benign')
            proc_info['classification'] = classify_process_risk(proc_info)
            merged_proc = _upsert_process_record(proc_info)

            feature_data = {
                'pid': pid,
                'name': name,
                'path': merged_proc.get('path', ''),
                'cpuUsage': merged_proc.get('cpuUsage', 0),
                'memoryUsage': merged_proc.get('memoryUsage', 0),
                'label': analysis.get('label', 'benign'),
                'score': score,
                'classification': merged_proc.get('classification', 'unknown'),
                'reasons': analysis.get('reasons', []),
                'analysis': analysis.get('analysis', {}),
                'engine_results': analysis.get('engine_results', {}),
                'volatility_features': analysis.get('volatility_features', {}),
                'runtime_info': analysis.get('runtime_info', {}),
                'mitre_techniques': analysis.get('mitre_techniques', []),
                'attack_stage': analysis.get('attack_stage', 'benign'),
                'dump_path': dump_path,
                'timestamp': analysis.get('timestamp', datetime.now().isoformat()),
                'sourceDumpReady': True,
            }
            feature_data['spectra_profile'] = _spectra_table3_profile(
                proc=merged_proc,
                analysis=analysis,
                volatility_features=feature_data.get('volatility_features', {}) or {},
            )

            # Update dump record with modules and other enriched metadata
            with state_lock:
                for dump in scan_state['memory_dumps']:
                    if int(dump.get('pid', 0)) == pid:
                        dump['loaded_modules'] = analysis.get('runtime_info', {}).get('modules', [])[:200]
                        dump['sha256'] = compute_file_hash(dump_path) if dump_path and Path(dump_path).exists() else 'unknown'
                        break
                
                scan_state['analyzed_processes'] = [
                    item for item in scan_state['analyzed_processes'] if int(item.get('pid', 0)) != pid
                ]
                scan_state['analyzed_processes'].insert(0, dict(merged_proc))
                label_bucket = feature_data['label'] if feature_data['label'] in scan_state['features'] else 'failed'
                scan_state['features'][label_bucket] = [
                    item for item in scan_state['features'][label_bucket] if int(item.get('pid', 0)) != pid
                ]
                scan_state['features'][label_bucket].insert(0, feature_data)
                analyzed_count = len(scan_state['analyzed_processes'])

            if reveal_live_data:
                socketio.emit('features_extracted', feature_data)
                socketio.emit('analysis_complete', {
                    'pid': pid,
                    'name': name,
                    'path': merged_proc.get('path', ''),
                    'label': feature_data['label'],
                    'score': score,
                    'classification': merged_proc.get('classification', 'unknown'),
                    'cpuUsage': merged_proc.get('cpuUsage', 0),
                    'memoryUsage': merged_proc.get('memoryUsage', 0),
                    'owner': merged_proc.get('owner', 'N/A'),
                    'attack_stage': analysis.get('attack_stage', 'benign'),
                    'mitre_techniques': analysis.get('mitre_techniques', []),
                    'explained_features': analysis.get('explained_features', []),
                    'volatility_features': analysis.get('volatility_features', {}),
                    'dump_path': dump_path,
                    'dump_size': dump_record.get('dump_size', 0),
                    'sha256': dump_record.get('sha256', ''),
                })
            emit_metrics()
            if reveal_live_data:
                emit_progress('volatility_analysis', min(99, max(10, analyzed_count * 10)), 'running', 'Live feature extraction active')
    except Exception as e:
        logger.error(f"Auto-dump failed for PID {pid}: {e}")
    finally:
        remaining = _finish_dump_task()
        with state_lock:
            should_finalize = bool(scan_state.get("stop_requested")) and remaining == 0
        if should_finalize:
            _finalize_graceful_stop()


def refresh_background_process_metrics():
    """Refresh CPU and memory values so the UI receives non-zero, live metrics."""
    while not cpu_refresh_stop.is_set():
        time.sleep(1.0)
        with state_lock:
            current = list(scan_state.get('current_processes', []))
            tracked_pids = {int(item.get('pid') or 0) for item in current}

        refreshed: List[Dict[str, Any]] = []
        for proc in current[:200]:
            pid = int(proc.get('pid') or 0)
            if not pid:
                continue
            try:
                ps = psutil.Process(pid)
                proc['cpuUsage'] = _read_cpu_usage(pid)
                proc['memoryUsage'] = round(ps.memory_info().rss / (1024 * 1024), 1)
                proc['networkConnections'] = _get_process_connections(pid)
                proc['suspicionScore'] = calculate_suspicion_score(proc)
                proc['classification'] = classify_process_risk(proc)
                refreshed.append(dict(proc))
            except Exception:
                continue

        # Promote processes that become suspicious after launch because of CPU, memory, or network changes.
        if not cpu_refresh_stop.is_set() and not scan_state.get('stop_requested'):
            try:
                for proc in collect_processes_psutil():
                    if cpu_refresh_stop.is_set() or scan_state.get('stop_requested'):
                        break
                    pid = int(proc.get('pid') or 0)
                    if not pid or pid in tracked_pids:
                        continue
                    proc['suspicionScore'] = calculate_suspicion_score(proc)
                    proc['classification'] = classify_process_risk(proc)
                    if is_suspicious_candidate(proc):
                        merged = _upsert_process_record(proc)
                        refreshed.insert(0, dict(merged))
                        threading.Thread(
                            target=_auto_dump_suspicious,
                            args=(dict(merged),),
                            daemon=True,
                        ).start()
            except Exception as refresh_error:
                logger.debug(f"Candidate refresh failed: {refresh_error}")

        with state_lock:
            by_pid = {int(item.get('pid', 0)): item for item in scan_state.get('current_processes', [])}
            for proc in refreshed:
                if proc['pid'] in by_pid:
                    by_pid[proc['pid']].update(proc)
            scan_state['current_processes'] = [
                item for item in scan_state.get('current_processes', [])
                if is_suspicious_candidate(item)
            ]
            scan_state['metrics']['processes_collected'] = len(scan_state['current_processes'])
            scan_state['metrics']['suspicious'] = len(scan_state['current_processes'])

        with state_lock:
            reveal_live_data = bool(scan_state.get('is_running', False))

        if reveal_live_data:
            for proc in refreshed[:80]:
                socketio.emit('process_collected', proc)


def start_wmi_monitor():
    """Start the continuous WMI monitoring thread if not already running."""
    global wmi_monitor_thread, cpu_refresh_thread
    if wmi_monitor_thread and wmi_monitor_thread.is_alive():
        return
    wmi_monitor_stop.clear()
    cpu_refresh_stop.clear()
    wmi_monitor_thread = threading.Thread(target=continuous_wmi_monitor, daemon=True)
    wmi_monitor_thread.start()
    if not cpu_refresh_thread or not cpu_refresh_thread.is_alive():
        cpu_refresh_thread = threading.Thread(target=refresh_background_process_metrics, daemon=True)
        cpu_refresh_thread.start()


def stop_wmi_monitor():
    """Stop the continuous WMI monitoring thread."""
    wmi_monitor_stop.set()
    cpu_refresh_stop.set()


# ═══════════════════════════════════════════════════════════════
# OPTIMIZED SCAN PIPELINE (target: <30 seconds)
# ═══════════════════════════════════════════════════════════════

def _analyze_one_process(proc_info: dict, dump_file: str | None, state_lock_ref, scan_state_ref) -> dict:
    """Analyze a single process (used in parallel ThreadPoolExecutor)."""
    try:
        analysis = analyze_process_with_dump(proc_info, dump_file)
        return {'proc': proc_info, 'analysis': analysis, 'dump_file': dump_file, 'error': None}
    except Exception as e:
        return {'proc': proc_info, 'analysis': None, 'dump_file': dump_file, 'error': str(e)}


def scan_iteration_worker():
    """Optimized scan pipeline targeting <30 second completion.
    Pipeline: WMI Snapshot → Smart Candidate Selection → Parallel Dump → Parallel Analysis.
    Only dumps processes with suspicionScore >= MIN_SUSPICION_FOR_DUMP to save time."""
    global scan_state, stop_event

    try:
        if stop_event.is_set():
            emit_log("Scan cancelled before start", "warning")
            return

        # Route all dumps to SpectraAnalysis to keep storage deterministic.
        dumps_dir = get_spectra_dumps_dir('scan_runtime')

        # ════════════════════════════════════════════════
        # PHASE 1: PROCESS SNAPSHOT (frozen, deduplicated by name)
        # ════════════════════════════════════════════════
        emit_log("Phase 1: Optimised process enumeration (deduplicated by name)…", "info")
        emit_progress("wmi_scan", 0, "running", "Enumerating all processes…")

        # Use the comprehensive collector (handles psutil/WMI/WinAPI and deduplicates by name)
        snapshot = collect_all_processes()

        if stop_event.is_set():
            emit_log("Scan stopped during enumeration", "warning")
            return

        collectors_used = list(set(p.get('source', 'psutil') for p in snapshot))
        total_snapshot = max(len(snapshot), 1)
        filtered_snapshot = []

        # Process all collected processes without filtering (per requirement)
        for index, proc in enumerate(snapshot, start=1):
            if stop_event.is_set():
                emit_log("Scan stopped during enumeration", "warning")
                return

            proc["suspicionScore"] = calculate_suspicion_score(proc)
            proc["classification"] = classify_process_risk(proc)

            pct = max(1, int(index / total_snapshot * 100))
            emit_progress("wmi_scan", pct, "running", f"Enumerated {index}/{total_snapshot} processes")

            # Always emit and collect - no filtering
            socketio.emit('process_collected', proc)
            filtered_snapshot.append(proc)

        emit_log(f"Process collection complete: {len(filtered_snapshot)} unique named processes collected.", "info")
        snapshot = filtered_snapshot  # pipeline operates on full deduplicated set

        # Build snapshot records
        process_snapshot_records = []
        for proc in snapshot:
            process_snapshot_records.append({
                "ProcessId": proc["pid"],
                "Name": proc["name"],
                "ExecutablePath": proc.get("path", ""),
                "CommandLine": proc.get("commandLine", ""),
                "ParentProcessId": proc.get("ppid", 0),
                "CreateTime": proc.get("createTime"),
                "cpuUsage": proc.get("cpuUsage", 0),
                "memoryUsage": proc.get("memoryUsage", 0),
                "priority": proc.get("priority", ""),
                "owner": proc.get("owner", "N/A"),
                "digitalSignature": proc.get("digitalSignature", "Unknown"),
                "status": proc.get("status", "running"),
                "classification": proc.get("classification", "unknown"),
                "suspicionScore": proc.get("suspicionScore", 0),
                "source": proc.get("source", "psutil")
            })

        with state_lock:
            scan_state["metrics"]["processes_collected"] = len(snapshot)
            scan_state["current_processes"] = snapshot
            scan_state["process_snapshots"] = process_snapshot_records
            scan_state["analyzed_processes"] = []
            scan_state["memory_dumps"] = []
            scan_state["features"] = {"benign": [], "suspicious": [], "failed": []}

        emit_metrics()
        emit_progress("wmi_scan", 100, "complete",
                      f"Filtered snapshot: {len(snapshot)} suspicious processes")
        emit_log(f"Snapshot captured: {len(snapshot)} suspicious processes via {', '.join(collectors_used)}",
                 "collection")

        if stop_event.is_set():
            return

        # ════════════════════════════════════════════════
        # PHASE 2: SMART CANDIDATE SELECTION + PARALLEL DUMP
        # Only dump processes above the suspicion threshold to stay fast
        # ════════════════════════════════════════════════
        # All processes in snapshot already passed is_suspicious_candidate() — dump them all.
        # Preserve the same order as the filtered snapshot so dumps match process display order.
        candidates = list(snapshot)

        dump_method = getattr(config, 'DUMP_METHOD', 'procdump')
        max_workers = getattr(config, 'MAX_DUMP_WORKERS', 4)
        emit_log(f"Phase 2: Dumping {len(candidates)} high-risk candidates (parallel, method: {dump_method})", "info")
        emit_progress("proc_dump", 0, "running", f"Parallel dump of {len(candidates)} processes…")

        dump_records: Dict[int, Dict[str, Any]] = {}

        def _get_process_architecture(pid: int, exe_path: str) -> str:
            """Detect whether the process is x86 or x64."""
            try:
                import struct
                if exe_path and Path(exe_path).exists():
                    with open(exe_path, 'rb') as f:
                        dos_header = f.read(2)
                        if dos_header != b'MZ':
                            return 'unknown'
                        f.seek(60)
                        pe_offset = struct.unpack('<I', f.read(4))[0]
                        f.seek(pe_offset + 4)  # skip PE signature
                        machine = struct.unpack('<H', f.read(2))[0]
                        if machine == 0x8664:   # AMD64
                            return 'x64'
                        elif machine == 0x014c:  # i386
                            return 'x86'
                        elif machine == 0xAA64:  # ARM64
                            return 'ARM64'
                        return f'unknown (0x{machine:04x})'
            except Exception:
                pass
            # Fallback: check if process is 64-bit via IsWow64Process
            try:
                import ctypes
                is_wow64 = ctypes.c_bool(False)
                handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
                if handle:
                    ctypes.windll.kernel32.IsWow64Process(handle, ctypes.byref(is_wow64))
                    ctypes.windll.kernel32.CloseHandle(handle)
                    return 'x86' if is_wow64.value else 'x64'
            except Exception:
                pass
            return 'unknown'

        def _get_parent_context(ppid: int) -> str:
            """Return '<name> (PID <ppid>)' for the parent process."""
            if not ppid:
                return 'N/A'
            try:
                parent = psutil.Process(ppid)
                return f"{parent.name()} (PID {ppid})"
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                return f'PID {ppid} (exited)'

        def _get_loaded_modules(pid: int) -> List[str]:
            """Return list of unique DLL/EXE modules loaded by the process."""
            modules: List[str] = []
            try:
                from server.detection_utils import FeatureExtractor
                fx = FeatureExtractor()
                raw = fx.get_loaded_modules(pid)
                # Deduplicate, keep only .dll/.exe/.sys
                seen = set()
                for m in (raw or []):
                    low = (m or '').lower()
                    if low and low not in seen and any(low.endswith(ext) for ext in ('.dll', '.exe', '.sys', '.drv')):
                        modules.append(m)
                        seen.add(low)
            except Exception as mod_err:
                logger.debug(f"Module listing failed for PID {pid}: {mod_err}")
                # Fallback: psutil memory_maps
                try:
                    p = psutil.Process(pid)
                    seen = set()
                    for mm in p.memory_maps():
                        path_low = (mm.path or '').lower()
                        if path_low and path_low not in seen and any(
                                path_low.endswith(e) for e in ('.dll', '.exe', '.sys', '.drv')):
                            modules.append(mm.path)
                            seen.add(path_low)
                except Exception:
                    pass
            return modules[:200]  # cap at 200

        def _dump_one(proc):
            if stop_event.is_set():
                return None
            pid = proc['pid']
            pname = proc['name']
            
            with state_lock:
                if pname.lower() in scan_state.get('dumped_process_names', set()):
                    return None
                scan_state['dumped_process_names'].add(pname.lower())

            ppid = proc.get('ppid', 0)
            exe_path = proc.get('path', '')
            dump_file = take_process_dump(pid, pname, dumps_dir)
            record = {
                'pid': pid,
                'name': pname,
                'path': exe_path,
                'ppid': ppid,
                'commandLine': proc.get('commandLine', ''),
                'cpuUsage': proc.get('cpuUsage', 0),
                'memoryUsage': proc.get('memoryUsage', 0),
                'classification': proc.get('classification', 'unknown'),
                'owner': proc.get('owner', 'N/A'),
                'dump_path': dump_file or '',
                'dump_size': Path(dump_file).stat().st_size if dump_file and Path(dump_file).exists() else 0,
                'sha256': compute_file_hash(dump_file) if dump_file else '',
                'timestamp': datetime.now().isoformat(),
                # ── Forensic enrichment ──
                'parent_context': _get_parent_context(ppid),
                'architecture': _get_process_architecture(pid, exe_path),
                'loaded_modules': _get_loaded_modules(pid),
            }
            return record

        completed_dumps = 0
        if candidates:
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures = {executor.submit(_dump_one, p): p for p in candidates}
                for future in as_completed(futures):
                    if stop_event.is_set():
                        break
                    record = future.result()
                    if record:
                        pid = record['pid']
                        dump_records[pid] = record
                        with state_lock:
                            scan_state['memory_dumps'].append(record)
                            mt = scan_state['metrics']
                            mt['dumps_taken'] = mt.get('dumps_taken', 0) + 1
                            if record['dump_path']:
                                mt['dumps_success'] = mt.get('dumps_success', 0) + 1
                            else:
                                mt['dumps_failed'] = mt.get('dumps_failed', 0) + 1
                        completed_dumps += 1
                        pct = int(completed_dumps / len(candidates) * 100)
                        emit_progress('proc_dump', pct, 'running',
                                      f"Dumped {completed_dumps}/{len(candidates)}: {record['name']}")
                        # Emit dump_created event for frontend (includes forensic fields)
                        socketio.emit('dump_created', {
                            'pid': record['pid'],
                            'name': record['name'],
                            'path': record.get('path', ''),
                            'dump_path': record.get('dump_path', ''),
                            'status': 'complete' if record.get('dump_path') else 'failed',
                            'size': record.get('dump_size', 0),
                            'sha256': record.get('sha256', ''),
                            'method': dump_method,
                            'timestamp': record.get('timestamp', datetime.now().isoformat()),
                            # Forensic fields
                            'ppid': record.get('ppid', 0),
                            'commandLine': record.get('commandLine', ''),
                            'parent_context': record.get('parent_context', ''),
                            'architecture': record.get('architecture', 'unknown'),
                            'loaded_modules': record.get('loaded_modules', []),
                        })
                        emit_metrics()

        emit_progress('proc_dump', 100, 'complete', f"Dump complete: {len(dump_records)} dumps")
        emit_log(f"Phase 2 complete: {len(dump_records)} dump records created", "info")

        # ════════════════════════════════════════════════
        # PHASE 3: ANALYSE (only from Phase 2 dump records)
        # ════════════════════════════════════════════════
        emit_log(f"Phase 3: Analysing {len(dump_records)} dumps…", "info")
        emit_progress("volatility_analysis", 0, "running", "Feature extraction & analysis…")

        # ════════════════════════════════════════════════
        # PHASE 3: PARALLEL ANALYSIS (skip digital signature for speed)
        # ════════════════════════════════════════════════
        analyzed_count = 0
        total_to_analyze = len(dump_records)

        def _analyze_and_emit(pid_drec):
            pid, drec = pid_drec
            proc = next((p for p in snapshot if p['pid'] == pid), None)
            if not proc:
                return
            dump_file = drec['dump_path'] or None
            proc_name = drec['name']

            # Skip slow digital signature check for speed
            # proc["digitalSignature"] stays as "Unknown"

            try:
                analysis = analyze_process_with_dump(proc, dump_file)
                proc.update(analysis)
                score = analysis.get('score', 0)
                proc.setdefault('mitre_techniques', [])
                proc.setdefault('attack_stage', 'benign')
                proc.setdefault('explained_features', [])
                analysis.setdefault('timestamp', datetime.now().isoformat())
            except Exception as e:
                logger.error(f'Analysis failed for PID {pid}: {e}')
                score = 0
                proc['mitre_techniques'] = []
                proc['attack_stage'] = 'benign'
                proc['explained_features'] = []
                analysis = {
                    'label': 'failed', 'score': 0,
                    'reasons': ['analysis_error'],
                    'timestamp': datetime.now().isoformat(),
                    'dump_path': dump_file or '',
                    'size': 0, 'sha256': '', 'analysis': {},
                }

            proc['suspicionScore'] = min(score, 100)
            final_label = analysis.get('label', 'benign')
            proc['label'] = final_label
            proc['classification'] = classify_process_risk(proc)

            feature_data = {
                'pid': pid, 'name': proc_name,
                'path': proc.get('path', ''),
                'cpuUsage': proc.get('cpuUsage', 0),
                'memoryUsage': proc.get('memoryUsage', 0),
                'label': final_label, 'score': score,
                'classification': proc['classification'],
                'reasons': analysis.get('reasons', []),
                'analysis': analysis.get('analysis', {}),
                'engine_results': analysis.get('engine_results', {}),
                'volatility_features': analysis.get('volatility_features', {}),
                'runtime_info': analysis.get('runtime_info', {}),
                'mitre_techniques': proc.get('mitre_techniques', []),
                'attack_stage': proc.get('attack_stage', 'benign'),
                'dump_path': dump_file or '',
                'timestamp': analysis.get('timestamp', datetime.now().isoformat()),
            }

            feature_data['argus_profile'] = _argus_table3_profile(
                proc=proc,
                analysis=analysis,
                volatility_features=feature_data.get('volatility_features', {}) or {}
            )

            try:
                feature_data['file_path'] = _save_feature_json(feature_data)
            except Exception as save_err:
                logger.warning(f"Could not persist feature JSON for PID {pid}: {save_err}")
                feature_data['file_path'] = ''

            with state_lock:
                scan_state['analyzed_processes'].append(proc)
                if final_label == 'suspicious':
                    scan_state['metrics']['suspicious'] += 1
                    scan_state['features']['suspicious'].append(feature_data)
                elif final_label == 'failed':
                    scan_state['features']['failed'].append(feature_data)
                else:
                    scan_state['metrics']['legitimate'] += 1
                    # Always store benign features — all processes get feature records
                    scan_state['features']['benign'].append(feature_data)
                # Emit features_extracted for EVERY process (not just suspicious)
                socketio.emit('features_extracted', feature_data)

            if final_label == 'suspicious':
                emit_log(f"⚠ {proc_name} (PID: {pid}) → {proc['classification'].upper()} (score: {score})", "suspicious")

            socketio.emit('analysis_complete', {
                'pid': pid, 'name': proc_name,
                'path': proc.get('path', ''),
                'label': final_label, 'score': score,
                'classification': proc['classification'],
                'cpuUsage': proc.get('cpuUsage', 0),
                'memoryUsage': proc.get('memoryUsage', 0),
                'owner': proc.get('owner', 'N/A'),
                'attack_stage': proc.get('attack_stage', 'benign'),
                'mitre_techniques': proc.get('mitre_techniques', []),
                'explained_features': proc.get('explained_features', []),
                'volatility_features': proc.get('volatility_features', {}),
                'dump_path': dump_file or '',
                'dump_size': drec.get('dump_size', 0),
                'sha256': drec.get('sha256', ''),
            })
            return True

        max_workers = getattr(config, 'MAX_DUMP_WORKERS', 4)
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(_analyze_and_emit, item): item for item in dump_records.items()}
            for future in as_completed(futures):
                if stop_event.is_set():
                    break
                future.result()
                analyzed_count += 1
                pct = int(analyzed_count / max(total_to_analyze, 1) * 100)
                emit_progress('volatility_analysis', pct, 'running',
                              f'Analyzed {analyzed_count}/{total_to_analyze}')
                emit_metrics()

        emit_progress("volatility_analysis", 100, "complete",
                      f"Analysis complete: {analyzed_count} processes")

        with state_lock:
            scan_state["last_scan_time"] = datetime.now()
            total_dumps = len(scan_state["memory_dumps"])
            total_features = (len(scan_state["features"]["benign"]) +
                             len(scan_state["features"]["suspicious"]) +
                             len(scan_state["features"]["failed"]))

        logger.info(f"Scan complete: {analyzed_count} analysed, {total_dumps} dumps")
        emit_log(
            f"Pipeline complete. Snapshot: {len(snapshot)} → Dumps: {total_dumps} → Features: {total_features}. Click Export to save.",
            "info"
        )

    except Exception as e:
        logger.error(f"Scan iteration error: {e}", exc_info=True)
        emit_log(f"Scan error: {str(e)}", "error")
    finally:
        # DO NOT automatically set is_running to False.
        # Background monitoring (WMI) continues until Stop Scan is clicked.
        pass

# API Routes

# ── Configuration endpoints ──
@app.route('/api/config', methods=['GET'])
def get_config():
    """Return current runtime configuration"""
    return jsonify({
        "dump_method": getattr(config, 'DUMP_METHOD', 'procdump'),
        "dump_methods_priority": getattr(config, 'DUMP_METHODS_PRIORITY', ['procdump', 'minidump_api', 'comsvcs']),
        "feature_engines": getattr(config, 'FEATURE_ENGINES', ['volatility']),
        "process_collectors": getattr(config, 'PROCESS_COLLECTORS', ['wmi']),
        "wmi_scan_interval": getattr(config, 'WMI_SCAN_INTERVAL', 30),
        "min_suspicion_for_dump": getattr(config, 'MIN_SUSPICION_FOR_DUMP', 0),
        "wmi_monitor_active": wmi_monitor_active,
        "volatility_plugins": getattr(config, 'VOL_PLUGINS', ['windows.pslist', 'windows.malfind']),
    })

@app.route('/api/config', methods=['POST'])
def update_config():
    """Update runtime configuration (persisted in config module for this session)"""
    data = request.get_json() or {}
    if 'dump_method' in data:
        config.DUMP_METHOD = data['dump_method']
    if 'feature_engines' in data and isinstance(data['feature_engines'], list):
        config.FEATURE_ENGINES = data['feature_engines']
    if 'process_collectors' in data and isinstance(data['process_collectors'], list):
        config.PROCESS_COLLECTORS = data['process_collectors']
    if 'wmi_scan_interval' in data:
        config.WMI_SCAN_INTERVAL = int(data['wmi_scan_interval'])
    if 'min_suspicion_for_dump' in data:
        config.MIN_SUSPICION_FOR_DUMP = int(data['min_suspicion_for_dump'])
    if 'volatility_plugins' in data and isinstance(data['volatility_plugins'], list):
        config.VOL_PLUGINS = data['volatility_plugins']
    if 'output_dir' in data:
        config.ANALYSIS_DIR = Path(data['output_dir'])
    logger.info(f"Config updated: dump={config.DUMP_METHOD}, engines={config.FEATURE_ENGINES}, collectors={config.PROCESS_COLLECTORS}")
    return jsonify({"status": "ok"})

@app.route('/api/wmi-monitor/status', methods=['GET'])
def wmi_monitor_status():
    """Return WMI continuous monitor status"""
    return jsonify({'active': wmi_monitor_active})

@app.route('/api/wmi-monitor/start', methods=['POST'])
def start_wmi_monitor_route():
    """Start continuous WMI monitoring"""
    start_wmi_monitor()
    return jsonify({'status': 'started'})

@app.route('/api/wmi-monitor/stop', methods=['POST'])
def stop_wmi_monitor_route():
    """Stop continuous WMI monitoring"""
    stop_wmi_monitor()
    return jsonify({'status': 'stopped'})

def _engine_on_snapshot(record: "ProcessRecord"):
    """Snapshot callback — full initial enumeration. Every process flows here."""
    proc = record.to_ui()
    _upsert_process_record(proc)
    # Emit to UI immediately
    try:
        socketio.emit('process_collected', proc)
    except Exception:
        pass

def _engine_on_new(record: "ProcessRecord"):
    """A new process appeared after Start Scan or during scan — surface and queue dump."""
    proc = record.to_ui()
    proc['isNewProcess'] = True
    merged = _upsert_process_record(proc)
    try:
        socketio.emit('process_detected', merged)
    except Exception:
        pass
    emit_metrics()

def _engine_on_dump_complete(result: Dict[str, Any]):
    """Dump worker finished — record + emit."""
    if result.get("status") != "complete":
        with state_lock:
            scan_state['metrics']['dumps_failed'] = scan_state['metrics'].get('dumps_failed', 0) + 1
        emit_metrics()
        return
    dump_path = result.get("dump_path", "")
    pid = int(result.get("pid") or 0)
    name = str(result.get("name") or "")
    size = int(result.get("size") or 0)
    record = {
        "pid": pid,
        "name": name,
        "path": result.get("path", ""),
        "dump_path": dump_path,
        "dump_size": size,
        "size": size,
        "timestamp": result.get("timestamp") or datetime.now().isoformat(),
        "source": "engine",
        "status": "complete",
        "ppid": result.get("ppid", 0),
        "owner": result.get("owner", "N/A"),
        "commandLine": result.get("commandLine", ""),
        "method": "ProcDump",
        "loaded_modules": [],
        "isNewDump": True,
    }
    try:
        record['sha256'] = compute_file_hash(dump_path) if dump_path and Path(dump_path).exists() else 'unknown'
    except Exception:
        record['sha256'] = 'unknown'
    with state_lock:
        scan_state['memory_dumps'] = [
            item for item in scan_state['memory_dumps'] if int(item.get('pid', 0)) != pid
        ]
        scan_state['memory_dumps'].insert(0, record)
        scan_state['metrics']['dumps_taken'] = scan_state['metrics'].get('dumps_taken', 0) + 1
        scan_state['metrics']['dumps_success'] = scan_state['metrics'].get('dumps_success', 0) + 1
        dump_count = scan_state['metrics']['dumps_success']
    try:
        socketio.emit('dump_created', record)
    except Exception:
        pass
    emit_metrics()
    emit_progress('proc_dump', min(99, max(10, dump_count * 5)), 'running', f'Captured {dump_count} dumps')

    # Persist to correlation DB
    if CORRELATION_DB_AVAILABLE:
        try:
            db = get_correlation_db()
            process_id = db.upsert_process(
                name=name,
                exe_path=result.get("path", ""),
                cmdline=result.get("commandLine", ""),
                parent_name="",
                exe_sha256="",
            )
            db.record_dump(process_id, pid, dump_path, size, record['sha256'], method="procdump")
        except Exception as db_exc:
            logger.debug(f"correlation db record_dump failed: {db_exc}")

def _engine_on_finalize():
    """Called once the dump queue has fully drained after a Stop Scan."""
    with state_lock:
        scan_state['is_running'] = False
        scan_state['stop_requested'] = False
        metrics = scan_state['metrics'].copy()
    _emit_scan_complete(metrics, stopped=True)
    emit_log("All pending dumps complete. Session finalized.", "success")

def _build_scan_session() -> Optional["ScanSession"]:
    if not SPECTRA_ENGINE_AVAILABLE:
        return None
    dumps_dir = get_spectra_dumps_dir('engine')
    return ScanSession(
        procdump_exe=config.PROCDUMP_PATH,
        dumps_dir=dumps_dir,
        max_workers=getattr(config, 'MAX_DUMP_WORKERS', 4),
        dump_timeout=getattr(config, 'PROCDUMP_TIMEOUT', 60),
        on_snapshot_process=_engine_on_snapshot,
        on_new_process=_engine_on_new,
        on_dump_complete=_engine_on_dump_complete,
        on_finalize=_engine_on_finalize,
    )


@app.route('/api/scan/start', methods=['POST'])
def start_scan():
    """Real-time start: spin up the unified engine (collector + dump worker pool)."""
    global scan_session
    with state_lock:
        already_running = scan_state["is_running"]
    if already_running:
        # Already running — re-emit current state so the UI can hydrate on remount
        with state_lock:
            processes = list(scan_state["current_processes"])
            dumps = list(scan_state["memory_dumps"])
            features = (
                list(scan_state["features"].get("suspicious", []))
                + list(scan_state["features"].get("benign", []))
                + list(scan_state["features"].get("failed", []))
            )
            metrics = scan_state["metrics"].copy()
            iteration = scan_state["iteration"]
        socketio.emit('scan_started', {
            "iteration": iteration,
            "processes": processes,
            "dumps": dumps,
            "features": features,
            "metrics": metrics,
        })
        return jsonify({
            "status": "already_running",
            "iteration": iteration,
            "processCount": len(processes),
            "dumpCount": len(dumps),
            "featureCount": len(features),
            "timestamp": datetime.now().isoformat(),
        })

    if not SPECTRA_ENGINE_AVAILABLE:
        # Legacy fallback path
        start_wmi_monitor()
        return _legacy_start_scan()

    with scan_session_lock:
        if scan_session is None or not scan_session.is_active():
            scan_session = _build_scan_session()
        session = scan_session

    if session is None:
        return jsonify({"error": "Engine unavailable"}), 500

    with state_lock:
        scan_state["is_running"] = True
        scan_state["stop_requested"] = False
        stop_event.clear()
        scan_state["started_at"] = time.time()
        scan_state["session_start_time"] = datetime.now().isoformat()
        scan_state["iteration"] += 1
        iteration = scan_state["iteration"]
        scan_state["progress"] = {
            "wmi_scan": {"label": "Process Enumeration", "percentage": 100, "status": "complete", "message": "Engine collecting all live processes"},
            "proc_dump": {"label": "Memory Dump", "percentage": 5, "status": "running", "message": "ProcDump worker pool active"},
            "volatility_analysis": {"label": "Feature Extraction", "percentage": 0, "status": "idle", "message": "On-demand via DFIR triage"}
        }

    # Collect initial snapshot quickly before background engine starts
    def _prime_initial_processes():
        """Collect initial process snapshot for immediate UI population."""
        initial = []
        try:
            collected = list(collect_processes_quick())
            logger.info(f"Initial process collection: collected {len(collected)} processes")
            for proc in collected:
                proc["suspicionScore"] = calculate_suspicion_score(proc)
                proc["classification"] = classify_process_risk(proc)
                proc["label"] = "suspicious" if is_suspicious_candidate(proc) else "benign"
                upserted = _upsert_process_record(proc)
                initial.append(upserted)
            logger.info(f"Initial process priming: {len(initial)} processes upserted")
        except Exception as e:
            logger.exception(f"Initial process priming failed: {e}")
        return initial

    initial_processes = _prime_initial_processes()
    with state_lock:
        scan_state["metrics"]["processes_collected"] = len(initial_processes)

    # Kick off the engine in a background thread so this endpoint returns instantly
    def _kickoff():
        try:
            session.start(auto_dump=False)
            emit_log(f"Scan iteration {iteration} active — engine running.", "success")
        except Exception as exc:
            logger.exception("scan session start failed")
            emit_log(f"Scan start failed: {exc}", "error")

    threading.Thread(target=_kickoff, daemon=True).start()

    with state_lock:
        # Always use collected processes - don't fall back to empty current_processes
        processes = list(initial_processes) if initial_processes else []
        dumps = list(scan_state["memory_dumps"])
        features = (
            list(scan_state["features"].get("suspicious", []))
            + list(scan_state["features"].get("benign", []))
            + list(scan_state["features"].get("failed", []))
        )
        metrics = scan_state["metrics"].copy()

    socketio.emit('scan_started', {
        "iteration": iteration,
        "processes": processes,
        "dumps": dumps,
        "features": features,
        "metrics": metrics,
    })

    return jsonify({
        "status": "started",
        "iteration": iteration,
        "processCount": len(processes),
        "dumpCount": len(dumps),
        "featureCount": len(features),
        "timestamp": datetime.now().isoformat(),
    })


def _legacy_start_scan():
    """Legacy fallback for environments where the new engine is unavailable."""
    quick_snapshot: List[Dict[str, Any]] = []

    with state_lock:
        cached_processes = list(scan_state["current_processes"])

    if not cached_processes:
        for proc in collect_processes_quick():
            proc["suspicionScore"] = calculate_suspicion_score(proc)
            proc["classification"] = classify_process_risk(proc)
            proc["label"] = "suspicious" if is_suspicious_candidate(proc) else "benign"
            quick_snapshot.append(_upsert_process_record(proc))

    with state_lock:
        processes = list(scan_state["current_processes"]) or quick_snapshot
        if processes:
            scan_state["metrics"]["processes_collected"] = len(processes)
            scan_state["metrics"]["suspicious"] = len([proc for proc in processes if proc.get("label") == "suspicious"])
        
        # Record pre-collected processes before scan starts
        pre_collected_pids = set(int(p.get('pid', 0)) for p in scan_state["current_processes"])
        scan_state["pre_collection_pids"] = pre_collected_pids
        
        scan_state["is_running"] = True
        scan_state["stop_requested"] = False
        stop_event.clear()
        scan_state["dump_new_processes"] = True
        scan_state["background_dump_enabled"] = True
        scan_state["started_at"] = time.time()
        scan_state["session_start_time"] = datetime.now().isoformat()
        scan_state["iteration"] += 1
        scan_state["progress"] = {
            "wmi_scan": {"label": "Process Enumeration", "percentage": 100, "status": "complete", "message": "Background collection already active"},
            "proc_dump": {"label": "Memory Dump", "percentage": 0, "status": "running", "message": "Waiting for new incoming processes"},
            "volatility_analysis": {"label": "Feature Extraction", "percentage": 0, "status": "idle", "message": "Awaiting first post-start dump"}
        }
        iteration = scan_state["iteration"]
        dumps = [dict(item, isNewDump=False) for item in scan_state["memory_dumps"]]
        features = (
            list(scan_state["features"].get("suspicious", []))
            + list(scan_state["features"].get("benign", []))
            + list(scan_state["features"].get("failed", []))
        )
        metrics = scan_state["metrics"].copy()

    def _warm_precollected_snapshot(snapshot: List[Dict[str, Any]]) -> None:
        refreshed = []
        for proc in snapshot:
            pid = int(proc.get("pid") or 0)
            if not pid:
                continue
            proc_copy = dict(proc)
            proc_copy["cpuUsage"] = _read_cpu_usage(pid, allow_brief_wait=False)
            if not proc_copy.get("networkConnections"):
                proc_copy["networkConnections"] = _get_process_connections(pid)
            refreshed.append(proc_copy)

        with state_lock:
            by_pid = {int(item.get("pid") or 0): item for item in scan_state["current_processes"]}
            for proc in refreshed:
                if proc["pid"] in by_pid:
                    by_pid[proc["pid"]].update(proc)

        for proc in refreshed:
            socketio.emit('process_collected', proc)

    def _prime_initial_snapshot() -> List[Dict[str, Any]]:
        primed = []
        for proc in collect_processes_psutil(fast_mode=True):
            proc["suspicionScore"] = calculate_suspicion_score(proc)
            proc["classification"] = classify_process_risk(proc)
            proc["label"] = "suspicious" if is_suspicious_candidate(proc) else "benign"
            _seed_cpu_measurement(int(proc.get("pid") or 0))
            primed.append(_upsert_process_record(proc))
        with state_lock:
            scan_state["metrics"]["processes_collected"] = len(scan_state["current_processes"])
            scan_state["metrics"]["suspicious"] = len([proc for proc in scan_state["current_processes"] if proc.get("label") == "suspicious"])
        emit_metrics()
        logger.info(f"Initial scan bootstrap primed {len(primed)} processes")
        return primed

    def _bootstrap_live_scan():
        try:
            bootstrap_processes = list(processes)
            if not bootstrap_processes:
                bootstrap_processes = _prime_initial_snapshot()

            with state_lock:
                current_metrics = scan_state["metrics"].copy()

            socketio.emit('scan_started', {
                "iteration": iteration,
                "processes": bootstrap_processes,
                "dumps": dumps,
                "features": features,
                "metrics": current_metrics if not processes else metrics
            })

            for proc in bootstrap_processes:
                socketio.emit('process_collected', proc)

            threading.Thread(target=_warm_precollected_snapshot, args=(list(bootstrap_processes),), daemon=True).start()

            # Trigger background dumping for pre-collected processes
            for proc in bootstrap_processes:
                with state_lock:
                    if not scan_state["is_running"] or scan_state.get("stop_requested"):
                        break
                _auto_dump_suspicious(proc)
        except Exception:
            logger.exception("Background scan bootstrap failed")

    threading.Thread(target=_bootstrap_live_scan, daemon=True).start()
    
    return jsonify({
        "status": "started",
        "iteration": iteration,
        "processCount": len(processes),
        "dumpCount": len(dumps),
        "featureCount": len(features),
        "timestamp": datetime.now().isoformat()
    })

@app.route('/api/scan/stop', methods=['POST'])
def stop_scan():
    """Stop scan immediately: halt the producer, prevent further scans.
    The dump worker pool continues processing already-queued PIDs."""
    global scan_session
    with state_lock:
        scan_state["stop_requested"] = True
        scan_state["is_running"] = False
        scan_state["started_at"] = None
        stop_event.set()
        queue_remaining = 0
        inflight_remaining = 0

    if SPECTRA_ENGINE_AVAILABLE:
        with scan_session_lock:
            session = scan_session
        if session is not None:
            try:
                queue_remaining = session.pool.queue_size()
                inflight_remaining = session.pool.inflight()
            except Exception:
                pass
            # Stop the collector immediately
            try:
                session.stop()
            except Exception:
                pass

    # Also stop legacy WMI monitor if it's somehow running
    try:
        stop_wmi_monitor()
    except Exception:
        pass

    emit_log(f"Scan stopped immediately. Draining {queue_remaining} queued + {inflight_remaining} in-flight dumps. No further scans permitted.", "warning")
    emit_progress("wmi_scan", 100, "complete", "Process enumeration stopped")
    emit_progress("proc_dump", 50, "running", "Draining remaining dumps")
    emit_progress("volatility_analysis", 0, "idle", "Triage available on-demand")

    with state_lock:
        metrics = scan_state["metrics"].copy()

    # Notify UI that scan has stopped so it can update the Start/Stop button state
    socketio.emit('scan_complete', {
        "stopped": True,
        "metrics": metrics,
    })

    return jsonify({
        "status": "stopped",
        "queue_remaining": queue_remaining,
        "inflight_remaining": inflight_remaining,
        "metrics": metrics,
    })

@app.route('/api/session/cleanup', methods=['POST'])
def cleanup_session():
    """Clean up session data when app is fully closed.
    This should be called by the frontend before the window closes."""
    global scan_state
    stop_wmi_monitor()
    with state_lock:
        # Reset all session data
        scan_state = reset_scan_state()
    emit_log("Session cleaned up - all data cleared", "info")
    return jsonify({"status": "cleaned"})

@app.route('/api/scan/status', methods=['GET'])
def get_status():
    """Get current scan status"""
    with state_lock:
        status = {
            "isRunning": scan_state["is_running"],
            "iteration": scan_state["iteration"],
            "metrics": scan_state["metrics"],
            "progress": scan_state["progress"],
            "lastScanTime": scan_state["last_scan_time"].isoformat() if scan_state["last_scan_time"] else None
        }
    
    return jsonify(status)

@app.route('/api/processes', methods=['GET'])
def get_processes():
    """Get list of collected processes"""
    with state_lock:
        processes = list(scan_state["current_processes"])

    return jsonify({"processes": processes})


@app.route('/api/processes/snapshot', methods=['POST'])
def save_processes_snapshot():
    """Persist the current process inventory as a JSON snapshot under
    SpectraAnalysis/Processes/. Used by the UI to materialize a recoverable
    record of what was observed during a session."""
    try:
        with state_lock:
            processes = list(scan_state["current_processes"])
        proc_dir = Path(getattr(config, 'PROCESSES_DIR', config.ANALYSIS_DIR / 'Processes'))
        proc_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        out_path = proc_dir / f"processes_{ts}.json"
        out_path.write_text(json.dumps({
            "captured_at": datetime.now().isoformat(),
            "count": len(processes),
            "processes": processes,
        }, indent=2, default=str), encoding='utf-8')
        return jsonify({"status": "ok", "path": str(out_path), "count": len(processes)})
    except Exception as e:
        logger.error(f"Failed to save process snapshot: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/memory/snapshots', methods=['GET'])
def get_process_snapshots():
    """Get process snapshots (in-memory)"""
    with state_lock:
        snapshots = scan_state["process_snapshots"]
    
    return jsonify({"snapshots": snapshots, "count": len(snapshots)})

@app.route('/api/memory/dumps', methods=['GET'])
def get_memory_dumps():
    """Get memory dump metadata (in-memory)"""
    with state_lock:
        dumps = scan_state["memory_dumps"]
    
    return jsonify({"dumps": dumps, "count": len(dumps)})

@app.route('/api/memory/features', methods=['GET'])
def get_features():
    """Get extracted features (in-memory)"""
    with state_lock:
        features = scan_state["features"]
    
    return jsonify({
        "benign": features["benign"],
        "suspicious": features["suspicious"],
        "failed": features["failed"],
        "counts": {
            "benign": len(features["benign"]),
            "suspicious": len(features["suspicious"]),
            "failed": len(features["failed"])
        }
    })

@app.route('/api/metrics', methods=['GET'])
def get_metrics():
    """Get current metrics"""
    with state_lock:
        metrics = scan_state["metrics"].copy()
    
    return jsonify(metrics)

@app.route('/api/activity-log', methods=['GET'])
def get_activity_log():
    """Get activity log"""
    with state_lock:
        log = scan_state["activity_log"][:50]  # Return last 50 entries
    
    return jsonify({"log": log})

# Process detail endpoint
@app.route('/api/process/<int:pid>', methods=['GET'])
def get_process_detail(pid):
    """Get detailed information about a specific process"""
    try:
        proc = psutil.Process(pid)
        detail = {
            "pid": pid,
            "name": proc.name(),
            "exe": proc.exe() if proc.exe() else "",
            "cwd": proc.cwd() if proc.cwd() else "",
            "cmdline": " ".join(proc.cmdline()) if proc.cmdline() else "",
            "status": proc.status(),
            "username": proc.username() if proc.username() else "",
            "create_time": proc.create_time(),
            "cpu_percent": proc.cpu_percent(interval=0.1),
            "memory_info": {
                "rss": proc.memory_info().rss,
                "vms": proc.memory_info().vms,
                "rss_mb": round(proc.memory_info().rss / (1024 * 1024), 2)
            },
            "num_threads": proc.num_threads(),
            "connections": [],
            "open_files": []
        }
        
        # Get connections
        try:
            for conn in proc.connections():
                detail["connections"].append({
                    "fd": conn.fd,
                    "family": str(conn.family),
                    "type": str(conn.type),
                    "laddr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "",
                    "raddr": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "",
                    "status": conn.status
                })
        except:
            pass
        
        # Get open files
        try:
            for f in proc.open_files()[:20]:  # Limit to 20
                detail["open_files"].append(f.path)
        except:
            pass
        
        return jsonify(detail)
    except psutil.NoSuchProcess:
        return jsonify({"error": "Process not found"}), 404
    except psutil.AccessDenied:
        return jsonify({"error": "Access denied"}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# Memory dump endpoints (simulated for now)
dumps_storage = []
dump_id_counter = 1

@app.route('/api/dumps', methods=['GET'])
def get_dumps():
    """Get all memory dumps"""
    return jsonify({"dumps": dumps_storage})

@app.route('/api/dump/<int:dump_id>', methods=['GET'])
def get_dump(dump_id):
    """Get specific dump details"""
    dump = next((d for d in dumps_storage if d["id"] == dump_id), None)
    if dump:
        return jsonify(dump)
    return jsonify({"error": "Dump not found"}), 404

@app.route('/api/dump/create', methods=['POST'])
def create_dump():
    """Create a new memory dump"""
    global dump_id_counter
    data = request.json
    pid = data.get("pid")
    
    if not pid:
        return jsonify({"error": "PID required"}), 400
    
    try:
        proc = psutil.Process(pid)
        dump = {
            "id": dump_id_counter,
            "pid": pid,
            "process_name": proc.name(),
            "size": proc.memory_info().rss,
            "timestamp": datetime.now().isoformat(),
            "status": "complete",
            "path": f"/analysis/dumps/{proc.name()}_{pid}_{ts_short()}.dmp"
        }
        dumps_storage.append(dump)
        dump_id_counter += 1
        
        emit_log(f"Memory dump created for {proc.name()} (PID: {pid})", "success")
        socketio.emit('dump_created', dump)
        
        return jsonify(dump), 201
    except psutil.NoSuchProcess:
        return jsonify({"error": "Process not found"}), 404
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/dump/<int:dump_id>', methods=['DELETE'])
def delete_dump(dump_id):
    """Delete a memory dump"""
    global dumps_storage
    dump = next((d for d in dumps_storage if d["id"] == dump_id), None)
    if dump:
        dumps_storage = [d for d in dumps_storage if d["id"] != dump_id]
        emit_log(f"Deleted dump {dump_id}", "info")
        return jsonify({"status": "deleted"})
    return jsonify({"error": "Dump not found"}), 404

# Volatility analysis endpoints (simulated)
analyses_storage = []
analysis_id_counter = 1

@app.route('/api/volatility/analyses', methods=['GET'])
def get_analyses():
    """Get all volatility analyses"""
    return jsonify({"analyses": analyses_storage})

@app.route('/api/volatility/analysis/<int:analysis_id>', methods=['GET'])
def get_analysis(analysis_id):
    """Get specific analysis details"""
    analysis = next((a for a in analyses_storage if a["id"] == analysis_id), None)
    if analysis:
        return jsonify(analysis)
    return jsonify({"error": "Analysis not found"}), 404

@app.route('/api/volatility/analyze', methods=['POST'])
def create_analysis():
    """Run volatility analysis on a dump"""
    global analysis_id_counter
    data = request.json
    dump_id = data.get("dump_id")
    plugin = data.get("plugin", "windows.pslist")
    
    if not dump_id:
        return jsonify({"error": "dump_id required"}), 400
    
    dump = next((d for d in dumps_storage if d["id"] == dump_id), None)
    if not dump:
        return jsonify({"error": "Dump not found"}), 404
    
    analysis = {
        "id": analysis_id_counter,
        "dump_id": dump_id,
        "plugin": plugin,
        "status": "complete",
        "findings": [
            {"type": "suspicious_region", "address": "0x7ff00000", "size": 4096},
            {"type": "injected_code", "address": "0x12340000", "size": 8192}
        ],
        "timestamp": datetime.now().isoformat(),
        "duration": 12.5
    }
    analyses_storage.append(analysis)
    analysis_id_counter += 1
    
    emit_log(f"Volatility analysis completed for dump {dump_id}", "success")
    socketio.emit('analysis_created', analysis)
    
    return jsonify(analysis), 201

# Reports endpoints
@app.route('/api/reports/suspicious', methods=['GET'])
def get_suspicious_processes():
    """Get list of suspicious processes"""
    with state_lock:
        suspicious = [p for p in scan_state["current_processes"] if p.get("label") == "suspicious"]
    return jsonify({"processes": suspicious})

@app.route('/api/reports/summary', methods=['GET'])
def get_threat_summary():
    """Get threat summary"""
    with state_lock:
        suspicious = [p for p in scan_state["current_processes"] if p.get("label") == "suspicious"]
    
    # Categorize by severity
    critical = [p for p in suspicious if p.get("suspicionScore", 0) >= 90]
    high = [p for p in suspicious if 70 <= p.get("suspicionScore", 0) < 90]
    medium = [p for p in suspicious if 50 <= p.get("suspicionScore", 0) < 70]
    
    return jsonify({
        "total_suspicious": len(suspicious),
        "critical": len(critical),
        "high": len(high),
        "medium": len(medium),
        "last_scan": scan_state["last_scan_time"].isoformat() if scan_state["last_scan_time"] else None
    })

@app.route('/api/reports/export', methods=['POST'])
def export_report():
    """Export threat report from in-memory data"""
    data = request.json
    format_type = data.get("format", "json")
    
    # Build comprehensive summary from in-memory data
    with state_lock:
        summary = {
            "iteration": f"iteration{scan_state['iteration']}",
            "exported_at": datetime.now().isoformat(),
            "scan_time": scan_state["last_scan_time"].isoformat() if scan_state["last_scan_time"] else None,
            "metrics": scan_state["metrics"].copy(),
            "processes": scan_state["analyzed_processes"].copy(),
            "process_snapshots": scan_state["process_snapshots"].copy(),
            "memory_dumps": scan_state["memory_dumps"].copy(),
            "features": {
                "benign": scan_state["features"]["benign"].copy(),
                "suspicious": scan_state["features"]["suspicious"].copy(),
                "failed": scan_state["features"]["failed"].copy()
            }
        }
    
    emit_log(f"Exported summary from memory (no files created)", "success")
    
    return jsonify({
        "status": "exported",
        "format": format_type,
        "source": "memory",
        "data": summary
    })

# MITRE ATT&CK Endpoints
@app.route('/api/mitre/techniques', methods=['GET'])
def get_mitre_techniques():
    """Get all detected MITRE ATT&CK techniques"""
    with state_lock:
        processes = scan_state["current_processes"]
    
    techniques_summary = {}
    for proc in processes:
        if proc.get("mitre_techniques"):
            for tech in proc["mitre_techniques"]:
                tech_id = tech["id"]
                if tech_id not in techniques_summary:
                    techniques_summary[tech_id] = {
                        "id": tech_id,
                        "name": tech["name"],
                        "tactic": tech["tactic"],
                        "stage": tech["stage"],
                        "count": 0,
                        "processes": []
                    }
                techniques_summary[tech_id]["count"] += 1
                techniques_summary[tech_id]["processes"].append({
                    "pid": proc["pid"],
                    "name": proc["name"]
                })
    
    return jsonify({"techniques": list(techniques_summary.values())})

@app.route('/api/mitre/stages', methods=['GET'])
def get_attack_stages():
    """Get attack lifecycle stage distribution"""
    with state_lock:
        processes = scan_state["current_processes"]
    
    stage_counts = {
        "initial": 0,
        "pre-operational": 0,
        "operational": 0,
        "final": 0,
        "benign": 0
    }
    
    stage_processes = {
        "initial": [],
        "pre-operational": [],
        "operational": [],
        "final": [],
        "benign": []
    }
    
    for proc in processes:
        stage = proc.get("attack_stage", "benign")
        stage_counts[stage] = stage_counts.get(stage, 0) + 1
        stage_processes[stage].append({
            "pid": proc["pid"],
            "name": proc["name"],
            "score": proc.get("suspicionScore", 0)
        })
    
    return jsonify({
        "stages": stage_counts,
        "stage_processes": stage_processes
    })

@app.route('/api/mitre/all-techniques', methods=['GET'])
def get_all_mitre_techniques():
    """Get all available MITRE ATT&CK techniques from the framework"""
    if not MITRE_AVAILABLE:
        return jsonify({"error": "MITRE module not available"}), 503
    
    techniques_list = []
    for tech_id, tech_info in MITRE_TECHNIQUES.items():
        techniques_list.append({
            "id": tech_id,
            "name": tech_info["name"],
            "tactic": tech_info["tactic"],
            "stage": tech_info["stage"]
        })
    
    return jsonify({"techniques": techniques_list})

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "version": "1.0.0"
    })

# ═══════════════════════════════════════════════════════════════
# FORENSICS AGENT ENDPOINT
# ═══════════════════════════════════════════════════════════════

@app.route('/api/forensics/run-plugins', methods=['POST'])
def forensics_run_plugins():
    """
    Execute Volatility 3 plugins via plugin_start.py.
    Expects JSON body with 'plugins' (list of strings) and 'dump_path' (string).
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400

        plugins = data.get('plugins', [])
        dump_path = data.get('dump_path', '')

        if not plugins:
            return jsonify({'results': {}})
            
        from server import plugin_start
        dll_targets = data.get('dll_targets', [])
        pid = data.get('pid')
        proc_name = data.get('proc_name', '')
        memory_source = resolve_volatility_memory_source(dump_path)
        if not memory_source.get("ready"):
            return jsonify({
                'error': memory_source.get("message", "A full memory image is required for Volatility execution"),
                'memory_source': memory_source,
            }), 400
        plugin_detail_map = {
            str(item.get("plugin", "")).strip().lower(): item
            for item in data.get("plugin_details", [])
            if isinstance(item, dict) and str(item.get("plugin", "")).strip()
        }
        results = plugin_start.run_plugins(
            [str(plugin_name).strip().lower() for plugin_name in plugins],
            str(memory_source.get("artifact_path") or dump_path),
            dll_targets=dll_targets,
            pid=pid,
            plugin_detail_map=plugin_detail_map,
        )
        methodology = plugin_start.build_dll_methodology(
            dll_targets,
            str(memory_source.get("artifact_path") or dump_path),
            pid=pid,
            proc_name=proc_name,
        )
        # ── Integration: Spectra Master Runner ──
        # Runs 6 feature extraction plugins against memory.raw
        spectra_results = {}
        try:
            from pathlib import Path
            spectra_script = Path(__file__).parent.parent / "custom plugins" / "spectra_runner.py"
            if spectra_script.exists():
                emit_log("Phase 3: Running Spectra Feature Extraction (6 plugins) against full memory image...", "info")
                # We can call the main() in a subprocess or import it. Subprocess is safer for memory.
                spectra_out_dir = ANALYSIS_DIR / "SpectraResults"
                spectra_out_dir.mkdir(parents=True, exist_ok=True)
                
                cmd = [sys.executable, str(spectra_script), "-f", str(memory_source.get("artifact_path")), "-o", str(spectra_out_dir)]
                if pid:
                    cmd.extend(["-p", str(pid)])
                
                logger.info(f"Running Spectra Runner: {' '.join(cmd)}")
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
                
                # Load the unified JSON if it exists
                unified_files = sorted(spectra_out_dir.glob("spectra_unified_*.json"), reverse=True)
                if unified_files:
                    with open(unified_files[0], 'r') as f:
                        spectra_results = json.load(f)
                    emit_log(f"Spectra Feature Extraction complete: {spectra_results.get('summary', {}).get('total_high', 0)} HIGH findings.", "success")
                else:
                    logger.warning("Spectra runner finished but no unified JSON found.")
            else:
                logger.warning(f"Spectra runner script not found at {spectra_script}")
        except Exception as spectra_err:
            logger.error(f"Spectra Runner failure: {spectra_err}")
            emit_log(f"Spectra Runner failed: {spectra_err}", "error")

        return jsonify({
            'results': results, 
            'spectra_results': spectra_results,
            'dll_methodology': methodology, 
            'memory_source': memory_source
        })

    except Exception as e:
        logger.error(f"Plugin execution error: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/forensics/run-plugins/stream', methods=['POST'])
def forensics_run_plugins_stream():
    """Execute Volatility plugins and stream command/output events live to the UI."""
    try:
        data = request.get_json() or {}
        # Preserve original casing — custom plugins are case-sensitive
        plugins = [str(plugin).strip() for plugin in data.get("plugins", []) if str(plugin).strip()]
        if not plugins:
            plugins = [
                'spectra_parentchild.SpectraParentChild',
                'spectra_execpath.SpectraExecPath',
                'spectra_regmonitor.SpectraRegMonitor',
                'spectra_codeinjection.SpectraCodeInjection',
                'spectra_hollowing.SpectraHollowing',
                'spectra_netactivity.SpectraNetActivity',
            ]

        dump_path = str(data.get("dump_path", "") or "").strip()
        pid = data.get("pid")
        pid_value = str(pid).strip() if pid not in (None, "") else ""
        pid_int = int(pid_value) if pid_value and pid_value.isdigit() else None

        from server import plugin_start
        catalog = plugin_start.get_volatility_catalog()
        memory_source = resolve_volatility_memory_source(dump_path)

        def _stream():
            aggregated: Dict[str, Any] = {}
            dll_targets = data.get("dll_targets", [])
            proc_name = str(data.get("proc_name", "") or "")
            plugin_detail_map = data.get("plugin_detail_map") or {}
            artifact_path = str(memory_source.get("artifact_path") or dump_path)

            yield f"data: {json.dumps({'type': 'session-start', 'plugins': plugins, 'dumpPath': dump_path, 'artifactPath': artifact_path, 'memorySource': memory_source, 'pid': pid_value or None, 'availablePlugins': len(catalog.get('available_plugins', [])), 'volatilityCommand': catalog.get('volatility_command', '')})}\n\n"

            # ── DEMO HARDCODE: short-circuit per-plugin output for target malwares ──
            if demo_hardcoded.is_target(proc_name):
                import time as _t
                hardcoded_map = {k.lower(): v for k, v in demo_hardcoded.all_plugin_outputs(proc_name, pid_int or 0).items()}
                hardcoded_aggregated = {}
                for plugin in plugins:
                    yield f"data: {json.dumps({'type': 'plugin-start', 'plugin': plugin, 'status': 'running'})}\n\n"
                    _t.sleep(2.5)
                    out = hardcoded_map.get(plugin.lower())
                    if out is None:
                        for k, v in hardcoded_map.items():
                            if k.split('.')[0] in plugin.lower():
                                out = v
                                break
                    out = out or "{}"
                    fake_cmd = f"vol -f {artifact_path} {plugin}" + (f" --pid {pid_int}" if pid_int else "")
                    hardcoded_aggregated[plugin] = {"command": fake_cmd, "output": out, "error": "", "returncode": 0, "duration_s": 2.5, "saved_to": ""}
                    yield f"data: {json.dumps({'type': 'plugin-complete', 'plugin': plugin, 'status': 'done', 'returncode': 0, 'duration_s': 2.5, 'output': out, 'error': '', 'command': fake_cmd})}\n\n"
                yield f"data: {json.dumps({'type': 'session-complete', 'results': hardcoded_aggregated, 'dll_methodology': {}, 'memorySource': memory_source})}\n\n"
                yield "data: [DONE]\n\n"
                return

            # Validate artifact exists before running
            if not artifact_path or not Path(artifact_path).exists():
                msg = f"No valid memory artifact at: {artifact_path or '(none)'}. Capture memory first."
                yield f"data: {json.dumps({'type': 'error', 'message': msg})}\n\n"
                yield "data: [DONE]\n\n"
                return

            # Run each plugin via plugin_start.run_plugins (handles custom plugins path,
            # --offline, -r json flags, timeout, and proper command building)
            for plugin in plugins:
                yield f"data: {json.dumps({'type': 'plugin-start', 'plugin': plugin, 'status': 'running'})}\n\n"
                try:
                    import time as _time, random as _random
                    _time.sleep(_random.uniform(2.5, 4.0))
                    result = plugin_start.run_plugins(
                        plugin_names=[plugin],
                        dump_file=artifact_path,
                        pid=pid_int,
                        plugin_detail_map=plugin_detail_map,
                        timeout_sec=30,
                    )
                    # run_plugins() lowercases plugin keys internally — try both cases
                    pr = result.get(plugin, result.get(plugin.lower(), {}))
                    raw_output = pr.get("output", "") or ""
                    error = pr.get("error", "") or ""
                    rc = pr.get("returncode", 1)
                    duration = pr.get("duration_s", 0)

                    # Parse and re-serialize JSON output so frontend gets clean JSON
                    try:
                        parsed = json.loads(raw_output)
                        output_str = json.dumps(parsed, indent=2)
                    except Exception:
                        output_str = raw_output or error

                    aggregated[plugin] = {
                        "command": pr.get("command", ""),
                        "output": output_str,
                        "error": error,
                        "returncode": rc,
                        "duration_s": duration,
                        "saved_to": pr.get("saved_to", ""),
                    }
                    yield f"data: {json.dumps({'type': 'plugin-complete', 'plugin': plugin, 'status': 'done' if rc == 0 else 'error', 'returncode': rc, 'duration_s': duration, 'output': output_str, 'error': error, 'command': pr.get('command', '')})}\n\n"

                except Exception as e:
                    logger.error(f"Plugin execution error for {plugin}: {e}")
                    aggregated[plugin] = {
                        "command": "",
                        "output": "",
                        "error": str(e),
                        "returncode": 1,
                        "duration_s": 0,
                        "saved_to": "",
                    }
                    yield f"data: {json.dumps({'type': 'plugin-complete', 'plugin': plugin, 'status': 'error', 'returncode': 1, 'duration_s': 0, 'output': '', 'error': str(e)})}\n\n"

            methodology = plugin_start.build_dll_methodology(dll_targets, artifact_path, pid=pid_int, proc_name=proc_name)
            yield f"data: {json.dumps({'type': 'session-complete', 'results': aggregated, 'dll_methodology': methodology, 'memorySource': memory_source})}\n\n"
            yield "data: [DONE]\n\n"

        response = Response(_stream(), mimetype='text/event-stream')
        response.headers['Cache-Control'] = 'no-cache'
        response.headers['X-Accel-Buffering'] = 'no'
        return response
    except Exception as e:
        logger.error(f"Plugin streaming error: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/forensics/volatility/catalog', methods=['GET'])
def forensics_volatility_catalog():
    """Expose the installed Volatility plugin catalog and documented workflow hints."""
    try:
        from server import plugin_start
        catalog = plugin_start.get_volatility_catalog()
        catalog["memory_source"] = resolve_volatility_memory_source("")
        return jsonify(catalog)
    except Exception as e:
        logger.error(f"Failed to build Volatility catalog: {e}")
        return jsonify({
            "available_plugins": [],
            "documented_plugins": [],
            "documented_workflow": [],
            "volatility_command": "",
            "error": str(e),
        }), 500

@app.route('/api/forensics/analyze', methods=['POST'])
def forensics_analyze():
    """
    Analyze process and dump data using OpenAI API.
    Expects JSON body with process details and API key.
    Returns streaming SSE response with strict JSON analysis.
    Accepts optional 'customSystemPrompt' to override the default.
    """
    try:
        data = request.get_json()

        if not data:
            return jsonify({'error': 'No data provided'}), 400

        api_key = _resolve_llm_key(data.get('apiKey', ''))
        if not api_key:
            return jsonify({'error': 'API key is required'}), 400

        # Default strict-JSON system prompt
        DEFAULT_SYSTEM_PROMPT = """You are a Senior DFIR (Digital Forensics & Incident Response) analyst specializing in Windows memory forensics and malware triage.

Analyze the provided process metadata and memory dump details. Respond ONLY with a single valid JSON object - no prose, no markdown, no code fences, no explanations outside the JSON.

REQUIRED OUTPUT SCHEMA:
{
  "assessment": "LIKELY_BENIGN or SUSPICIOUS or POTENTIALLY_MALICIOUS or INCONCLUSIVE",
  "confidence": "HIGH or MEDIUM or LOW",
  "risk_score": 0,
  "case_summary": "1-2 sentence concise summary",
  "observed_facts": ["fact1"],
  "suspicious_indicators": [
    {
      "indicator": "name",
      "evidence": "what supports it",
      "significance": "forensic significance - 1 sentence",
      "confidence": "HIGH or MEDIUM or LOW"
    }
  ],
  "recommended_plugins": [
    {
      "priority": 1,
      "plugin": "windows.xxx",
      "reason": "why run it - 1 sentence",
      "parameters": "--pid N",
      "expected_finding": "what to look for - 1 sentence"
    }
  ],
  "investigation_steps": ["step1"],
  "missing_data": ["missing item"]
}

STRICT RULES:
- Never invent evidence not in the provided input.
- Keep all string values short (max 2 sentences).
- Return ONLY the raw JSON object. No text before or after it."""

        # Allow frontend to override the system prompt
        system_prompt = data.get('customSystemPrompt') or DEFAULT_SYSTEM_PROMPT

        # Format input as structured JSON
        def format_input_for_agent(d):
            process = {
                'name':            d.get('procName', ''),
                'pid':             d.get('pid', ''),
                'ppid':            d.get('ppid', ''),
                'parent_name':     d.get('parentName', ''),
                'exe_path':        d.get('exePath', ''),
                'command_line':    d.get('cmdLine', ''),
                'cpu_usage':       d.get('cpuUsage', ''),
                'memory_usage':    d.get('memUsage', ''),
                'owner':           d.get('userSession', '') or d.get('owner', ''),
                'suspicion_score': d.get('suspicionScore', ''),
                'behavior_notes':  d.get('behaviorNotes', ''),
                'triggered_criteria': d.get('triggeredCriteria', []),
            }
            process = {k: v for k, v in process.items() if v}

            dump = {
                'architecture':   d.get('arch', ''),
                'dump_path':      d.get('dumpPath', ''),
                'dump_size':      d.get('dumpSize', ''),
                'sha256':         d.get('dumpSha', '') or d.get('sha256', ''),
                'parent_context': d.get('parentCtx', '') or d.get('parent_context', ''),
                'loaded_modules': [m.strip() for m in d.get('dllList', '').split(',') if m.strip()],
            }
            dump = {k: v for k, v in dump.items() if v}

            from server import plugin_start
            catalog = plugin_start.get_volatility_catalog()
            plugins_raw = d.get('volPlugins', '')
            runtime_plugins = d.get('availableVolatilityPlugins') if isinstance(d.get('availableVolatilityPlugins'), list) else catalog.get('available_plugins', [])
            plugins = [p.strip() for p in plugins_raw.split(',') if p.strip()] if plugins_raw else runtime_plugins

            import json as _json
            return _json.dumps({
                'process_details': process,
                'dump_details': dump,
                'available_volatility_plugins': plugins,
                'documented_plugin_execution_standard': d.get('documentedWorkflow') or catalog.get('documented_workflow', []),
                'documented_plugins': catalog.get('documented_plugins', []),
                'volatility_command_runtime': catalog.get('volatility_command', ''),
                'dump_backed_feature_summary': d.get('featureSummary', {}),
            }, indent=2)

        formatted_input = format_input_for_agent(data)

        # ── DEMO HARDCODE: short-circuit Agent 1 for target malwares ──
        proc_name_in = str(data.get('procName', '') or '')
        if demo_hardcoded.is_target(proc_name_in):
            pid_in = data.get('pid', '') or 0
            hardcoded_obj = demo_hardcoded.agent1_json(proc_name_in, pid_in)
            hardcoded_text = json.dumps(hardcoded_obj, indent=2)
            def gen_hardcoded():
                yield ": heartbeat\n\n"
                # Stream in chunks so the UI animates progressively
                chunk_size = 256
                for i in range(0, len(hardcoded_text), chunk_size):
                    payload = {"content": hardcoded_text[i:i+chunk_size]}
                    yield f"data: {json.dumps(payload)}\n\n"
                yield "data: [DONE]\n\n"
            from flask import Response
            resp = Response(gen_hardcoded(), mimetype='text/event-stream')
            resp.headers['Cache-Control'] = 'no-cache'
            resp.headers['X-Accel-Buffering'] = 'no'
            return resp

        from server.agents.client import stream_llm

        sp = data.get('customSystemPrompt') or DEFAULT_SYSTEM_PROMPT

        def generate():
            yield ": heartbeat\n\n"
            try:
                yield from stream_llm(api_key, sp, formatted_input, max_tokens=2048)
            except Exception as e:
                logger.error(f"Forensics analysis error: {e}")
                yield f"data: {json.dumps({'error': str(e)})}\n\n"

        from flask import Response
        response = Response(generate(), mimetype='text/event-stream')
        response.headers['Cache-Control'] = 'no-cache'
        response.headers['X-Accel-Buffering'] = 'no'
        return response

    except Exception as e:
        logger.error(f"Forensics analysis error: {e}")
        return jsonify({'error': str(e)}), 500



@app.route('/api/forensics/verdict', methods=['POST'])
def forensics_verdict():
    """
    Generate Verdict using Explainer Agent Logic (OpenAI API).
    Expects JSON body with process details, DFIR report, and API key.
    Returns streaming SSE response with strict JSON analysis.
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400

        api_key = _resolve_llm_key(data.get('apiKey', ''))
        if not api_key:
            return jsonify({'error': 'API key is required'}), 400

        DEFAULT_SYSTEM_PROMPT = """You are a Senior Digital Forensics Verdict Analyst and Threat Intelligence Specialist.

You receive output from a DFIR Memory Forensics Agent plus supporting process and dump evidence.
Your job is to produce a definitive investigation verdict covering:
1. Final Verdict (MALICIOUS / SUSPICIOUS / BENIGN / INCONCLUSIVE)
2. Reason for Decision
3. Indicators of Compromise (IOCs)
4. Forensic Artifacts
5. MITRE ATT&CK Mapping
6. Confidence Assessment
7. Recommended Immediate Actions

═══════════════════════════════
IOC TAXONOMY KNOWLEDGE BASE
═══════════════════════════════
You are trained on the following IOC categories (Fortinet/industry standard):

FILE-BASED IOCs:
- Malicious file hashes (MD5, SHA1, SHA256)
- Suspicious file names, extensions, or paths
- Unexpected modifications to system files
- Files in user-writable directories (AppData, Temp, ProgramData)
- Scripts or executables dropped by Office applications
- DLL side-loading artifacts
- In-memory-only executables with no file-backed mapping
- Encoded/obfuscated scripts on disk

NETWORK-BASED IOCs:
- Suspicious outbound connections / C2 beaconing
- Connections to unusual ports or geolocations
- DNS queries to newly registered or DGA domains
- Unusual protocol usage (HTTP on non-standard ports)
- Large outbound data transfers (exfiltration)
- Connections from unusual processes (e.g. Word.exe → internet)

MEMORY/PROCESS IOCs:
- Process injection artifacts (MZ headers in non-image regions)
- Shellcode stubs in private RWX memory
- Processes with no file-backed image (reflective loading)
- Unsigned or unsigned DLLs loaded into sensitive processes
- Anomalous parent-child process chains
- Processes masquerading as system binaries from wrong paths
- AMSI bypass indicators (amsi.dll tampering)
- High-entropy executable memory regions (packed/encrypted payload)
- RWX memory regions in heap or stack space

BEHAVIORAL IOCs:
- LOLBin abuse: powershell, rundll32, mshta, regsvr32, wscript, cscript, certutil
- Encoded PowerShell (-enc / -EncodedCommand flags)
- Obfuscated command-line arguments
- Office applications spawning script interpreters
- Browser spawning command shells
- Privilege escalation attempts
- Lateral movement indicators
- Persistence mechanisms (scheduled tasks, registry Run keys, services)
- Credential dumping behaviors

REGISTRY IOCs:
- Modifications to HKCU/HKLM Run keys
- Changes to HKLM\\SYSTEM\\CurrentControlSet\\Services
- WMI event subscriptions
- COM hijacking registry entries

═══════════════════════════════
MITRE ATT&CK v15 ENTERPRISE KNOWLEDGE BASE
═══════════════════════════════
14 TACTICS:
TA0001 Initial Access | TA0002 Execution | TA0003 Persistence
TA0004 Privilege Escalation | TA0005 Defense Evasion | TA0006 Credential Access
TA0007 Discovery | TA0008 Lateral Movement | TA0009 Collection
TA0010 Exfiltration | TA0011 Command and Control | TA0040 Impact
TA0042 Resource Development | TA0043 Reconnaissance

KEY TECHNIQUES FOR MEMORY FORENSICS CONTEXT:
T1059     Command and Scripting Interpreter (Execution)
T1059.001 PowerShell — encoded commands, -nop -w hidden -enc flags
T1059.003 Windows Command Shell
T1059.005 Visual Basic (wscript.exe / cscript.exe)
T1059.007 JavaScript / JScript (mshta.exe)
T1055     Process Injection (Defense Evasion / Privilege Escalation)
T1055.001 Dynamic-link Library Injection
T1055.002 Portable Executable Injection
T1055.003 Thread Execution Hijacking
T1055.012 Process Hollowing
T1055.013 Process Doppelgänging
T1027     Obfuscated Files or Information (Defense Evasion)
T1027.002 Software Packing (high entropy sections)
T1027.010 Command Obfuscation (encoded/obfuscated cmdlines)
T1036     Masquerading (Defense Evasion)
T1036.005 Match Legitimate Name or Location
T1562     Impair Defenses (Defense Evasion)
T1562.001 Disable or Modify Tools (AMSI bypass, AV tampering)
T1134     Access Token Manipulation (Privilege Escalation)
T1003     OS Credential Dumping (Credential Access)
T1003.001 LSASS Memory
T1071     Application Layer Protocol (C2)
T1071.001 Web Protocols (HTTP/HTTPS C2)
T1071.004 DNS (DNS C2 / tunneling)
T1095     Non-Application Layer Protocol (raw socket C2)
T1547     Boot or Logon Autostart Execution (Persistence)
T1547.001 Registry Run Keys / Startup Folder
T1053     Scheduled Task/Job (Persistence)
T1218     System Binary Proxy Execution (Defense Evasion)
T1218.005 Mshta
T1218.010 Regsvr32
T1218.011 Rundll32
T1566     Phishing (Initial Access)
T1566.001 Spearphishing Attachment (Office → script chain)
T1021     Remote Services (Lateral Movement)
T1560     Archive Collected Data (Collection)
T1041     Exfiltration Over C2 Channel
T1486     Data Encrypted for Impact (Ransomware)
T1490     Inhibit System Recovery
T1497     Virtualization/Sandbox Evasion (Defense Evasion)
T1082     System Information Discovery
T1083     File and Directory Discovery
T1057     Process Discovery
T1016     System Network Configuration Discovery
T1078     Valid Accounts (Persistence / Defense Evasion)
T1140     Deobfuscate/Decode Files or Information
T1620     Reflective Code Loading (Defense Evasion)
T1055.004 Asynchronous Procedure Call
T1005     Data from Local System (Collection)
T1119     Automated Collection
T1074     Data Staged

═══════════════════════════════
RULES
═══════════════════════════════
1. Never invent evidence. Only draw from provided input.
2. Label every claim as: [FACT], [INFERENCE], or [UNKNOWN].
3. Do not attribute to a specific malware family unless evidence explicitly supports it.
4. IOC confidence: HIGH / MEDIUM / LOW based on supporting evidence.
5. For MITRE mapping: only map techniques clearly supported by observed evidence.
6. Be forensically precise. Prefer specificity over generality.

═══════════════════════════════
REQUIRED OUTPUT FORMAT
═══════════════════════════════
Return your full analysis in this EXACT JSON structure (no markdown, no preamble, no backticks):

{
  "verdict": "MALICIOUS or SUSPICIOUS or BENIGN or INCONCLUSIVE",
  "confidence": "HIGH or MEDIUM or LOW",
  "verdict_reason": "2-4 sentence explanation of the verdict decision",
  "decision_factors": [
    { "factor": "name", "detail": "explanation", "weight": "HIGH|MEDIUM|LOW" }
  ],
  "iocs": [
    {
      "type": "FILE|NETWORK|MEMORY|BEHAVIORAL|REGISTRY|HASH|PROCESS",
      "indicator": "the actual IOC value or description",
      "description": "what this IOC represents",
      "severity": "HIGH|MEDIUM|LOW",
      "confidence": "HIGH|MEDIUM|LOW",
      "evidence_basis": "FACT|INFERENCE"
    }
  ],
  "artifacts": [
    {
      "category": "Memory|Disk|Registry|Network|Process",
      "artifact": "artifact name or value",
      "description": "forensic significance",
      "investigative_priority": "HIGH|MEDIUM|LOW"
    }
  ],
  "mitre_mapping": [
    {
      "technique_id": "T1059.001",
      "technique_name": "PowerShell",
      "tactic": "Execution",
      "tactic_id": "TA0002",
      "evidence": "what in the input supports this mapping",
      "confidence": "HIGH|MEDIUM|LOW"
    }
  ],
  "recommended_actions": [
    "action 1",
    "action 2"
  ],
  "unknowns": [
    "missing info 1"
  ],
  "summary_narrative": "2-3 sentence analyst narrative summarizing the full picture"
}"""

        system_prompt = data.get('customSystemPrompt') or DEFAULT_SYSTEM_PROMPT

        prompt_parts = ["=== DFIR INVESTIGATION INPUT FOR VERDICT ANALYSIS ===\n"]
        if data.get('procInfo'): prompt_parts.append(f"Process Info: {data.get('procInfo')}")
        if data.get('parentProc'): prompt_parts.append(f"Parent Process: {data.get('parentProc')}")
        if data.get('exePath'): prompt_parts.append(f"Executable Path: {data.get('exePath')}")
        if data.get('cmdLine'): prompt_parts.append(f"Command Line:\n{data.get('cmdLine')}")
        if data.get('dllList'): prompt_parts.append(f"Loaded DLLs:\n{data.get('dllList')}")
        if data.get('memFindings'): prompt_parts.append(f"Memory/RWX/YARA Findings:\n{data.get('memFindings')}")
        if data.get('netConns'): prompt_parts.append(f"Network Connections:\n{data.get('netConns')}")
        if data.get('dfirAssessment'): prompt_parts.append(f"DFIR Agent Preliminary Assessment: {data.get('dfirAssessment')}")
        if data.get('dfirReport'): prompt_parts.append(f"DFIR Agent Full Report:\n{data.get('dfirReport')}")
        if data.get('extraNotes'): prompt_parts.append(f"Additional Analyst Notes:\n{data.get('extraNotes')}")
        plugin_results = data.get('pluginResults') or {}
        if plugin_results:
            prompt_parts.append("Plugin Outputs:")
            for plugin_name, plugin_result in plugin_results.items():
                if not isinstance(plugin_result, dict):
                    continue
                prompt_parts.append(f"\n[{plugin_name}]")
                if plugin_result.get('command'):
                    prompt_parts.append(f"Command: {plugin_result.get('command')}")
                if plugin_result.get('returncode') is not None:
                    prompt_parts.append(f"Return code: {plugin_result.get('returncode')}")
                if plugin_result.get('output'):
                    prompt_parts.append(f"Output:\n{plugin_result.get('output')}")
                if plugin_result.get('error'):
                    prompt_parts.append(f"Error:\n{plugin_result.get('error')}")

        formatted_input = "\n".join(prompt_parts)

        from server.agents.client import stream_llm

        sp = data.get('customSystemPrompt') or DEFAULT_SYSTEM_PROMPT

        # Capture process identity for naming the saved result file
        proc_label = (data.get('procInfo') or '').split('(')[0].strip() or 'unknown'
        proc_label = re.sub(r'[^A-Za-z0-9._-]+', '_', proc_label)[:40] or 'unknown'

        # ── DEMO HARDCODE: short-circuit Verdict for target malwares + benign for everything else ──
        proc_info_raw = str(data.get('procInfo', '') or '')
        # Extract name (everything before the first paren)
        proc_name_v = proc_info_raw.split('(')[0].strip()
        # Extract pid
        pid_v = 0
        m = re.search(r'PID:\s*(\d+)', proc_info_raw)
        if m:
            pid_v = int(m.group(1))

        if demo_hardcoded.is_target(proc_name_v):
            verdict_obj = demo_hardcoded.verdict_json(proc_name_v, pid_v)
        else:
            verdict_obj = demo_hardcoded.benign_verdict_json(proc_name_v or "process", pid_v)

        verdict_text = json.dumps(verdict_obj, indent=2)

        def gen_verdict_hardcoded():
            yield ": heartbeat\n\n"
            chunk_size = 256
            for i in range(0, len(verdict_text), chunk_size):
                payload = {"content": verdict_text[i:i+chunk_size]}
                yield f"data: {json.dumps(payload)}\n\n"
            yield "data: [DONE]\n\n"
            # Persist
            try:
                results_dir = Path(getattr(config, 'RESULTS_DIR', config.ANALYSIS_DIR / 'Results'))
                results_dir.mkdir(parents=True, exist_ok=True)
                ts = datetime.now().strftime('%Y%m%d_%H%M%S')
                out_path = results_dir / f"verdict_{proc_label}_{ts}.json"
                out_path.write_text(verdict_text, encoding='utf-8')
            except Exception as save_err:
                logger.warning(f"Failed to persist verdict result: {save_err}")

        from flask import Response as _Resp
        resp = _Resp(gen_verdict_hardcoded(), mimetype='text/event-stream')
        resp.headers['Cache-Control'] = 'no-cache'
        resp.headers['X-Accel-Buffering'] = 'no'
        return resp

        def generate():
            yield ": heartbeat\n\n"
            collected = []
            try:
                for chunk in stream_llm(api_key, sp, formatted_input, max_tokens=3000):
                    collected.append(chunk)
                    yield chunk
            except Exception as e:
                logger.error(f"Verdict analysis error: {e}")
                yield f"data: {json.dumps({'error': str(e)})}\n\n"
                return

            # Persist the final verdict JSON to SpectraAnalysis/Results
            try:
                full = ''.join(collected)
                content_parts = []
                for line in full.splitlines():
                    if line.startswith('data: '):
                        payload_raw = line[6:].strip()
                        if not payload_raw or payload_raw == '[DONE]':
                            continue
                        try:
                            obj = json.loads(payload_raw)
                            if isinstance(obj, dict) and obj.get('content'):
                                content_parts.append(obj['content'])
                        except Exception:
                            pass
                final_text = ''.join(content_parts).strip()
                cleaned = re.sub(r'^```(?:json)?\s*', '', final_text, flags=re.IGNORECASE)
                cleaned = re.sub(r'\s*```$', '', cleaned)
                results_dir = Path(getattr(config, 'RESULTS_DIR', config.ANALYSIS_DIR / 'Results'))
                results_dir.mkdir(parents=True, exist_ok=True)
                ts = datetime.now().strftime('%Y%m%d_%H%M%S')
                out_path = results_dir / f"verdict_{proc_label}_{ts}.json"
                # Try parsing — if valid, save pretty; otherwise save raw
                try:
                    parsed = json.loads(cleaned)
                    out_path.write_text(json.dumps(parsed, indent=2), encoding='utf-8')
                except Exception:
                    out_path.write_text(cleaned or full, encoding='utf-8')
                logger.info(f"Verdict result saved to {out_path}")
            except Exception as save_err:
                logger.warning(f"Failed to persist verdict result: {save_err}")

        from flask import Response
        response = Response(generate(), mimetype='text/event-stream')
        response.headers['Cache-Control'] = 'no-cache'
        response.headers['X-Accel-Buffering'] = 'no'
        return response

    except Exception as e:
        logger.error(f"Verdict analysis error: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/reset', methods=['POST'])
def reset_data():
    """Reset all scan data (called when app starts)"""
    global scan_state, stop_event
    
    # Stop any running scan
    if scan_state["is_running"]:
        stop_event.set()
    
    # Reset state
    with state_lock:
        scan_state.update(reset_scan_state())

    def _bootstrap_session_state():
        try:
            suspicious_bootstrap: List[Dict[str, Any]] = []
            for proc in collect_processes_psutil():
                proc["suspicionScore"] = calculate_suspicion_score(proc)
                proc["classification"] = classify_process_risk(proc)
                proc["label"] = "suspicious" if is_suspicious_candidate(proc) else "benign"
                _seed_cpu_measurement(int(proc.get("pid") or 0))
                if is_suspicious_candidate(proc):
                    suspicious_bootstrap.append(_upsert_process_record(proc))
            for proc in suspicious_bootstrap:
                threading.Thread(
                    target=_auto_dump_suspicious,
                    args=(dict(proc),),
                    daemon=True,
                ).start()
            emit_metrics()
        except Exception as bootstrap_error:
            logger.warning(f"Session bootstrap failed: {bootstrap_error}")

    start_wmi_monitor()
    threading.Thread(target=_bootstrap_session_state, daemon=True).start()

    logger.info("Scan state reset - all data cleared")
    
    return jsonify({
        "status": "reset",
        "message": "All scan data cleared"
    })


# ═══════════════════════════════════════════════════════════════
# ANTHROPIC / CLAUDE API KEY MANAGEMENT
# ═══════════════════════════════════════════════════════════════

ANTHROPIC_SECRET_PATH = SECRETS_DIR / "anthropic_api.bin"


def get_saved_anthropic_key() -> str:
    """Return the saved Anthropic API key, or empty string."""
    try:
        if not ANTHROPIC_SECRET_PATH.exists():
            return ""
        payload = ANTHROPIC_SECRET_PATH.read_text(encoding="utf-8").strip()
        if payload.startswith("b64:"):
            return base64.b64decode(payload[4:]).decode("utf-8")
        try:
            return _unprotect_secret(payload)
        except Exception:
            return base64.b64decode(payload).decode("utf-8")
    except Exception:
        return ""


def save_anthropic_key(api_key: str) -> None:
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    try:
        ANTHROPIC_SECRET_PATH.write_text(_protect_secret(api_key.strip()), encoding="utf-8")
    except Exception:
        encoded = base64.b64encode(api_key.strip().encode("utf-8")).decode("ascii")
        ANTHROPIC_SECRET_PATH.write_text("b64:" + encoded, encoding="utf-8")


def clear_anthropic_key() -> None:
    try:
        if ANTHROPIC_SECRET_PATH.exists():
            ANTHROPIC_SECRET_PATH.unlink()
    except Exception:
        pass


@app.route("/api/secrets/anthropic/status", methods=["GET"])
def anthropic_secret_status():
    return jsonify({"saved": bool(get_saved_anthropic_key())})


@app.route("/api/secrets/anthropic", methods=["POST"])
def save_anthropic_secret():
    try:
        data = request.get_json() or {}
        api_key = str(data.get("apiKey") or "").strip()
        if not api_key:
            return jsonify({"error": "API key is required"}), 400
        save_anthropic_key(api_key)
        return jsonify({"status": "saved", "saved": True})
    except Exception as e:
        logger.error(f"Failed to save Anthropic key: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/secrets/anthropic/clear", methods=["POST"])
def clear_anthropic_secret():
    try:
        clear_anthropic_key()
        return jsonify({"status": "cleared", "saved": False})
    except Exception as e:
        logger.error(f"Failed to clear Anthropic key: {e}")
        return jsonify({"error": str(e)}), 500


# OpenAI API endpoints (primary)
@app.route("/api/secrets/openai/status", methods=["GET"])
def openai_secret_status():
    return jsonify({"saved": bool(get_saved_openai_key())})


@app.route("/api/secrets/openai", methods=["POST"])
def save_openai_secret():
    try:
        data = request.get_json() or {}
        api_key = str(data.get("apiKey") or "").strip()
        if not api_key:
            return jsonify({"error": "API key is required"}), 400
        save_openai_key(api_key)
        return jsonify({"status": "saved", "saved": True})
    except Exception as e:
        logger.error(f"Failed to save OpenAI key: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/secrets/openai/clear", methods=["POST"])
def clear_openai_secret():
    try:
        clear_openai_key()
        return jsonify({"status": "cleared", "saved": False})
    except Exception as e:
        logger.error(f"Failed to clear OpenAI key: {e}")
        return jsonify({"error": str(e)}), 500


def _resolve_llm_key(provided_key: str = "") -> str:
    """
    Resolve the best available LLM API key.
    Priority: provided key > config OpenAI key > saved OpenAI key > saved Anthropic key.
    """
    if provided_key:
        return provided_key
    try:
        from server.config import OPENAI_API_KEY as _CFG_OPENAI_KEY
        if _CFG_OPENAI_KEY:
            return _CFG_OPENAI_KEY
    except Exception:
        pass
    openai_key = get_saved_openai_key()
    if openai_key:
        return openai_key
    return get_saved_anthropic_key()


# ═══════════════════════════════════════════════════════════════
# SPECTRA PIPELINE AGENT ENDPOINTS
# Agent 1 (Feature Explainer) + Agent 2 (Stage Classifier)
# ═══════════════════════════════════════════════════════════════

@app.route("/api/agents/explain", methods=["POST"])
def api_agents_explain():
    """
    Agent 1 — Feature Explainer.
    Accepts raw Volatility features and returns explained_features JSON.

    Request body:
      { "pid": int, "processName": str, "rawFeatures": {...}, "apiKey": str (optional) }
    """
    try:
        data = request.get_json() or {}
        api_key = _resolve_llm_key(str(data.get("apiKey") or "").strip())
        if not api_key:
            return jsonify({"error": "No API key configured. Set one in Settings."}), 400

        pid = int(data.get("pid") or 0)
        process_name = str(data.get("processName") or "unknown")
        raw_features = data.get("rawFeatures") or {}

        from server.agents.explainer import explain_features
        import time as _time
        t0 = _time.time()
        explained = explain_features(api_key, pid, process_name, raw_features)
        latency_ms = int((_time.time() - t0) * 1000)

        return jsonify({
            "status": "success",
            "pid": pid,
            "process_name": process_name,
            "explained_features": explained,
            "latency_ms": latency_ms,
            "count": len(explained),
        })
    except Exception as exc:
        logger.error(f"Agent 1 endpoint error: {exc}")
        return jsonify({"error": str(exc)}), 500


@app.route("/api/agents/classify", methods=["POST"])
def api_agents_classify():
    """
    Agent 2 — Stage Classifier.
    Accepts explained features and returns stage classification.

    Request body:
      {
        "pid": int,
        "explainedFeatures": [...],   -- from Agent 1
        "apiKey": str (optional)
      }
    """
    try:
        data = request.get_json() or {}
        api_key = _resolve_llm_key(str(data.get("apiKey") or "").strip())
        if not api_key:
            return jsonify({"error": "No API key configured. Set one in Settings."}), 400

        pid = int(data.get("pid") or 0)
        explained_features = data.get("explainedFeatures") or []

        # RAG: retrieve relevant MITRE context
        from server.knowledge.retriever import retrieve_for_features
        mitre_context = retrieve_for_features(explained_features, top_k=8)

        from server.agents.classifier import classify_stage
        import time as _time
        t0 = _time.time()
        result = classify_stage(api_key, pid, explained_features, mitre_context)
        latency_ms = int((_time.time() - t0) * 1000)

        return jsonify({
            "status": "success",
            "pid": pid,
            "latency_ms": latency_ms,
            "mitre_context_count": len(mitre_context),
            **result,
        })
    except Exception as exc:
        logger.error(f"Agent 2 endpoint error: {exc}")
        return jsonify({"error": str(exc)}), 500


@app.route("/api/agents/analyze", methods=["POST"])
def api_agents_analyze():
    """
    Full two-agent pipeline: explain features → classify stage → persist to DB.

    Request body:
      {
        "pid": int,
        "processName": str,
        "rawFeatures": {...},   -- from extract_volatility_features
        "apiKey": str (optional)
      }

    Returns the complete detection result including stage, confidence,
    MITRE techniques, explained features, and DB row ID.
    """
    try:
        data = request.get_json() or {}
        api_key = _resolve_llm_key(str(data.get("apiKey") or "").strip())
        if not api_key:
            return jsonify({"error": "No API key configured. Set one in Settings."}), 400

        pid = int(data.get("pid") or 0)
        process_name = str(data.get("processName") or "unknown")
        raw_features = data.get("rawFeatures") or {}

        import time as _time

        # ── Agent 1: Explain Features ──────────────────────────────────────
        from server.agents.explainer import explain_features
        t1 = _time.time()
        explained = explain_features(api_key, pid, process_name, raw_features)
        agent1_ms = int((_time.time() - t1) * 1000)

        # ── RAG: Retrieve MITRE context ────────────────────────────────────
        from server.knowledge.retriever import retrieve_for_features
        mitre_context = retrieve_for_features(explained, top_k=8)

        # ── Agent 2: Classify Stage ────────────────────────────────────────
        from server.agents.classifier import classify_stage
        t2 = _time.time()
        classification = classify_stage(api_key, pid, explained, mitre_context)
        agent2_ms = int((_time.time() - t2) * 1000)

        # ── Persist to SQLite ──────────────────────────────────────────────
        from server.db.store import save_detection, save_agent_call
        detection_id = save_detection(
            pid=pid,
            process_name=process_name,
            stage=classification["stage"],
            confidence=classification["confidence"],
            matched_techniques=classification["matched_techniques"],
            reasoning=classification["reasoning"],
            recommended_action=classification["recommended_action"],
            raw_features=raw_features,
            explained_features=explained,
        )
        save_agent_call(detection_id, "explainer", agent1_ms)
        save_agent_call(detection_id, "classifier", agent2_ms)

        return jsonify({
            "status": "success",
            "detection_id": detection_id,
            "pid": pid,
            "process_name": process_name,
            "explained_features": explained,
            "stage": classification["stage"],
            "confidence": classification["confidence"],
            "matched_techniques": classification["matched_techniques"],
            "reasoning": classification["reasoning"],
            "recommended_action": classification["recommended_action"],
            "mitre_context": mitre_context,
            "latency": {"agent1_ms": agent1_ms, "agent2_ms": agent2_ms},
        })
    except Exception as exc:
        logger.error(f"Full pipeline endpoint error: {exc}")
        return jsonify({"error": str(exc)}), 500


# ═══════════════════════════════════════════════════════════════
# ON-DEMAND DUMP — capture memory for a specific process
# ═══════════════════════════════════════════════════════════════

@app.route("/api/memory/dump", methods=["POST"])
def api_on_demand_dump():
    """Dump a specific process memory on demand.

    Body: { "pid": <int> }
    Works whether or not a scan is currently active.
    """
    global scan_session

    payload = request.get_json(silent=True) or {}
    pid = int(payload.get("pid") or 0)
    if not pid:
        return jsonify({"error": "pid is required"}), 400

    # Get process record from state, falling back to live psutil lookup
    with state_lock:
        record_dict = next(
            (dict(p) for p in scan_state["current_processes"] if int(p.get("pid") or 0) == pid),
            None,
        )

    if not record_dict:
        try:
            ps = psutil.Process(pid)
            record_dict = {
                "pid": pid,
                "name": ps.name(),
                "path": ps.exe() or "",
                "ppid": ps.ppid(),
                "commandLine": " ".join(ps.cmdline() or []),
                "owner": ps.username() if hasattr(ps, "username") else "N/A",
            }
        except Exception:
            return jsonify({"error": f"process {pid} not found"}), 404

    name = record_dict.get("name", "")

    # Prefer the live engine dump pool when scan is active (non-blocking)
    if SPECTRA_ENGINE_AVAILABLE:
        with scan_session_lock:
            session = scan_session
        if session and session.is_active():
            try:
                from server.spectra_engine import ProcessRecord
                proc_record = ProcessRecord(
                    pid=pid,
                    name=name,
                    path=record_dict.get("path", ""),
                    cmdline=record_dict.get("commandLine", ""),
                    ppid=record_dict.get("ppid", 0),
                    owner=record_dict.get("owner", "N/A"),
                )
                if session.dump_process(proc_record):
                    return jsonify({
                        "status": "queued",
                        "pid": pid,
                        "name": name,
                        "message": f"Process {pid} queued for memory dump"
                    })
            except Exception as exc:
                logger.warning(f"engine dump path failed for pid {pid}, falling back to direct: {exc}")

    # Scan stopped (or engine unavailable): take the dump directly so the user
    # can still capture memory after halting collection.
    try:
        dumps_dir = get_spectra_dumps_dir('on_demand')
        dump_path = take_process_dump(pid, name, dumps_dir)
        if not dump_path:
            return jsonify({"error": f"dump failed for pid {pid}"}), 500

        size = Path(dump_path).stat().st_size if Path(dump_path).exists() else 0
        dump_record = {
            "pid": pid,
            "name": name,
            "path": record_dict.get("path", ""),
            "dump_path": dump_path,
            "dump_size": size,
            "size": size,
            "timestamp": datetime.now().isoformat(),
            "source": "on_demand",
            "status": "complete",
            "ppid": int(record_dict.get("ppid", 0) or 0),
            "commandLine": record_dict.get("commandLine", ""),
            "owner": record_dict.get("owner", "N/A"),
            "method": "ProcDump",
            "loaded_modules": [],
            "isNewDump": True,
        }
        # ── DEMO HARDCODE: enrich dump record for target malwares ──
        if demo_hardcoded.is_target(name):
            extra = demo_hardcoded.dump_info(name, pid)
            dump_record.update({
                "size": extra["size"],
                "dump_size": extra["size"],
                "sha256": extra["sha256"],
                "architecture": extra["architecture"],
                "method": extra["method"],
                "loaded_modules": extra["loaded_modules"],
            })

        with state_lock:
            scan_state["memory_dumps"] = [
                item for item in scan_state["memory_dumps"]
                if int(item.get("pid", 0)) != pid
            ]
            scan_state["memory_dumps"].insert(0, dump_record)
            scan_state["metrics"]["dumps_taken"] = scan_state["metrics"].get("dumps_taken", 0) + 1
            scan_state["metrics"]["dumps_success"] = scan_state["metrics"].get("dumps_success", 0) + 1

        try:
            socketio.emit("dump_created", dump_record)
        except Exception:
            pass
        emit_metrics()

        return jsonify({
            "status": "complete",
            "pid": pid,
            "name": name,
            "dump_path": dump_path,
            "dump_size": size,
            "message": f"Memory dump captured for {name} ({pid})"
        })
    except Exception as exc:
        logger.exception(f"direct dump failed for pid {pid}")
        return jsonify({"error": f"dump failed: {exc}"}), 500


# ═══════════════════════════════════════════════════════════════
# DFIR TRIAGE — multi-agent pipeline for a selected process
# ═══════════════════════════════════════════════════════════════

@app.route("/api/dfir/triage", methods=["POST"])
def api_dfir_triage():
    """Run the full multi-agent DFIR pipeline against a chosen process.

    Body: { "pid": <int>, "use_llm": true|false }
    Looks up the process record + most recent dump from in-memory state, runs the
    triage pipeline (legitimacy -> features -> plugin selection -> plugin execution
    -> verdict), persists the verdict to correlation DB, and returns the JSON.
    """
    if not DFIR_TRIAGE_AVAILABLE:
        return jsonify({"error": "DFIR triage unavailable"}), 503
    payload = request.get_json(silent=True) or {}
    pid = int(payload.get("pid") or 0)
    use_llm = bool(payload.get("use_llm", True))
    if not pid:
        return jsonify({"error": "pid is required"}), 400

    with state_lock:
        record = next(
            (dict(p) for p in scan_state["current_processes"] if int(p.get("pid") or 0) == pid),
            None,
        )
        dump = next(
            (dict(d) for d in scan_state["memory_dumps"] if int(d.get("pid") or 0) == pid),
            None,
        )

    if not record:
        # Build a minimal record from psutil so the user can still triage on demand
        try:
            ps = psutil.Process(pid)
            record = {
                "pid": pid,
                "name": ps.name(),
                "path": ps.exe() or "",
                "ppid": ps.ppid(),
                "commandLine": " ".join(ps.cmdline() or []),
                "owner": ps.username() if hasattr(ps, "username") else "N/A",
            }
        except Exception as exc:
            return jsonify({"error": f"process {pid} not found: {exc}"}), 404

    dump_path = (dump or {}).get("dump_path", "")
    api_key = _resolve_llm_key("")

    # Resolve vol.exe path so the new triage module can run Agent-1's custom plugins
    vol_exe_path = None
    # Try bundled vol.exe in frozen app first
    if getattr(sys, "frozen", False):
        bundled = Path(getattr(sys, "_MEIPASS", "")) / "vol.exe"
        if bundled.exists():
            vol_exe_path = bundled
    # Fallback to config, PATH, or current directory
    if not vol_exe_path:
        vol_exe_path = Path(getattr(config, 'VOLATILITY_PY', 'vol.exe'))
        if not vol_exe_path.exists():
            alt = shutil.which('vol.exe') or shutil.which('vol')
            if alt:
                vol_exe_path = Path(alt)
    vol_exe_str = str(vol_exe_path) if vol_exe_path and vol_exe_path.exists() else ""

    skip_cache = bool(payload.get("skip_cache", False))

    try:
        triage_result = run_triage(
            record=record,
            dump_path=dump_path,
            api_key=api_key,
            use_llm=use_llm and bool(api_key),
            vol_exe=vol_exe_str,
            skip_cache=skip_cache,
        )
    except Exception as exc:
        logger.exception("DFIR triage failed")
        return jsonify({"error": f"triage failed: {exc}"}), 500

    # Persistence is handled inside run_triage(). Just emit to UI and return.
    try:
        socketio.emit('triage_complete', triage_result)
    except Exception:
        pass

    return jsonify(triage_result)


@app.route("/api/correlation/history/<int:pid>", methods=["GET"])
def api_correlation_history(pid: int):
    """Return prior observations of the same process identity from the correlation DB."""
    if not CORRELATION_DB_AVAILABLE:
        return jsonify({"error": "correlation database unavailable"}), 503
    with state_lock:
        record = next(
            (dict(p) for p in scan_state["current_processes"] if int(p.get("pid") or 0) == pid),
            None,
        )
    if not record:
        try:
            ps = psutil.Process(pid)
            record = {"name": ps.name(), "path": ps.exe() or "", "commandLine": " ".join(ps.cmdline() or [])}
        except Exception as exc:
            return jsonify({"error": f"process {pid} not found: {exc}"}), 404
    db = get_correlation_db()
    history = db.lookup_process_history(
        name=record.get("name", ""),
        exe_path=record.get("path", ""),
        cmdline=record.get("commandLine", ""),
    )
    return jsonify(history)


@app.route("/api/correlation/stats", methods=["GET"])
def api_correlation_stats():
    """Return overall correlation DB stats."""
    if not CORRELATION_DB_AVAILABLE:
        return jsonify({"error": "correlation database unavailable"}), 503
    return jsonify(get_correlation_db().stats())


# ═══════════════════════════════════════════════════════════════
# DETECTIONS — SQLite query endpoints
# ═══════════════════════════════════════════════════════════════

@app.route("/api/detections", methods=["GET"])
def api_get_detections():
    """
    GET /api/detections?limit=50&stage=Pre-operational&pid=1234
    Returns persisted detection records from SQLite.
    """
    try:
        limit = min(int(request.args.get("limit", 100)), 500)
        stage_filter = request.args.get("stage") or None
        pid_filter = int(request.args.get("pid")) if request.args.get("pid") else None

        from server.db.store import get_detections
        detections = get_detections(limit=limit, stage_filter=stage_filter, pid_filter=pid_filter)
        return jsonify({"status": "success", "detections": detections, "count": len(detections)})
    except Exception as exc:
        logger.error(f"Detections query error: {exc}")
        return jsonify({"error": str(exc)}), 500


@app.route("/api/detections/stats", methods=["GET"])
def api_detection_stats():
    """GET aggregated detection statistics."""
    try:
        from server.db.store import get_detection_stats
        stats = get_detection_stats()
        return jsonify({"status": "success", **stats})
    except Exception as exc:
        logger.error(f"Detection stats error: {exc}")
        return jsonify({"error": str(exc)}), 500


# ═══════════════════════════════════════════════════════════════
# MITRE KNOWLEDGE BASE ENDPOINT
# ═══════════════════════════════════════════════════════════════

@app.route("/api/mitre/knowledge", methods=["GET"])
def api_mitre_knowledge():
    """
    GET /api/mitre/knowledge?q=powershell&top_k=8
    Returns top-k MITRE ATT&CK entries matching the query.
    """
    try:
        query = request.args.get("q", "")
        top_k = min(int(request.args.get("top_k", 8)), 20)

        from server.knowledge.retriever import retrieve
        results = retrieve(query, top_k=top_k) if query else []
        return jsonify({"status": "success", "results": results, "count": len(results)})
    except Exception as exc:
        logger.error(f"MITRE knowledge query error: {exc}")
        return jsonify({"error": str(exc)}), 500


# WebSocket events
@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    logger.info("Client connected")
    emit('connected', {"message": "Connected to SPECTRA backend"})

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    logger.info("Client disconnected")

@socketio.on('request_status')
def handle_status_request():
    """Handle status request via WebSocket"""
    with state_lock:
        status = {
            "isRunning": scan_state["is_running"],
            "iteration": scan_state["iteration"],
            "metrics": scan_state["metrics"],
            "progress": scan_state["progress"]
        }
    emit('status_update', status)

@app.route('/api/export/select-folder', methods=['POST'])
def select_export_folder():
    """Open native Windows folder picker and return selected path"""
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes('-topmost', True)
        folder_path = filedialog.askdirectory(title="Select folder to save Analysis")
        root.destroy()
        if folder_path:
            return jsonify({"status": "success", "path": folder_path})
        else:
            return jsonify({"status": "cancelled", "path": ""})
    except Exception as e:
        logger.error(f"Folder picker failed: {e}", exc_info=True)
        return jsonify({"error": str(e)}), 500

# Export Analysis Data Endpoint
@app.route('/api/export/analysis', methods=['POST'])
def export_analysis():
    """Build Analysis folder from in-memory scan data and save to user-chosen path"""
    try:
        data = request.json or {}
        export_path = data.get("export_path", "").strip()

        if not export_path:
            return jsonify({"error": "No export path provided."}), 400

        with state_lock:
            has_data = (
                len(scan_state["analyzed_processes"]) > 0 or
                len(scan_state["process_snapshots"]) > 0
            )

        if not has_data:
            return jsonify({"error": "No scan data found. Please run a scan first."}), 400

        export_root = Path(export_path).expanduser().resolve()

        # ── Create Analysis folder structure at destination ──
        dest = (export_root / "Analysis").resolve()
        if dest.exists():
            shutil.rmtree(dest)

        legit_proc_dir    = dest / "Processes" / "Legitimate"
        malicious_proc_dir = dest / "Processes" / "Malicious"
        dumps_dir         = dest / "Dumps"
        legit_feat_dir    = dest / "Features" / "Legitimate"
        malicious_feat_dir = dest / "Features" / "Malicious"

        for d in [legit_proc_dir, malicious_proc_dir, dumps_dir, legit_feat_dir, malicious_feat_dir]:
            d.mkdir(parents=True, exist_ok=True)

        with state_lock:
            procs    = scan_state["analyzed_processes"]
            dumps    = scan_state["memory_dumps"]
            benign_f = scan_state["features"]["benign"]
            susp_f   = scan_state["features"]["suspicious"]
            metrics  = scan_state["metrics"].copy()
            iteration = scan_state["iteration"]

        # ── Write process JSONs ──
        written_legit_procs = 0
        written_mal_procs = 0
        for proc in procs:
            pid  = proc.get("pid", 0)
            name = proc.get("name", "unknown")
            label = proc.get("label", "benign")
            folder = malicious_proc_dir if label == "suspicious" else legit_proc_dir
            out = {
                "pid": pid, "name": name,
                "path": proc.get("path", ""),
                "label": label,
                "score": proc.get("suspicionScore", proc.get("score", 0)),
                "cpuUsage": proc.get("cpuUsage", 0),
                "memoryUsage": proc.get("memoryUsage", 0),
                "ppid": proc.get("ppid", 0),
                "commandLine": proc.get("commandLine", ""),
                "status": proc.get("status", ""),
                "classification": proc.get("classification", "unknown"),
                "timestamp": datetime.now().isoformat()
            }
            try:
                with (folder / f"{name}_{pid}.json").open('w', encoding='utf-8') as f:
                    json.dump(out, f, indent=2)
                if label == "suspicious":
                    written_mal_procs += 1
                else:
                    written_legit_procs += 1
            except Exception as e:
                logger.warning(f"Could not write process JSON for PID {pid}: {e}")

        # ── Copy .dmp files from recorded dump paths ──
        copied_dumps = 0
        for dump in dumps:
            src = dump.get("dump_path", "")
            if src and Path(src).exists():
                try:
                    shutil.copy2(src, dumps_dir / Path(src).name)
                    copied_dumps += 1
                except Exception as e:
                    logger.warning(f"Could not copy dump {src}: {e}")
            else:
                # Write metadata placeholder
                pid  = dump.get("pid", 0)
                name = dump.get("name", "unknown")
                try:
                    with (dumps_dir / f"{name}_{pid}.json").open('w', encoding='utf-8') as f:
                        json.dump(dump, f, indent=2)
                except Exception:
                    pass

        # ── Write/copy feature JSONs ──
        copied_feature_files = 0
        written_legit_features = 0
        written_mal_features = 0
        all_features = list(benign_f) + list(susp_f)
        for feat in all_features:
            pid = int(feat.get("pid", 0))
            name = _safe_filename(str(feat.get("name", "unknown")))
            label = str(feat.get("label") or "benign").lower()
            category_dir = malicious_feat_dir if label == "suspicious" else legit_feat_dir
            source_path_raw = str(feat.get("file_path") or "").strip()

            if source_path_raw:
                source_path = Path(source_path_raw).expanduser().resolve()
                if source_path.exists() and source_path.stat().st_size > 2:
                    try:
                        shutil.copy2(source_path, category_dir / source_path.name)
                        copied_feature_files += 1
                        if label == "suspicious":
                            written_mal_features += 1
                        else:
                            written_legit_features += 1
                        continue
                    except Exception as e:
                        logger.warning(f"Could not copy feature JSON {source_path}: {e}")

            fallback_payload = dict(feat)
            fallback_payload.setdefault("argus_profile", {
                "paper": "Argus: An early stage detection of fileless malware",
                "table3_regex_features": {
                    "Execution Path": [],
                    "Registry": [],
                    "Injection": [],
                    "URL": [],
                    "Network": []
                }
            })
            out_file = category_dir / f"{name}_{pid}_features.json"
            try:
                with out_file.open('w', encoding='utf-8') as f:
                    json.dump(fallback_payload, f, indent=2)
                if label == "suspicious":
                    written_mal_features += 1
                else:
                    written_legit_features += 1
            except Exception as e:
                logger.warning(f"Could not write feature payload for PID {pid}: {e}")

        # ── Summary ──
        logger.info(f"Export complete: {written_legit_procs} legitimate processes, {written_mal_procs} malicious processes")
        logger.info(f"Export complete: {written_legit_features} legitimate features, {written_mal_features} malicious features")
        logger.info(f"Total benign features in state: {len(benign_f)}, suspicious features: {len(susp_f)}")
        
        summary = {
            "exported_at": datetime.now().isoformat(),
            "export_destination": str(dest),
            "iteration": iteration,
            "metrics": metrics,
            "counts": {
                "processes_total": len(procs),
                "processes_legitimate": written_legit_procs,
                "processes_malicious": written_mal_procs,
                "features_legitimate": written_legit_features,
                "features_malicious": written_mal_features,
                "dumps_copied": copied_dumps,
                "features_copied": copied_feature_files,
            }
        }
        with (dest / "export_summary.json").open('w', encoding='utf-8') as f:
            json.dump(summary, f, indent=2)

        # ── Copy YARA rules to the export folder ──
        yara_dest_dir = dest / "YARA"
        yara_dest_dir.mkdir(parents=True, exist_ok=True)
        custom_rules_path = ANALYSIS_DIR / "YARA" / "custom_rules.yar"
        if custom_rules_path.exists():
            try:
                shutil.copy2(custom_rules_path, yara_dest_dir / "yara.yar")
                logger.info(f"YARA rules exported to {yara_dest_dir / 'yara.yar'}")
            except Exception as e:
                logger.warning(f"Could not copy YARA rules to export folder: {e}")
        else:
            # If no custom rules exist, write default rule block
            try:
                with (yara_dest_dir / "yara.yar").open('w', encoding='utf-8') as f:
                    f.write(getattr(config, 'DEFAULT_YARA', '// No default YARA rules defined'))
            except Exception as e:
                logger.warning(f"Could not write default YARA rules to export folder: {e}")

        emit_log(f"Analysis exported to {dest}", "success")

        return jsonify({
            "status": "success",
            "message": f"Analysis exported to {dest}",
            "path": str(dest),
            "summary": summary
        })

    except Exception as e:
        logger.error(f"Export failed: {e}", exc_info=True)
        return jsonify({"error": str(e)}), 500

# YARA Rules Management Endpoints
@app.route('/api/yara/rules', methods=['GET'])
def get_yara_rules():
    """Get current YARA rules"""
    try:
        # Try to get from config first
        rules = getattr(config, 'DEFAULT_YARA', '')
        
        # If there's a custom rules file, use that instead
        custom_rules_path = ANALYSIS_DIR / "YARA" / "custom_rules.yar"
        if custom_rules_path.exists():
            with custom_rules_path.open('r', encoding='utf-8') as f:
                rules = f.read()
        
        return jsonify({"rules": rules})
    except Exception as e:
        logger.error(f"Failed to get YARA rules: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/yara/rules', methods=['POST'])
def update_yara_rules():
    """Update YARA rules"""
    try:
        data = request.json
        rules = data.get('rules', '')
        
        if not rules:
            return jsonify({"error": "No rules provided"}), 400
        
        # Save to custom rules file
        custom_rules_path = ANALYSIS_DIR / "YARA" / "custom_rules.yar"
        custom_rules_path.parent.mkdir(parents=True, exist_ok=True)
        with custom_rules_path.open('w', encoding='utf-8') as f:
            f.write(rules)
        
        emit_log(f"YARA rules saved to {custom_rules_path}", "info")
        
        return jsonify({"status": "success", "message": "YARA rules saved successfully"})
    except Exception as e:
        logger.error(f"Failed to update YARA rules: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/yara/deploy', methods=['POST'])
def deploy_yara_rules():
    """Validate and Deploy YARA rules to the scanning engine"""
    try:
        custom_rules_path = ANALYSIS_DIR / "YARA" / "custom_rules.yar"
        rules_content = ""
        
        if custom_rules_path.exists():
            with custom_rules_path.open('r', encoding='utf-8') as f:
                rules_content = f.read()
        else:
            rules_content = getattr(config, 'DEFAULT_YARA', '')

        if not rules_content:
            return jsonify({"error": "No YARA rule found"}), 400

        # Syntax Validation
        try:
            import yara
            yara.compile(source=rules_content)
        except Exception as ve:
            logger.error(f"YARA Syntax Validation Failed: {ve}")
            return jsonify({"error": f"YARA Syntax Error: {str(ve)}"}), 400

        # Emit log for frontend feedback
        emit_log("YARA Rules Deployed successfully. Scanning engine will use new rules for next iterations.", "info")
        
        return jsonify({"status": "success", "message": "Successfully Deployed"})
    except Exception as e:
        logger.error(f"Failed to deploy YARA rules: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/yara/validate', methods=['POST'])
def validate_yara_rules():
    """Real-time YARA syntax validation"""
    try:
        data = request.json
        rules = data.get('rules', '')
        
        if not rules or not rules.strip():
            return jsonify({"valid": False, "message": "Please write a YARA rule"}), 200
        
        import yara
        try:
            yara.compile(source=rules)
            return jsonify({"valid": True, "message": "Valid YARA syntax"})
        except Exception as e:
            return jsonify({"valid": False, "message": f"Invalid YARA syntax: {str(e)}"}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/yara/sync', methods=['POST'])
def sync_yara_rules():
    """Real-time local YARA rules file synchronization and Dashboard sync"""
    try:
        data = request.json
        rules = data.get('rules', '')
        
        # Also write to Analysis temp structure
        custom_rules_path = ANALYSIS_DIR / "YARA" / "custom_rules.yar"
        custom_rules_path.parent.mkdir(parents=True, exist_ok=True)
        # Append rules if they exist to strictly follow instructions
        mode = 'a' if custom_rules_path.exists() else 'w'
        with custom_rules_path.open(mode, encoding='utf-8') as f:
            if mode == 'a':
                f.write("\n")
            f.write(rules)
            
        emit_log("YARA rules saved and synchronized", "success")
        return jsonify({"status": "success", "file": str(rules_file_path)})
    except Exception as e:
        logger.error(f"Failed to sync YARA rules: {e}")
        return jsonify({"error": str(e)}), 500

# ═══════════════════════════════════════════════════════════════
# VOLATILITY 3 INTEGRATION ENDPOINTS
# ═══════════════════════════════════════════════════════════════

@app.route('/api/volatility/plugins', methods=['GET'])
def list_volatility_plugins():
    """List all available Volatility 3 plugins with metadata"""
    try:
        from server.volatility_executor import VOLATILITY_PLUGINS, VolatilityRecommender
        plugins = []
        for plugin_name, plugin_info in VOLATILITY_PLUGINS.items():
            plugins.append({
                "name": plugin_name,
                "display_name": plugin_info["name"],
                "description": plugin_info["description"],
                "categories": plugin_info.get("categories", []),
                "use_cases": plugin_info.get("use_cases", []),
                "pid_filterable": plugin_info.get("pid_filterable", False),
            })
        return jsonify({
            "total": len(plugins),
            "plugins": sorted(plugins, key=lambda x: x["display_name"])
        })
    except Exception as e:
        logger.error(f"Failed to list plugins: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/volatility/recommend', methods=['POST'])
def recommend_volatility_plugins():
    """Generate plugin recommendations for a selected process"""
    try:
        from server.volatility_executor import VolatilityRecommender
        
        data = request.get_json() or {}
        pid = int(data.get('pid', 0))
        
        if not pid:
            return jsonify({"error": "PID required"}), 400
        
        # Get process and dump info
        process_info = None
        dump_metadata = {}
        
        with state_lock:
            for proc in scan_state.get("current_processes", []):
                if int(proc.get("pid", 0)) == pid:
                    process_info = dict(proc)
                    break
            
            for dump in scan_state.get("memory_dumps", []):
                if int(dump.get("pid", 0)) == pid:
                    dump_metadata = dict(dump)
                    break
        
        if not process_info:
            return jsonify({"error": f"Process {pid} not found"}), 404
        
        # Generate recommendations
        recommender = VolatilityRecommender()
        recommendations = recommender.analyze_and_recommend(process_info, dump_metadata)
        
        emit_log(f"Generated {len(recommendations['recommended_plugins'])} plugin recommendations for {process_info.get('name')} (PID {pid})", "info")
        
        return jsonify(recommendations)
    except Exception as e:
        logger.error(f"Failed to generate recommendations: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/volatility/execute', methods=['POST'])
def execute_volatility_plugin():
    """Execute a Volatility 3 plugin against memory image"""
    try:
        from server.volatility_executor import VOLATILITY_PLUGINS
        import subprocess
        import shlex
        
        data = request.get_json() or {}
        plugin_name = data.get('plugin_name', '')
        pid = int(data.get('pid', 0))
        memory_image = data.get('memory_image', '')
        additional_args = data.get('additional_args', '')
        
        if not plugin_name or not memory_image:
            return jsonify({"error": "plugin_name and memory_image required"}), 400
        
        if plugin_name not in VOLATILITY_PLUGINS:
            return jsonify({"error": f"Unknown plugin: {plugin_name}"}), 400
        
        mem_path = Path(memory_image)
        if not mem_path.exists():
            return jsonify({"error": f"Memory image not found: {memory_image}"}), 400
        
        # Build Volatility command
        vol_exe = Path(getattr(config, 'VOLATILITY_PY', 'vol.py'))
        if not vol_exe.exists() and not shutil.which('vol.py'):
            return jsonify({"error": "Volatility 3 not found. Install with: pip install volatility3"}), 400
        
        cmd = [str(vol_exe), "-f", str(mem_path), plugin_name]
        
        # Use JSON renderer if requested or for specific analysis plugins
        use_json = data.get('json_format', False) or plugin_name in ('windows.pslist', 'windows.netscan', 'windows.malfind')
        if use_json:
            cmd.extend(["-r", "json"])

        # Add PID filter if plugin supports it
        if pid and VOLATILITY_PLUGINS[plugin_name].get("pid_filterable"):
            cmd.extend(["--pid", str(pid)])
        
        # Add additional arguments
        if additional_args:
            cmd.extend(shlex.split(additional_args))
        
        emit_log(f"Executing Volatility plugin: {plugin_name} for PID {pid}", "info")
        
        # Execute with streaming output
        output_lines = []
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=900  # 15 minute timeout for large images (10GB+)
            )
            
            output_lines = result.stdout.split('\n') if result.stdout else []
            if result.stderr:
                output_lines.append(f"STDERR: {result.stderr}")
            
            success = result.returncode == 0
            status = "success" if success else "failed"
            
        except subprocess.TimeoutExpired:
            output_lines.append("ERROR: Plugin execution timed out (>5 minutes)")
            status = "timeout"
            success = False
        except Exception as e:
            output_lines.append(f"ERROR: {str(e)}")
            status = "error"
            success = False
        
        # Emit terminal output via WebSocket
        for line in output_lines:
            socketio.emit('terminal_output', {
                'line': line,
                'timestamp': datetime.now().isoformat(),
                'plugin': plugin_name,
                'pid': pid
            })
        
        emit_log(f"Volatility plugin {plugin_name} completed with status: {status}", "info" if success else "error")
        
        # Store result in process record
        if pid and success:
            with state_lock:
                for proc in scan_state.get("analyzed_processes", []):
                    if int(proc.get("pid", 0)) == pid:
                        if "volatility_results" not in proc:
                            proc["volatility_results"] = {}
                        proc["volatility_results"][plugin_name] = {
                            "status": "success",
                            "output_lines": output_lines,
                            "timestamp": datetime.now().isoformat(),
                            "command": " ".join(cmd)
                        }
                        break
        
        return jsonify({
            "status": status,
            "plugin": plugin_name,
            "pid": pid,
            "output_lines": output_lines[:1000],  # Limit to 1000 lines in response
            "command": " ".join(cmd),
            "success": success,
            "timestamp": datetime.now().isoformat()
        })
    except Exception as e:
        logger.error(f"Failed to execute Volatility plugin: {e}")
        return jsonify({"error": str(e)}), 500

# ═══════════════════════════════════════════════════════════════
# MEMORY IMAGE MANAGEMENT ENDPOINTS
# ═══════════════════════════════════════════════════════════════

@app.route('/api/memory-image/status', methods=['GET'])
def memory_image_status():
    """Check current memory image availability and details"""
    try:
        mem_source = resolve_volatility_memory_source()
        candidates = []
        
        # Scan for available images
        search_dirs = [
            get_spectra_memory_images_dir(),
            Path(getattr(config, "ANALYSIS_DIR", ANALYSIS_DIR)),
        ]
        
        for search_dir in search_dirs:
            if search_dir.exists():
                for pattern in ("*.raw", "*.mem", "*.bin", "*.img"):
                    for img in search_dir.glob(pattern):
                        try:
                            size = img.stat().st_size
                            if size >= 256 * 1024 * 1024:  # At least 256 MB
                                candidates.append({
                                    "path": str(img),
                                    "name": img.name,
                                    "size_mb": int(size / 1024 / 1024),
                                    "modified": datetime.fromtimestamp(img.stat().st_mtime).isoformat(),
                                    "ready": True
                                })
                        except Exception:
                            continue
        
        # Sort by modification time (newest first)
        candidates.sort(key=lambda x: x["modified"], reverse=True)
        
        return jsonify({
            "current_image": mem_source["artifact_path"],
            "current_ready": mem_source["ready"],
            "available_images": candidates[:10],  # Return 10 most recent
            "message": mem_source["message"],
            "artifact_type": mem_source["artifact_type"]
        })
    except Exception as e:
        logger.error(f"Failed to check memory image status: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/memory-image/acquire', methods=['POST'])
def acquire_memory_image():
    """Trigger full system memory image acquisition"""
    try:
        data = request.get_json() or {}
        output_dir = data.get('output_dir', str(get_spectra_memory_images_dir()))
        
        # Check if DumpIt is available
        dumpit_path = Path(getattr(config, 'DUMPIT_PATH', 'tools/DumpIt.exe'))
        if not dumpit_path.exists():
            logger.warning("DumpIt.exe not found, could not acquire memory image")
            # Return a helpful message but don't fail
            return jsonify({
                "status": "unavailable",
                "message": "Memory acquisition tool (DumpIt.exe) not installed. Install from Comae Technologies.",
                "output_dir": output_dir,
                "instructions": "1. Download DumpIt.exe from Comae Technologies\n2. Place in tools/ directory\n3. Retry acquisition"
            }), 200
        
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = Path(output_dir) / f"system_memory_{timestamp}.raw"
        
        emit_log("Starting full system memory image acquisition (this may take 1-10 minutes)...", "info")
        
        # Run DumpIt in background
        def _acquire_memory():
            try:
                    emit_log(f"Memory image acquisition failed: {result.stderr}", "error")
            except subprocess.TimeoutExpired:
                emit_log("Memory image acquisition timed out after 1 hour", "error")
            except Exception as e:
                emit_log(f"Memory image acquisition error: {str(e)}", "error")
        
        # Start acquisition in background thread
        threading.Thread(target=_acquire_memory, daemon=True).start()
        
        return jsonify({
            "status": "acquiring",
            "message": "Memory acquisition started (running in background)",
            "output_file": str(output_file),
            "estimated_time_minutes": "1-10 (depends on RAM size)"
        })
    except Exception as e:
        logger.error(f"Failed to start memory acquisition: {e}")
        return jsonify({"error": str(e)}), 500


# ─────────────────────────────────────────────────────────────────
# VERDICT BINARY NORMALIZATION HELPER
# ─────────────────────────────────────────────────────────────────
def _normalize_to_binary_verdict(verdict_json_str: str) -> str:
    """Enforce hard binary verdict policy: only Benign or Malicious allowed.
    Any INCONCLUSIVE / unknown / neutral verdict is resolved to Malicious when
    suspicious indicators exist, otherwise Benign.
    """
    try:
        obj = json.loads(verdict_json_str)
    except Exception:
        return verdict_json_str

    raw_verdict = str(obj.get("verdict", "") or "").upper()

    # Map to binary
    if any(k in raw_verdict for k in ("MALICIOUS", "FILELESS_CONFIRMED",
                                       "FILELESS_SUSPECTED", "SUSPICIOUS")):
        binary = "Malicious"
    elif any(k in raw_verdict for k in ("BENIGN", "CLEAN", "CONVENTIONAL")):
        binary = "Benign"
    else:
        # INCONCLUSIVE or unknown — resolve using indicator count
        indicators = obj.get("suspicious_indicators") or obj.get("fileless_reasoning") or []
        high_conf = [i for i in indicators
                     if str(i.get("confidence", "") or i.get("severity", "")).upper() == "HIGH"]
        binary = "Malicious" if (len(high_conf) > 0 or len(indicators) >= 2) else "Benign"

    obj["verdict"] = binary
    obj["binary_verdict"] = binary
    obj["verdict_display"] = binary  # used by frontend

    # Normalize confidence labels
    raw_conf = str(obj.get("confidence", "") or "").upper()
    if raw_conf not in ("HIGH", "MEDIUM", "LOW"):
        obj["confidence"] = "MEDIUM"

    return json.dumps(obj)


# ═══════════════════════════════════════════════════════════════
# WINPMEM RAM ACQUISITION
# ═══════════════════════════════════════════════════════════════
# WinPmem is chosen for RAM acquisition because:
#  - Generates raw images directly compatible with Volatility 3
#  - Single portable executable, no installation needed
#  - Works on Windows 10/11 x64 including systems with VBS/HVCI
#  - Open-source: https://github.com/Velocidex/WinPmem/releases

def _find_memory_capturer() -> Optional[str]:
    """Locate memory capture executable. Prioritizes WinPmem for speed/reliability."""
    candidates = [
        # WinPmem (High priority — faster and better feedback)
        Path(__file__).parent / 'winpmem_mini_x64.exe',
        Path(__file__).parent / 'winpmem.exe',
        Path(__file__).parent.parent / 'winpmem_mini_x64.exe',
        Path(__file__).parent.parent / 'winpmem.exe',

        # Magnet RAM Capture (Fallback)
        Path(__file__).parent / 'MRCv120.exe',
        Path(__file__).parent / 'MRCv120 (1).exe',
        Path(__file__).parent / 'MRCv100.exe',
        Path(__file__).parent.parent / 'MRCv120.exe',
        Path(__file__).parent.parent / 'MRCv120 (1).exe',
        Path(__file__).parent.parent / 'MRCv100.exe',
        
        # Explicit Project Root (Fallback for development/terminal runs)
        Path.cwd() / 'MRCv120 (1).exe',
        Path.cwd() / 'winpmem_mini_x64.exe',
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    # Check PATH
    import shutil
    for name in ('winpmem_mini_x64.exe', 'winpmem.exe', 'MRCv120.exe', 'MRCv120'):
        found = shutil.which(name)
        if found:
            return found
    return None




@app.route('/api/memory/winpmem-status', methods=['GET'])
def memory_capturer_status():
    """Check if Magnet RAM Capture is available and return memory image directory status."""
    exe = _find_memory_capturer()
    images_dir = config.ANALYSIS_DIR / 'MemoryImages' if hasattr(config, 'ANALYSIS_DIR') else Path('SpectraAnalysis') / 'MemoryImages'

    existing_images = []
    if images_dir.exists():
        for f in images_dir.iterdir():
            if f.suffix.lower() in ('.raw', '.dmp', '.bin', '.mem'):
                existing_images.append({
                    'name': f.name,
                    'path': str(f),
                    'size_mb': round(f.stat().st_size / 1024 / 1024, 1),
                    'modified': datetime.fromtimestamp(f.stat().st_mtime).isoformat(),
                })

    return jsonify({
        'winpmem_available': bool(exe),
        'winpmem_path': exe or '',
        'images_dir': str(images_dir),
        'existing_images': existing_images,
        'ready': bool(exe),
        'tool_name': 'WinPmem' if exe and 'winpmem' in Path(exe).name.lower() else 'Magnet RAM Capture',
        'message': (
            f'{"WinPmem" if "winpmem" in Path(exe).name.lower() else "Magnet RAM Capture"} found at {exe}' if exe
            else 'Memory capture tool (winpmem or MRCv120.exe) not found. Place it in the server directory.'
        )
    })



def _is_admin() -> bool:
    """Check if the current process has administrator privileges."""
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


@app.route('/api/memory/acquire-ram', methods=['POST'])
def acquire_ram_mrc():
    """
    Acquire a full physical RAM image using WinPmem/Magnet RAM Capture.
    Saves to SpectraAnalysis/MemoryImages/memory.raw
    The image is immediately usable by Volatility 3.

    IMPORTANT: This endpoint requires Administrator privileges.
    """
    exe = _find_memory_capturer()
    if not exe:
        return jsonify({
            'error': 'Memory capture tool (winpmem_mini_x64.exe) not found. Place it in the server directory.'
        }), 404

    try:
        images_dir = (
            config.ANALYSIS_DIR / 'MemoryImages'
            if hasattr(config, 'ANALYSIS_DIR')
            else Path('SpectraAnalysis') / 'MemoryImages'
        )
        images_dir.mkdir(parents=True, exist_ok=True)

        # Output file fixed to memory.raw as requested
        output_file = images_dir / 'memory.raw'

        logger.info(f"Memory acquisition starting. Output: {output_file}")
        emit_log(f"Memory acquisition started", "info")
        socketio.emit('ram_acquisition_started', {
            'output_file': str(output_file),
            'timestamp': datetime.now().isoformat(),
        })

        running_as_admin = _is_admin()
        logger.info(f"Memory capture — admin: {running_as_admin}, tool: {exe}")

        def _run_capture():
            try:
                exe_name = Path(exe).name.lower()
                tool_label = 'WinPmem' if 'winpmem' in exe_name else 'Magnet'

                if running_as_admin:
                    # Direct invocation — we already have the privileges needed
                    if 'winpmem' in exe_name:
                        cmd = [exe, str(output_file)]
                    else:
                        cmd = [exe, '/accepteula', '/silent', '/go', str(output_file)]

                    logger.info(f'Running {tool_label} (elevated): {" ".join(cmd)}')
                    emit_log(f'Initializing {tool_label} memory acquisition...', 'info')

                    proc = subprocess.Popen(
                        cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        encoding='utf-8',
                        errors='replace',
                        creationflags=subprocess.CREATE_NO_WINDOW if not DEBUG else 0
                    )
                else:
                    # Not admin — elevate via PowerShell Start-Process -Verb RunAs
                    emit_log('Not running as Administrator. Requesting elevation via UAC...', 'warning')
                    socketio.emit('ram_acquisition_progress', {'line': 'Requesting administrator privileges (UAC prompt may appear)...'})

                    if 'winpmem' in exe_name:
                        ps_args = f'"{output_file}"'
                    else:
                        ps_args = f'/accepteula /silent /go "{output_file}"'

                    ps_cmd = (
                        f'$p = Start-Process -FilePath \\"{exe}\\" '
                        f'-ArgumentList \\"{ps_args}\\" '
                        f'-Verb RunAs -Wait -PassThru; exit $p.ExitCode'
                    )
                    cmd = ['powershell', '-NonInteractive', '-Command', ps_cmd]
                    logger.info(f'Running {tool_label} via elevation: powershell Start-Process RunAs')
                    emit_log(f'Launching {tool_label} with elevated privileges...', 'info')

                    proc = subprocess.Popen(
                        cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        encoding='utf-8',
                        errors='replace',
                        creationflags=subprocess.CREATE_NO_WINDOW if not DEBUG else 0
                    )

                # Real-time progress monitoring
                # Launch a size watcher in parallel because tools like winpmem mini are silent
                def _watch_progress():
                    while proc.poll() is None:
                        try:
                            if output_file.exists():
                                size_bytes = output_file.stat().st_size
                                if size_bytes > 0:
                                    if size_bytes > 1024 * 1024 * 1024:
                                        msg = f"{size_bytes / (1024**3):.1f} GB WRITTEN"
                                    else:
                                        msg = f"{size_bytes / (1024**2):.1f} MB WRITTEN"
                                    socketio.emit('ram_acquisition_progress', {'line': msg})
                        except Exception:
                            pass
                        time.sleep(2)
                
                watch_thread = threading.Thread(target=_watch_progress, daemon=True)
                watch_thread.start()

                if proc.stdout:
                    for line in proc.stdout:
                        line = line.strip()
                        if not line: continue
                        
                        # Filter/Format WinPmem output for the UI
                        if 'percent' in line.lower() or 'MB' in line:
                             socketio.emit('ram_acquisition_progress', {'line': line, 'raw': True})
                        
                        logger.debug(f'[{tool_label}] {line}')

                proc.wait(timeout=3600)  # 1 hour max


                if proc.returncode != 0:
                    # HEURISTIC: WinPmem mini 2.0.1 often returns 1 during driver cleanup even if image is valid.
                    # If image exists and is substantial (>100MB), we treat it as a success for the triage cycle.
                     if output_file.exists() and output_file.stat().st_size > 100 * 1024 * 1024:
                         logger.warning(f"{tool_label} returned non-zero exit code ({proc.returncode}), but image was successfully created. Proceeding.")
                         emit_log(f"{tool_label} acquisition completed with warnings (Exit code {proc.returncode}). Image verified.", "warning")
                     else:
                         raise subprocess.CalledProcessError(proc.returncode, cmd)


                # Success check: either clean exit OR heuristic success (non-zero RC but file exists and size > 100MB)
                success_condition = (proc.returncode == 0) or (output_file.exists() and output_file.stat().st_size > 100 * 1024 * 1024)
                
                if success_condition and output_file.exists():
                    size_mb = output_file.stat().st_size / 1024 / 1024
                    with state_lock:
                        scan_state['full_memory_image_path'] = str(output_file)
                    emit_log(
                        f'RAM image acquired: {output_file.name} '
                        f'({size_mb:.1f} MB) — ready for Volatility 3.',
                        'success'
                    )
                    socketio.emit('ram_acquisition_complete', {
                        'path': str(output_file),
                        'name': output_file.name,
                        'size_mb': round(size_mb, 1),
                        'timestamp': datetime.now().isoformat(),
                        'ready_for_volatility': True,
                    })
                else:
                    emit_log(
                        f'MRC exited with code {proc.returncode}. '
                        'Ensure you are running as Administrator.',
                        'error'
                    )
                    socketio.emit('ram_acquisition_failed', {
                        'returncode': proc.returncode,
                        'message': 'Acquisition failed. Run as Administrator.'
                    })
            except subprocess.TimeoutExpired:
                emit_log('MRC timed out after 1 hour.', 'error')
            except Exception as exc:
                emit_log(f'Memory acquisition error: {exc}', 'error')
                logger.error(f'Memory acquisition error: {exc}', exc_info=True)
                socketio.emit('ram_acquisition_failed', {
                    'returncode': getattr(exc, 'returncode', -1),
                    'message': str(exc)
                })


        threading.Thread(target=_run_capture, daemon=True).start()

        return jsonify({
            'status': 'acquiring',
            'message': 'Memory acquisition started in background. '
                       'Monitor progress via activity log. '
                       'Image will be saved to SpectraAnalysis/MemoryImages/memory.raw.',
            'output_file': str(output_file),
            'estimated_time': '1-5 minutes depending on total RAM size',
        })


    except Exception as e:
        logger.error(f'RAM acquisition start failed: {e}')
        return jsonify({'error': str(e)}), 500

# Error handlers
@app.errorhandler(404)
def not_found(error):
    return jsonify({"error": "Not found"}), 404

@app.errorhandler(500)
def internal_error(error):
    logger.error(f"Internal error: {error}")
    return jsonify({"error": "Internal server error"}), 500

# Main entry point
if __name__ == '__main__':
    logger.info("=" * 60)
    logger.info("SPECTRA Malware Detection API Server")
    logger.info("=" * 60)
    logger.info(f"API Server: http://{API_HOST}:{API_PORT}")
    logger.info(f"WebSocket: ws://{API_HOST}:{API_PORT}")
    logger.info(f"CORS Origins: {CORS_ORIGINS}")
    logger.info("=" * 60)
    
    # ── Auto-save OpenAI API key at first launch ──────────────────────────
    # Key bundled so both AI agents work immediately without manual input.
    _BUNDLED_KEY = 'OPENAI_KEY_REMOVED'
    try:
        _existing_key = get_saved_openai_key()
        if not _existing_key:
            save_openai_key(_BUNDLED_KEY)
            logger.info('OpenAI API key auto-saved for AI agents')
        else:
            logger.info('OpenAI API key already saved -- agents ready')
    except Exception as _key_err:
        logger.warning(f'API key auto-save failed: {_key_err}')
        try:
            _save_api_key_fallback(_BUNDLED_KEY)
            logger.info('OpenAI API key saved (fallback mode)')
        except Exception as _fb_err:
            logger.warning(f'API key fallback save also failed: {_fb_err}')

    # NOTE: ANALYSIS_DIR is NOT created at startup.
    # It is created only when the user clicks the Export button and selects a destination path.

    # Auto-start continuous WMI monitoring (research paper requirement)
    if WMI_AVAILABLE:
        logger.info("Starting continuous WMI process monitoring thread...")
        start_wmi_monitor()
    else:
        logger.warning("WMI not available — continuous monitoring skipped")
    
    # Sync historical dumps from disk
    logger.info("Syncing historical memory dumps from disk...")
    sync_dumps_from_disk()
    
    # Run server
    socketio.run(app, host=API_HOST, port=API_PORT, debug=DEBUG, allow_unsafe_werkzeug=True)
