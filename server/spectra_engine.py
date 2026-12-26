"""
SPECTRA Real-Time Process Engine
================================
Single optimized pipeline that:
  * Enumerates EVERY live Windows process in real time (psutil + WMI start events)
  * Pushes new PIDs into a thread-safe queue
  * A dedicated dump worker pool consumes the queue and runs ProcDump in parallel
  * Stop semantics: producer halts immediately, queue drains, finalize callback fires

Design goals: speed, accuracy, no duplicates, no missed processes, clean shutdown.
"""

from __future__ import annotations

import logging
import os
import queue
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set

import psutil

try:
    import wmi  # type: ignore
    import pythoncom  # type: ignore
    WMI_AVAILABLE = True
except Exception:
    WMI_AVAILABLE = False

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Data shape
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ProcessRecord:
    pid: int
    name: str
    path: str = ""
    cmdline: str = ""
    ppid: int = 0
    parent_name: str = ""
    owner: str = "N/A"
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    create_time: Optional[str] = None
    status: str = "running"
    extension: str = ""
    is_signed: Optional[bool] = None
    connections: List[Dict[str, str]] = field(default_factory=list)
    source: str = "psutil"

    def to_ui(self) -> Dict[str, Any]:
        """Convert to the JSON shape the frontend already expects."""
        return {
            "pid": self.pid,
            "name": self.name,
            "path": self.path,
            "commandLine": self.cmdline,
            "ppid": self.ppid,
            "parentName": self.parent_name,
            "owner": self.owner,
            "cpuUsage": round(self.cpu_percent, 1),
            "memoryUsage": round(self.memory_mb, 1),
            "createTime": self.create_time,
            "status": self.status,
            "extension": self.extension,
            "signed": self.is_signed,
            "networkConnections": self.connections,
            "source": self.source,
            "suspicionScore": 0,
            "classification": "unknown",
            "timestamp": datetime.now().isoformat(),
            "firstSeenAt": datetime.now().isoformat(),
        }


# ─────────────────────────────────────────────────────────────────────────────
# Fast helpers
# ─────────────────────────────────────────────────────────────────────────────

_CPU_LAST: Dict[int, tuple] = {}


def _quick_cpu_percent(pid: int) -> float:
    """Non-blocking CPU sample (cached, calculated against previous tick)."""
    try:
        proc = psutil.Process(pid)
        return proc.cpu_percent(interval=None)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return 0.0


def _safe_owner(proc: psutil.Process) -> str:
    try:
        return proc.username() or "N/A"
    except Exception:
        return "N/A"


def _safe_cmdline(proc: psutil.Process) -> str:
    try:
        cl = proc.cmdline()
        return " ".join(cl) if cl else ""
    except Exception:
        return ""


def _safe_exe(proc: psutil.Process) -> str:
    try:
        return proc.exe() or ""
    except Exception:
        return ""


def _safe_create_time(proc: psutil.Process) -> Optional[str]:
    try:
        ct = proc.create_time()
        return datetime.fromtimestamp(ct).isoformat() if ct else None
    except Exception:
        return None


def _safe_connections(proc: psutil.Process) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    try:
        read = proc.net_connections if hasattr(proc, "net_connections") else proc.connections  # renamed in psutil 6
        for c in read(kind="inet"):
            try:
                local = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
                remote = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
                out.append({
                    "protocol": "TCP" if c.type == 1 else "UDP",
                    "local": local,
                    "remote": remote,
                    "status": str(c.status or ""),
                })
            except Exception:
                continue
    except Exception:
        pass
    return out


def _extension_from_path(path: str, name: str) -> str:
    target = path or name
    if "." in target:
        return target.rsplit(".", 1)[-1].lower()
    return ""


def build_record(pid: int, parent_lookup: Dict[int, str], gather_connections: bool = True) -> Optional[ProcessRecord]:
    """Build a ProcessRecord for the given pid. Returns None if process vanished."""
    try:
        proc = psutil.Process(pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None

    try:
        with proc.oneshot():
            name = proc.name()
            exe = _safe_exe(proc)
            cmdline = _safe_cmdline(proc)
            ppid = proc.ppid()
            owner = _safe_owner(proc)
            try:
                mem_mb = proc.memory_info().rss / (1024 * 1024)
            except Exception:
                mem_mb = 0.0
            cpu = _quick_cpu_percent(pid)
            create_time = _safe_create_time(proc)
            try:
                status = proc.status()
            except Exception:
                status = "running"
        parent_name = parent_lookup.get(ppid, "")
        connections = _safe_connections(proc) if gather_connections else []
        return ProcessRecord(
            pid=pid,
            name=name,
            path=exe,
            cmdline=cmdline,
            ppid=ppid,
            parent_name=parent_name,
            owner=owner,
            cpu_percent=cpu,
            memory_mb=mem_mb,
            create_time=create_time,
            status=status,
            extension=_extension_from_path(exe, name),
            connections=connections,
            source="psutil",
        )
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None


# ─────────────────────────────────────────────────────────────────────────────
# Dump worker pool
# ─────────────────────────────────────────────────────────────────────────────

class DumpWorkerPool:
    """Thread-safe dump queue consumed by N parallel ProcDump workers.

    Submission is fire-and-forget: producers call submit(record). When stop() is called
    we set the drain flag, wait for outstanding jobs to finish, then fire on_finalize.
    """

    def __init__(
        self,
        procdump_exe: str,
        dumps_dir: Path,
        max_workers: int = 4,
        dump_timeout: int = 60,
        on_dump_complete: Optional[Callable[[Dict[str, Any]], None]] = None,
        on_finalize: Optional[Callable[[], None]] = None,
    ):
        self.procdump_exe = procdump_exe
        self.dumps_dir = Path(dumps_dir)
        self.dumps_dir.mkdir(parents=True, exist_ok=True)
        self.max_workers = max_workers
        self.dump_timeout = dump_timeout
        self.on_dump_complete = on_dump_complete
        self.on_finalize = on_finalize

        self._queue: "queue.Queue[Optional[ProcessRecord]]" = queue.Queue()
        self._dumped_pids: Set[int] = set()
        self._inflight = 0
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._drain_event = threading.Event()
        self._executor: Optional[ThreadPoolExecutor] = None
        self._dispatcher_thread: Optional[threading.Thread] = None

    # ── Lifecycle ────────────────────────────────────────────────
    def start(self):
        if self._executor is not None:
            return
        self._stop_event.clear()
        self._drain_event.clear()
        self._executor = ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="spectra-dump")
        self._dispatcher_thread = threading.Thread(target=self._dispatcher_loop, daemon=True, name="spectra-dump-dispatcher")
        self._dispatcher_thread.start()

    def submit(self, record: ProcessRecord) -> bool:
        """Queue a record for dumping. Returns False if pool stopped or already dumped PID."""
        if self._drain_event.is_set() or self._stop_event.is_set():
            return False
        with self._lock:
            if record.pid in self._dumped_pids:
                return False
            self._dumped_pids.add(record.pid)
        self._queue.put(record)
        return True

    def stop(self):
        """Stop accepting new work, drain remaining queue, fire finalize."""
        self._drain_event.set()
        # Signal dispatcher to wake
        self._queue.put(None)

    def force_stop(self):
        """Immediate hard stop. Used when app shutting down."""
        self._stop_event.set()
        self._drain_event.set()
        self._queue.put(None)
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None

    # ── Internals ────────────────────────────────────────────────
    def _dispatcher_loop(self):
        """Pull from queue and submit to executor. Exits when drain+empty+no-inflight."""
        try:
            while True:
                try:
                    item = self._queue.get(timeout=0.5)
                except queue.Empty:
                    if self._drain_event.is_set() and self._inflight == 0:
                        break
                    continue
                if item is None:
                    if self._drain_event.is_set() and self._inflight == 0 and self._queue.empty():
                        break
                    continue
                if self._stop_event.is_set():
                    continue
                with self._lock:
                    self._inflight += 1
                if self._executor is None:
                    with self._lock:
                        self._inflight -= 1
                    break
                self._executor.submit(self._run_dump_job, item)
        finally:
            if self._executor is not None:
                self._executor.shutdown(wait=True)
                self._executor = None
            if self.on_finalize:
                try:
                    self.on_finalize()
                except Exception as exc:
                    logger.warning(f"dump pool finalize callback failed: {exc}")

    def _run_dump_job(self, record: ProcessRecord):
        result: Dict[str, Any] = {
            "pid": record.pid,
            "name": record.name,
            "path": record.path,
            "ppid": record.ppid,
            "owner": record.owner,
            "commandLine": record.cmdline,
            "status": "failed",
            "dump_path": "",
            "size": 0,
            "dump_size": 0,
            "timestamp": datetime.now().isoformat(),
            "method": "procdump",
        }
        try:
            safe_name = "".join(c if c.isalnum() or c in (".", "-", "_") else "_" for c in record.name) or f"pid_{record.pid}"
            dump_path = self.dumps_dir / f"{safe_name}_{record.pid}.dmp"
            cmd = [self.procdump_exe, "-accepteula", "-ma", str(record.pid), str(dump_path)]
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.dump_timeout,
                    creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
                )
            except subprocess.TimeoutExpired:
                proc = None
                logger.warning(f"procdump timeout for pid={record.pid} name={record.name}")
            if dump_path.exists() and dump_path.stat().st_size > 0:
                size = dump_path.stat().st_size
                result.update({
                    "status": "complete",
                    "dump_path": str(dump_path),
                    "size": size,
                    "dump_size": size,
                })
            elif proc is not None and proc.returncode not in (0,):
                result["error"] = (proc.stderr or proc.stdout or "").strip()[:240]
        except Exception as exc:
            result["error"] = str(exc)
            logger.warning(f"dump job failed pid={record.pid}: {exc}")
        finally:
            try:
                if self.on_dump_complete:
                    self.on_dump_complete(result)
            except Exception as cb_exc:
                logger.warning(f"on_dump_complete callback raised: {cb_exc}")
            with self._lock:
                self._inflight -= 1
                if self._inflight == 0 and self._drain_event.is_set() and self._queue.empty():
                    self._queue.put(None)  # wake dispatcher to finalise

    # ── Status ───────────────────────────────────────────────────
    def queue_size(self) -> int:
        return self._queue.qsize()

    def inflight(self) -> int:
        with self._lock:
            return self._inflight


# ─────────────────────────────────────────────────────────────────────────────
# Real-time process collector
# ─────────────────────────────────────────────────────────────────────────────

class ProcessCollector:
    """Single optimized pipeline:
       - Initial full enumeration via psutil.process_iter (one shot, every process)
       - Continuous diff loop @ 500ms polling psutil PID set
       - WMI Win32_ProcessStartTrace as a second event source for low-latency capture
       - Every NEW pid -> on_new_process callback (caller decides whether to dump)
       - All ENUM pids -> on_snapshot_process callback so UI sees them all at start
    """

    def __init__(
        self,
        on_snapshot_process: Optional[Callable[[ProcessRecord], None]] = None,
        on_new_process: Optional[Callable[[ProcessRecord], None]] = None,
        on_process_terminated: Optional[Callable[[int], None]] = None,
        poll_interval: float = 0.5,
        gather_connections: bool = False,
    ):
        self.on_snapshot_process = on_snapshot_process
        self.on_new_process = on_new_process
        self.on_process_terminated = on_process_terminated
        self.poll_interval = poll_interval
        self.gather_connections = gather_connections

        self._stop_event = threading.Event()
        self._psutil_thread: Optional[threading.Thread] = None
        self._wmi_thread: Optional[threading.Thread] = None
        self._known_pids: Set[int] = set()
        self._parent_lookup: Dict[int, str] = {}
        self._lock = threading.Lock()

    # ── Public ───────────────────────────────────────────────────
    def start(self):
        if self._psutil_thread and self._psutil_thread.is_alive():
            return
        self._stop_event.clear()
        # Seed cpu measurements so first sample is meaningful
        for p in psutil.process_iter(attrs=["pid", "name"]):
            try:
                _ = p.cpu_percent(interval=None)
            except Exception:
                continue
        # Run initial enumeration synchronously so the caller sees every process before returning
        self._initial_enumeration()
        self._psutil_thread = threading.Thread(target=self._psutil_diff_loop, daemon=True, name="spectra-psutil")
        self._psutil_thread.start()
        if WMI_AVAILABLE:
            self._wmi_thread = threading.Thread(target=self._wmi_event_loop, daemon=True, name="spectra-wmi")
            self._wmi_thread.start()

    def stop(self):
        self._stop_event.set()

    def known_pid_count(self) -> int:
        with self._lock:
            return len(self._known_pids)

    # ── Internals ────────────────────────────────────────────────
    def _initial_enumeration(self):
        """One-shot full enumeration."""
        attrs = ["pid", "name", "ppid"]
        records: List[ProcessRecord] = []
        # First build parent name lookup
        parent_lookup: Dict[int, str] = {}
        for p in psutil.process_iter(attrs=attrs):
            try:
                parent_lookup[int(p.info["pid"])] = str(p.info.get("name") or "")
            except Exception:
                continue
        with self._lock:
            self._parent_lookup = parent_lookup
        for p in psutil.process_iter(attrs=["pid"]):
            try:
                pid = int(p.info["pid"])
            except Exception:
                continue
            rec = build_record(pid, parent_lookup, gather_connections=self.gather_connections)
            if rec is None:
                continue
            records.append(rec)
        with self._lock:
            self._known_pids = {r.pid for r in records}
        if self.on_snapshot_process:
            for r in records:
                try:
                    self.on_snapshot_process(r)
                except Exception as exc:
                    logger.debug(f"snapshot callback raised: {exc}")

    def _psutil_diff_loop(self):
        while not self._stop_event.is_set():
            try:
                current = set(psutil.pids())
                with self._lock:
                    new_pids = current - self._known_pids
                    gone_pids = self._known_pids - current
                    self._known_pids = current
                if gone_pids and self.on_process_terminated:
                    for pid in gone_pids:
                        try:
                            self.on_process_terminated(pid)
                        except Exception:
                            continue
                if new_pids:
                    # Refresh parent lookup lazily
                    fresh_lookup = dict(self._parent_lookup)
                    for pid in new_pids:
                        try:
                            fresh_lookup[pid] = psutil.Process(pid).name()
                        except Exception:
                            continue
                    with self._lock:
                        self._parent_lookup = fresh_lookup
                    for pid in new_pids:
                        rec = build_record(pid, fresh_lookup, gather_connections=self.gather_connections)
                        if rec is None:
                            continue
                        if self.on_new_process:
                            try:
                                self.on_new_process(rec)
                            except Exception as exc:
                                logger.debug(f"on_new_process callback raised: {exc}")
            except Exception as exc:
                logger.debug(f"psutil diff loop error: {exc}")
            self._stop_event.wait(self.poll_interval)

    def _wmi_event_loop(self):
        """Secondary WMI Win32_ProcessStartTrace event listener — provides sub-poll latency."""
        try:
            pythoncom.CoInitialize()
            c = wmi.WMI()
            watcher = c.Win32_ProcessStartTrace.watch_for("creation")
            while not self._stop_event.is_set():
                try:
                    evt = watcher(timeout_ms=1000)
                    if evt is None:
                        continue
                    pid = int(evt.ProcessId)
                    with self._lock:
                        if pid in self._known_pids:
                            continue
                        self._known_pids.add(pid)
                    rec = build_record(pid, self._parent_lookup, gather_connections=self.gather_connections)
                    if rec is None:
                        # WMI saw the process but psutil missed it — use bare minimum
                        rec = ProcessRecord(
                            pid=pid,
                            name=getattr(evt, "ProcessName", f"pid_{pid}") or f"pid_{pid}",
                            ppid=int(getattr(evt, "ParentProcessID", 0) or 0),
                            source="wmi-event",
                        )
                        rec.cmdline = str(getattr(evt, "CommandLine", "") or "")
                    if self.on_new_process:
                        try:
                            self.on_new_process(rec)
                        except Exception as exc:
                            logger.debug(f"on_new_process (wmi) callback raised: {exc}")
                except Exception as exc:
                    if "timed out" in str(exc).lower():
                        continue
                    logger.debug(f"wmi event loop: {exc}")
        except Exception as exc:
            logger.warning(f"wmi event listener unavailable: {exc}")
        finally:
            try:
                pythoncom.CoUninitialize()
            except Exception:
                pass


# ─────────────────────────────────────────────────────────────────────────────
# Session controller
# ─────────────────────────────────────────────────────────────────────────────

class ScanSession:
    """Top-level orchestrator. Wires Collector + DumpPool together.

    Lifecycle:
      session.start(...)   -> begin collection and dumping
      session.stop()        -> stop collector immediately, drain dump queue, fire on_finalize
      session.force_stop()  -> hard stop (only on shutdown)
    """

    def __init__(
        self,
        procdump_exe: str,
        dumps_dir: Path,
        max_workers: int = 4,
        dump_timeout: int = 60,
        on_snapshot_process: Optional[Callable[[ProcessRecord], None]] = None,
        on_new_process: Optional[Callable[[ProcessRecord], None]] = None,
        on_dump_complete: Optional[Callable[[Dict[str, Any]], None]] = None,
        on_process_terminated: Optional[Callable[[int], None]] = None,
        on_finalize: Optional[Callable[[], None]] = None,
    ):
        self.collector = ProcessCollector(
            on_snapshot_process=self._handle_snapshot,
            on_new_process=self._handle_new,
            on_process_terminated=on_process_terminated,
        )
        self.pool = DumpWorkerPool(
            procdump_exe=procdump_exe,
            dumps_dir=dumps_dir,
            max_workers=max_workers,
            dump_timeout=dump_timeout,
            on_dump_complete=on_dump_complete,
            on_finalize=on_finalize,
        )
        self._user_on_snapshot = on_snapshot_process
        self._user_on_new = on_new_process
        self._auto_dump = True
        self._active = False

    def start(self, auto_dump: bool = False):
        if self._active:
            return
        self._auto_dump = auto_dump
        self._active = True
        self.pool.start()
        # Collector start does initial enum synchronously -> ensures every process is queued before returning
        self.collector.start()

    def stop(self):
        if not self._active:
            return
        self._active = False
        self.collector.stop()
        self.pool.stop()  # drain pending dumps then finalize

    def force_stop(self):
        self._active = False
        self.collector.stop()
        self.pool.force_stop()

    def is_active(self) -> bool:
        return self._active

    def dump_process(self, record: ProcessRecord) -> bool:
        """Manually dump a specific process on demand."""
        if not self._active:
            return False
        return self.pool.submit(record)

    def _handle_snapshot(self, record: ProcessRecord):
        if self._user_on_snapshot:
            try:
                self._user_on_snapshot(record)
            except Exception:
                pass
        if self._auto_dump:
            self.pool.submit(record)

    def _handle_new(self, record: ProcessRecord):
        if self._user_on_new:
            try:
                self._user_on_new(record)
            except Exception:
                pass
        if self._auto_dump and self._active:
            self.pool.submit(record)
