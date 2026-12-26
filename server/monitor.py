"""
Watches every process on the computer.

A new process is seen in two ways: a comparison of the process list twice a
second, and WMI start events, which also catch programs that end at once (WMI
events need administrator rights). A slower loop refreshes CPU, memory and
connections and scores every process again with server/pipeline/triage.py.
"""

import logging
import os
import threading
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Set

import psutil

from server import config
from server.pipeline import evidence, triage

try:
    import pythoncom
    import wmi
except ImportError:  # not Windows, or the packages are missing
    wmi = None

logger = logging.getLogger(__name__)

POLL_S = 0.5
REFRESH_S = 3.0
SIGNATURE_BATCH, SIGNATURE_TRIES = 40, 3
MAX_ENDED = 500
CRITERIA = {"unusual_name": "Unusual name", "high_resource_usage": "High resource usage",
            "unusual_network_activity": "Network activity"}

Record = Dict[str, Any]


def now() -> str:
    return datetime.now().isoformat()


def _connections_by_pid() -> Dict[int, List[Dict[str, str]]]:
    """One system-wide query. Asking per process is far slower."""
    found: Dict[int, List[Dict[str, str]]] = {}
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.pid:
                found.setdefault(c.pid, []).append({
                    "local": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                    "remote": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "", "status": c.status or ""})
    except (psutil.Error, OSError) as exc:
        logger.debug("connections could not be listed: %s", exc)
    return found


def own_processes() -> Set[int]:
    """SPECTRA itself: this process, the launcher above it (START.bat, the Python of .venv) and everything below it."""
    me = psutil.Process()
    found = {me.pid}
    try:
        found |= {child.pid for child in me.children(recursive=True)}
        for parent in me.parents():
            if not (evidence._get(parent, "exe").lower().startswith(str(config.PROJECT_ROOT).lower())
                    or "start.bat" in " ".join(evidence._get(parent, "cmdline", [])).lower() or evidence._get(parent, "exe") == me.exe()):
                break
            found.add(parent.pid)
    except psutil.Error:
        pass
    return found


def score(record: Record) -> Record:
    """Add score, criteria and risk band to a record. SPECTRA's own processes are listed but never flagged."""
    if record.get("isSpectra"):
        record.update(suspicionScore=0, triggeredCriteria=[], classification="benign")
        return record
    result = triage.score(record["name"], record["path"], record["cpuUsage"], record["memoryUsage"], record["networkConnections"])
    record["suspicionScore"] = result["score"]
    record["triggeredCriteria"] = [CRITERIA[name] for name, hit in result["criteria"].items() if hit]
    record["classification"] = triage.band(result["score"], record["path"], record["digitalSignature"])
    if result["flagged"]:
        record.setdefault("flaggedAt", now())
    return record


class ProcessMonitor:
    """Callbacks run on the monitor's threads. None of them runs after stop() has returned."""

    def __init__(self, on_new: Callable[[Record], None] = lambda r: None,
                 on_refresh: Callable[[List[Record]], None] = lambda r: None):
        self._on_new, self._on_refresh = on_new, on_refresh
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._threads: List[threading.Thread] = []
        self._records: Dict[int, Record] = {}
        self._handles: Dict[int, psutil.Process] = {}
        self._signatures: Dict[str, str] = {}
        self._signature_tries: Dict[str, int] = {}
        self._own: Set[int] = set()

    # ── control ──────────────────────────────────────────────────────────────

    @property
    def running(self) -> bool:
        return bool(self._threads) and not self._stop.is_set()

    def start(self) -> None:
        """List every process, then keep watching. Does nothing if already running."""
        with self._lock:
            if self.running:
                return
            self._stop = threading.Event()
            self._scan(first=not self._records)
            loops = [self._watch_list, self._refresh_loop, self._signature_loop] + ([self._watch_wmi] if wmi else [])
            self._threads = [threading.Thread(target=loop, args=(self._stop,), daemon=True) for loop in loops]
            for thread in self._threads:
                thread.start()

    def stop(self) -> None:
        # Taking the lock means that no thread is in the middle of a change.
        with self._lock:
            self._stop.set()
            self._threads = []

    def clear(self) -> None:
        with self._lock:
            self.stop()
            self._records.clear()
            self._handles.clear()

    # ── reading ──────────────────────────────────────────────────────────────

    def processes(self) -> List[Record]:
        with self._lock:
            return [dict(r) for r in self._records.values()]

    def get(self, pid: int) -> Optional[Record]:
        with self._lock:
            return dict(self._records[pid]) if pid in self._records else None

    # ── collecting ───────────────────────────────────────────────────────────

    def _describe(self, proc: psutil.Process, connections: List[Dict[str, str]], names: Dict[int, str]) -> Record:
        get = evidence._get
        with proc.oneshot():
            created, ppid, memory = proc.create_time(), get(proc, "ppid", 0), get(proc, "memory_info", None)
            path = get(proc, "exe")
            record = {
                "pid": proc.pid, "name": proc.name(), "path": path, "commandLine": " ".join(get(proc, "cmdline", [])),
                "ppid": ppid, "parentName": names.get(ppid, ""), "owner": get(proc, "username", "N/A"),
                "cpuUsage": 0.0, "memoryUsage": round(memory.rss / 1048576, 1) if memory else 0.0,
                "createTime": datetime.fromtimestamp(created).isoformat(), "networkConnections": connections,
                "digitalSignature": self._signatures.get(path, "Unknown"), "status": "running",
                "firstSeenAt": now(), "isNewProcess": False, "isSpectra": proc.pid in self._own,
            }
        proc.cpu_percent(None)  # the first call only starts the measurement
        return score(record)

    def _add(self, proc: psutil.Process, connections: List[Dict[str, str]], names: Dict[int, str], new: bool) -> Optional[Record]:
        try:
            record = self._describe(proc, connections, names)
        except psutil.Error:
            return None
        record["isNewProcess"] = new
        self._records[proc.pid], self._handles[proc.pid] = record, proc
        return dict(record)

    def _scan(self, first: bool) -> List[Record]:
        """Compare the process list with the known one. The caller holds the lock."""
        live = {proc.pid: proc for proc in psutil.process_iter() if proc.pid}
        # process_iter returns another object when Windows gave the PID to another program.
        fresh = [p for pid, p in live.items() if self._handles.get(pid) != p]
        for pid, record in self._records.items():
            if pid not in live and record["status"] != "exited":
                record.update(status="exited", cpuUsage=0.0, exitedAt=now())
                self._handles.pop(pid, None)
        ended = [pid for pid, r in self._records.items() if r["status"] == "exited"]
        # Oldest first and unflagged before flagged, so that a scan of many hours does not grow without end.
        for pid in sorted(ended, key=lambda p: (self._records[p]["suspicionScore"] > 0, self._records[p].get("exitedAt") or ""))[:max(0, len(ended) - MAX_ENDED)]:
            del self._records[pid]
        if not fresh:
            return []
        self._own = own_processes()
        connections = _connections_by_pid()
        names = {pid: r["name"] for pid, r in self._records.items()}
        names.update({p.pid: evidence._get(p, "name") for p in fresh})
        added = [self._add(p, connections.get(p.pid, []), names, new=not first) for p in fresh]
        return [record for record in added if record]

    def _watch_list(self, stop: threading.Event) -> None:
        while not stop.wait(POLL_S):
            with self._lock:
                if stop.is_set():
                    return
                try:
                    added = self._scan(first=False)
                except psutil.Error as exc:
                    logger.warning("process list could not be read: %s", exc)
                    continue
                for record in added:
                    self._on_new(record)

    def _watch_wmi(self, stop: threading.Event) -> None:
        pythoncom.CoInitialize()
        try:
            watcher = wmi.WMI().Win32_ProcessStartTrace.watch_for()
            while not stop.is_set():
                try:
                    event = watcher(timeout_ms=1000)
                except wmi.x_wmi_timed_out:
                    continue
                self._started(int(event.ProcessID), str(event.ProcessName or ""), int(event.ParentProcessID or 0), stop)
        except Exception as exc:  # no administrator rights, or WMI is broken
            logger.warning("WMI start events are not available, the process list is compared instead: %s", exc)
        finally:
            pythoncom.CoUninitialize()

    def _started(self, pid: int, name: str, ppid: int, stop: threading.Event) -> None:
        with self._lock:
            known = self._records.get(pid)
            if stop.is_set() or (known and known["status"] == "running"):
                return
            self._own = own_processes()
            names = {p: r["name"] for p, r in self._records.items()}
            try:
                record = self._add(psutil.Process(pid), [], names, new=True)
            except psutil.Error:
                record = None
            if record is None:
                # It ended before it could be read. WMI still knows its name and parent.
                self._records[pid] = score({
                    "pid": pid, "name": name, "path": "", "commandLine": "", "ppid": ppid, "parentName": names.get(ppid, ""),
                    "owner": "N/A", "cpuUsage": 0.0, "memoryUsage": 0.0, "createTime": None, "networkConnections": [],
                    "digitalSignature": "Unknown", "status": "exited", "firstSeenAt": now(), "isNewProcess": True,
                    "isSpectra": pid in self._own or ppid in self._own})
                record = dict(self._records[pid])
            self._on_new(record)

    def _refresh_loop(self, stop: threading.Event) -> None:
        while not stop.wait(REFRESH_S):
            connections = _connections_by_pid()
            with self._lock:
                handles = dict(self._handles)
            measured: Dict[int, Any] = {}
            for pid, proc in handles.items():
                try:
                    # 100 means one full core. Processes that use more are cut to 100, as in evidence.py.
                    measured[pid] = (round(min(100.0, proc.cpu_percent(None)), 1), round(proc.memory_info().rss / 1048576, 1))
                except psutil.Error:
                    continue
            with self._lock:
                if stop.is_set():
                    return
                for pid, (cpu, memory) in measured.items():
                    record = self._records.get(pid)
                    if record and self._handles.get(pid) == handles[pid]:
                        record.update(cpuUsage=cpu, memoryUsage=memory, networkConnections=connections.get(pid, []),
                                      digitalSignature=self._signatures.get(record["path"], "Unknown"))
                        score(record)
                self._on_refresh(self.processes())

    def _signature_loop(self, stop: threading.Event) -> None:
        """Signatures take time to check, so they arrive after the process itself, the riskiest processes first."""
        while not stop.wait(0.5):
            with self._lock:
                waiting = sorted((r for r in self._records.values() if os.path.isabs(r["path"]) and r["path"] not in self._signatures
                                  and self._signature_tries.get(r["path"], 0) < SIGNATURE_TRIES), key=lambda r: -r["suspicionScore"])
                wanted = list(dict.fromkeys(r["path"] for r in waiting))[:SIGNATURE_BATCH]
                for path in wanted:
                    self._signature_tries[path] = self._signature_tries.get(path, 0) + 1
            for path, result in evidence.iter_signatures(wanted):
                if stop.is_set():
                    return
                if result["status"] == "Unknown":
                    continue
                with self._lock:
                    self._signatures[path] = result["status"]
                    for record in self._records.values():
                        if record["path"] == path:
                            record["digitalSignature"] = result["status"]
                            score(record)
