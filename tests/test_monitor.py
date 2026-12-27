"""Process list and scan control (report: FR-1.1, FR-1.2, FR-1.5, FR-1.6, TC-006)."""

import os
import subprocess
import sys
import time

from server import monitor as monitor_module
from server.monitor import ProcessMonitor


def sleeper():
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])


def wait_for(condition, seconds=8):
    end = time.time() + seconds
    while time.time() < end:
        if condition():
            return True
        time.sleep(0.05)
    return False


def test_lists_starts_and_exits():
    found = []
    monitor = ProcessMonitor(on_new=found.append)
    started = time.time()
    monitor.start()
    assert time.time() - started < 5  # NFR-PERF-1
    me = monitor.get(os.getpid())
    assert me["ppid"] == os.getppid() and me["path"] and me["owner"] and me["memoryUsage"] > 0
    assert me["classification"] in ("benign", "unknown", "suspicious", "potentially_malicious") and not found
    child = sleeper()
    try:
        assert wait_for(lambda: any(r["pid"] == child.pid and r["isNewProcess"] for r in found))
    finally:
        child.kill()
        child.wait()
    assert wait_for(lambda: monitor.get(child.pid)["status"] == "exited")
    monitor.stop()


def test_stop_is_final_until_started_again(monkeypatch):
    monkeypatch.setattr(monitor_module, "REFRESH_S", 0.1)
    events = []
    monitor = ProcessMonitor(on_new=events.append, on_refresh=events.append)
    monitor.start()
    assert wait_for(lambda: events)
    monitor.stop()
    before, count = {p["pid"] for p in monitor.processes()}, len(events)
    child = sleeper()
    try:
        time.sleep(1.5)
        assert len(events) == count and {p["pid"] for p in monitor.processes()} == before and not monitor.running
        monitor.start()
        assert monitor.running and monitor.get(child.pid)
        monitor.stop()
    finally:
        child.kill()
        child.wait()


def test_a_reused_pid_becomes_a_new_record():
    monitor = ProcessMonitor()
    monitor.start()
    monitor.stop()
    pid = os.getpid()

    class Other:
        def __ne__(self, other):
            return True
        __eq__ = lambda self, other: False  # noqa: E731
    monitor._records[pid]["name"] = "old program"
    monitor._handles[pid] = Other()
    monitor.start()
    assert monitor.get(pid)["name"] != "old program"
    monitor.stop()


def test_signatures_arrive_one_by_one_and_failures_are_tried_again(monkeypatch):
    calls = []

    def answers(paths):
        calls.append(list(paths))
        for path in paths:
            if len(calls) > 1 or path == sys.executable:
                yield path, {"status": "Signed", "signer": "x"}
    monkeypatch.setattr(monitor_module.evidence, "iter_signatures", answers)
    monitor = ProcessMonitor()
    monitor.start()
    try:
        assert wait_for(lambda: all(p["digitalSignature"] == "Signed" for p in monitor.processes() if os.path.isabs(p["path"])))
        assert len(calls) > 1
    finally:
        monitor.stop()


def test_spectra_does_not_flag_itself():
    record = {"name": "a1.exe", "path": "C:\\Users\\x\\Downloads\\a1.exe", "cpuUsage": 99, "memoryUsage": 999, "networkConnections": [],
              "digitalSignature": "Unknown"}
    assert monitor_module.score(dict(record))["suspicionScore"] > 0
    assert monitor_module.score({**record, "isSpectra": True})["suspicionScore"] == 0
    monitor = ProcessMonitor()
    monitor.start()
    monitor.stop()
    assert monitor.get(os.getpid())["isSpectra"]
    assert not monitor.get(1)["isSpectra"] if os.getpid() != 1 and os.name != "nt" else True
