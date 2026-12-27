"""What only a real Windows can show: DPAPI, signatures, start events, dumps and one benign sample end to end."""

import csv
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("needs Windows", allow_module_level=True)

from server import acquisition, config, keystore
from server.monitor import ProcessMonitor
from server.pipeline import checks, evidence

ROOT = Path(__file__).resolve().parents[1]
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def wait_for(condition, seconds):
    deadline = time.time() + seconds
    while time.time() < deadline:
        value = condition()
        if value:
            return value
        time.sleep(0.2)
    return None


@pytest.fixture
def program():
    """A harmless signed program that only waits."""
    process = subprocess.Popen([POWERSHELL, "-NoProfile", "-Command", "Start-Sleep 300"])
    time.sleep(2)
    yield process
    process.kill()


def test_key_is_encrypted_and_read_back(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "ANALYSIS_DIR", tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    keystore.save("openai", "sk-test-1234567890")
    raw = (tmp_path / "config" / "openai_api.bin").read_text()
    assert "sk-test" not in raw and "c2stdGVzd" not in raw
    assert keystore.load("openai") == "sk-test-1234567890"


def test_signatures(tmp_path):
    unsigned = tmp_path / "ünsigned [1].exe"
    unsigned.write_bytes(b"MZ not a program")
    found = evidence.signatures([POWERSHELL, r"C:\Windows\System32\svchost.exe", str(unsigned)])
    assert found[POWERSHELL]["status"] == "Signed"
    assert "Microsoft" in found[POWERSHELL]["signer"]
    assert found[r"C:\Windows\System32\svchost.exe"]["status"] == "Signed"
    assert found[str(unsigned)]["status"] != "Signed"


def test_monitor_lists_and_finds_new_programs():
    seen = []
    monitor = ProcessMonitor(on_new=seen.append)
    started = time.perf_counter()
    monitor.start()
    assert time.perf_counter() - started < 5  # NFR-PERF-1
    try:
        assert any(p["name"].lower() == "svchost.exe" for p in monitor.processes())
        process = subprocess.Popen(["ping", "-n", "8", "127.0.0.1"], stdout=subprocess.DEVNULL)
        record = wait_for(lambda: next((r for r in seen if r["pid"] == process.pid), None), 5)
        assert record and record["name"].lower() == "ping.exe" and "-n" in record["commandLine"]
        assert wait_for(lambda: monitor.get(process.pid)["digitalSignature"] == "Signed", 60)
        assert wait_for(lambda: monitor.get(process.pid)["status"] == "exited", 20)
    finally:
        monitor.stop()


@pytest.mark.parametrize("name, method", acquisition.DUMP_METHODS)
def test_each_dump_method(program, tmp_path, monkeypatch, name, method):
    monkeypatch.setattr(acquisition, "DUMP_METHODS", ((name, method),))
    dump = acquisition.dump_process(program.pid, tmp_path / "with space" / "p.dmp")
    assert dump["method"] == name and dump["size"] > 1_000_000 and len(dump["sha256"]) == 64
    assert Path(dump["path"]).read_bytes()[:4] == b"MDMP"


def test_live_checks(program):
    for name in checks.SPECTRA_CHECKS:
        record = checks.run_check(name, program.pid)
        assert record["status"] == "ok" and record["source"] == "live_host", record


def test_the_signature_column_is_filled():
    """On a real PC every row once stayed Unknown."""
    monitor = ProcessMonitor()
    monitor.start()
    try:
        def missing():
            return [p for p in monitor.processes() if p["status"] == "running" and "\\" in p["path"] and p["digitalSignature"] == "Unknown"]
        started = time.perf_counter()
        done = wait_for(lambda: not missing(), 240)
        rows = [p for p in monitor.processes() if "\\" in p["path"]]
        print(f"\n{len(rows)} rows, {len({p['path'] for p in rows})} files, {time.perf_counter() - started:.0f} s")
        assert done, sorted({p["path"] for p in missing()})
        assert sum(p["digitalSignature"] == "Signed" for p in rows) > len(rows) / 2
        me = monitor.get(os.getpid())
        assert me["isSpectra"] and me["suspicionScore"] == 0
    finally:
        monitor.stop()


def test_benign_sample_end_to_end(model, tmp_path):
    fields = (ROOT / "eval" / "manifest_template.csv").read_text().splitlines()[0].split(",")
    manifest = tmp_path / "manifest.csv"
    with manifest.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fields)
        writer.writeheader()
        writer.writerow({"sample_id": "B01", "label": "benign", "category": "Legitimate PowerShell",
                         "launch_command": f'{POWERSHELL} -NoProfile -Command "Start-Sleep 120"'})
    runs = tmp_path / "runs"

    def step(*args):
        done = subprocess.run([sys.executable, str(ROOT / "tools" / "spectra_eval.py"), *args], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=400)
        assert done.returncode == 0, done.stdout + done.stderr
        return done.stdout

    step("collect", "--manifest", str(manifest), "--sample", "B01", "--run", "1", "--network", "live", "--observe", "10", "--out", str(runs))
    saved = json.loads(next(runs.rglob("evidence.json")).read_text(encoding="utf-8"))
    assert saved["process"]["name"].lower() == "powershell.exe"
    assert saved["signature"]["status"] == "Signed"
    assert saved["dump"]["size"] > 1_000_000
    for name in ("spectra_codeinjection", "spectra_hollowing"):
        check = saved["checks"][name]
        assert check["source"] == "process_dump" and not [f for f in check["findings"] if f["severity"] in ("HIGH", "MEDIUM")], check
    step("judge", "--runs", str(runs), "--provider", "local", "--model", "fake", "--base-url", model.url, "--repeats", "1")
    step("report", "--runs", str(runs))
    assert "B01" in (runs / "report.md").read_text(encoding="utf-8")
