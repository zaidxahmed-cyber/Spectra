"""The two memory checks on real dumps of real Windows programs, unchanged and altered."""

import subprocess
import sys
import time

import pytest

if sys.platform != "win32":
    pytest.skip("needs Windows", allow_module_level=True)

from altered_process import PING, RWX, RX, Paused
from server import acquisition
from server.pipeline import checks, dump_checks
from server.pipeline.minidump import Minidump
from server.pipeline.pe_image import exports

POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
FILLER = bytes(range(1, 256)) * 16


def look(target, tmp_path):
    dump = acquisition.dump_process(target.pid, tmp_path / "p.dmp")
    out = {}
    for name in ("spectra_codeinjection", "spectra_hollowing"):
        record = checks.run_check(name, target.pid, dump=dump["path"], process_name=target.name, allow_live=False)
        assert record["status"] == "ok" and record["source"] == "process_dump", record
        out[name[8:]] = [f for f in record["findings"] if f["severity"] in ("HIGH", "MEDIUM")]
        print(f"\n{name} {record['duration_s']} s", *[f"  [{f['severity']}] {f['reason']} | {f['detail'][:90]}" for f in record["findings"]], sep="\n")
    return out


@pytest.fixture
def ping():
    with Paused([PING, "-n", "300", "127.0.0.1"]) as target:
        yield target


@pytest.mark.parametrize("name, method", acquisition.DUMP_METHODS[:2])
def test_every_dump_method_gives_what_the_checks_need(ping, tmp_path, monkeypatch, name, method):
    monkeypatch.setattr(acquisition, "DUMP_METHODS", ((name, method),))
    found = look(ping, tmp_path)
    assert found == {"codeinjection": [], "hollowing": []}
    with Minidump(str(tmp_path / "p.dmp")) as dump:
        assert dump.regions and "ping" in dump.peb()["path"].lower()


def test_the_last_dump_method_says_what_it_cannot_show(ping, tmp_path, monkeypatch):
    """comsvcs.dll writes no list of memory regions, so injection cannot be judged from its dump."""
    monkeypatch.setattr(acquisition, "DUMP_METHODS", acquisition.DUMP_METHODS[2:])
    dump = acquisition.dump_process(ping.pid, tmp_path / "p.dmp")["path"]
    records = [checks.run_check(f"spectra_{n}", ping.pid, dump=dump, allow_live=False) for n in ("codeinjection", "hollowing")]
    assert records[0]["status"] == "not_run" and "memory regions" in records[0]["fallback_reason"], records[0]
    assert records[1]["status"] == "ok" and records[1]["source"] == "process_dump", records[1]


def test_filled_writable_code_memory(ping, tmp_path):
    ping.allocate(FILLER, RWX)
    assert [f["severity"] for f in look(ping, tmp_path)["codeinjection"]] == ["MEDIUM"]


def test_shellcode_start(ping, tmp_path):
    ping.allocate(b"\xfc\x48\x83\xe4\xf0\xe8" + FILLER, RX)
    found = look(ping, tmp_path)["codeinjection"]
    assert found[0]["severity"] == "HIGH" and "shellcode" in found[0]["reason"]


def test_whole_program_in_private_memory(ping, tmp_path):
    ping.allocate(open(PING, "rb").read(), RX)
    found = look(ping, tmp_path)["codeinjection"]
    assert found[0]["severity"] == "HIGH" and "whole program" in found[0]["reason"]


def test_32_bit_program(tmp_path):
    with Paused([PING.replace("System32", "SysWOW64"), "-n", "300", "127.0.0.1"]) as target:
        assert look(target, tmp_path) == {"codeinjection": [], "hollowing": []}
        target.allocate(open(PING, "rb").read(), RX)
        assert look(target, tmp_path)["codeinjection"][0]["severity"] == "HIGH"


def test_thread_in_private_memory(ping, tmp_path):
    ping.paused_thread_at(ping.allocate(FILLER, RX))
    found = look(ping, tmp_path)["codeinjection"]
    assert found[0]["severity"] == "HIGH" and "thread" in found[0]["reason"].lower()


def _main(tmp_path, target):
    path = acquisition.dump_process(target.pid, tmp_path / "before.dmp")["path"]
    with Minidump(path) as dump:
        peb = next(dump.number(t.teb + 0x60, 8) for t in dump.threads if dump.number(t.teb + 0x60, 8))
        return dump.modules[0].base, peb


def test_program_code_overwritten(ping, tmp_path):
    base, _ = _main(tmp_path, ping)
    ping.write(base + 0x1000, FILLER[:2048])
    found = look(ping, tmp_path)["hollowing"]
    assert found and found[0]["severity"] == "HIGH" and "differ" in found[0]["reason"]


def test_image_base_points_to_private_memory(ping, tmp_path):
    _, peb = _main(tmp_path, ping)
    ping.write(peb + 0x10, ping.allocate(open(PING, "rb").read(), RX).to_bytes(8, "little"), already_writable=True)
    found = look(ping, tmp_path)["hollowing"]
    assert found and found[0]["severity"] == "HIGH" and "not backed by a file" in found[0]["reason"]


def test_powershell_clean_then_amsi_overwritten_and_memory_added(tmp_path):
    """PowerShell makes code at run time, so this also shows that its own memory is not mistaken for injection."""
    with Paused([POWERSHELL, "-NoProfile", "-Command", "Get-Process | Out-Null; Start-Sleep 300"]) as target:
        assert look(target, tmp_path) == {"codeinjection": [], "hollowing": []}
        with Minidump(str(tmp_path / "p.dmp")) as dump:
            amsi = next(m for m in dump.modules if m.name == "amsi.dll")
        scan = dict(exports(dump_checks._open_file(amsi.path, True, 1 << 30)))["AmsiScanBuffer"]
        target.write(amsi.base + scan, b"\xc3")
        target.allocate(FILLER, RWX)
        found = look(target, tmp_path)["codeinjection"]
        assert {f["severity"] for f in found} == {"HIGH", "MEDIUM"} and any("AmsiScanBuffer" in f["reason"] for f in found)
