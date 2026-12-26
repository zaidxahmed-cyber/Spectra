"""
Save the evidence of ordinary programs and of paused harmless programs in attacked states, to try the prompts on.

    python tests/collect_cases.py <folder>

Every program is started under Explorer, as when a user starts it. No dump is kept.
"""
import json
import sys
import tempfile
import time
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from altered_process import PING, RWX, RX, Paused  # noqa: E402
from benign_survey import PS, S32, ordinary  # noqa: E402
from server import acquisition, launch  # noqa: E402
from server.pipeline import dump_checks, evidence as ev  # noqa: E402
from server.pipeline.minidump import Minidump  # noqa: E402
from server.pipeline.pe_image import exports  # noqa: E402

FILLER = bytes(range(1, 256)) * 16
SHELLCODE = b"\xfc\x48\x83\xe4\xf0\xe8" + FILLER


def main_module(target, folder):
    path = acquisition.dump_process(target.pid, folder / "before.dmp")["path"]
    with Minidump(path) as dump:
        peb = next(dump.number(t.teb + 0x60, 8) for t in dump.threads if dump.number(t.teb + 0x60, 8))
        return dump.modules[0].base, peb, {m.name: m for m in dump.modules}


def whole_program(target, folder):
    target.allocate(Path(PING).read_bytes(), RX)


def whole_program_writable(target, folder):
    target.allocate(Path(PING).read_bytes(), RWX)


def shellcode(target, folder):
    target.allocate(SHELLCODE, RX)


def thread(target, folder):
    target.paused_thread_at(target.allocate(FILLER, RX))


def code_overwritten(target, folder):
    target.write(main_module(target, folder)[0] + 0x1000, FILLER[:2048])


def image_replaced(target, folder):
    peb = main_module(target, folder)[1]
    target.write(peb + 0x10, target.allocate(Path(PING).read_bytes(), RX).to_bytes(8, "little"), already_writable=True)


def amsi_off(target, folder):
    amsi = main_module(target, folder)[2]["amsi.dll"]
    scan = dict(exports(dump_checks._open_file(amsi.path, True, 1 << 30)))["AmsiScanBuffer"]
    target.write(amsi.base + scan, b"\xc3")


def altered(folder):
    script = folder / "wait.vbs"
    script.write_text("WScript.Sleep 6000000")
    shell = [PS, "-NoProfile", "-Command", "Get-Process | Out-Null; Start-Sleep 6000"]
    return [
        ("Notepad, second program in memory", [S32 + "notepad.exe"], whole_program),
        ("Character map, shellcode start", [S32 + "charmap.exe"], shellcode),
        ("Command prompt, thread in private memory", [S32 + "cmd.exe"], thread),
        ("Script host, second program in memory", [S32 + "wscript.exe", str(script)], whole_program_writable),
        ("PowerShell, AMSI switched off", shell, amsi_off),
        ("Notepad, own code overwritten", [S32 + "notepad.exe"], code_overwritten),
        ("PowerShell, shellcode start", shell, shellcode),
        ("Character map, image replaced", [S32 + "charmap.exe"], image_replaced),
        ("Python, shellcode start", [sys.executable, "-c", "import time; time.sleep(6000)"], shellcode),
        ("Registry editor, second program in memory", ["C:\\Windows\\regedit.exe"], whole_program),
    ]


def save(out, title, truth, pid, folder):
    process = ev.process_metadata(pid)
    signature = ev.signature(process["path"])
    dump = acquisition.dump_process(pid, folder / "p.dmp")
    record = {"title": title, "truth": truth, "process": process, "signature": signature,
              "triage": ev.triage_result(process, signature["status"]), "dump": dump, "process_running": True,
              "memory_image": {"usable": False, "problem": "no full memory image was taken"},
              "checks": ev.run_checks(pid, dump=dump, process_name=process["name"])}
    raised = [f"{f['severity']} {f['reason']}" for c in record["checks"].values() for f in c["findings"] if f["severity"] in ("HIGH", "MEDIUM")]
    print(f"{truth:8} {title:42} {process['name']} under {process.get('parent_name')}: {raised or 'nothing'}", flush=True)
    number = len(list(out.glob("*.json")))
    (out / f"{number:02}_{truth}.json").write_text(json.dumps(record, default=str), encoding="utf-8")


def main() -> int:
    out, folder = Path(sys.argv[1]).resolve(), Path(tempfile.mkdtemp())
    out.mkdir(parents=True, exist_ok=True)
    started = {title: launch.start(command)["pid"] for title, command in ordinary(folder).items()}
    time.sleep(30)
    for title, pid in started.items():
        try:
            save(out, title, "ordinary", pid, folder)
        except (acquisition.AcquisitionError, psutil.Error) as exc:
            print(f"skipped  {title}: {str(exc)[:150]}")
    for title, command, change in altered(folder):
        with Paused(command) as target:
            change(target, folder)
            save(out, title, "altered", target.pid, folder)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
