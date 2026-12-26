"""
Runs the checks on ordinary programs and on everything else that is running, and prints each alarm.

    python tests/benign_survey.py [report.md]

Every HIGH or MEDIUM line is a false alarm, unless the computer really is infected.
"""
import base64
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from server import acquisition  # noqa: E402
from server.pipeline import baselines, checks, evidence, triage  # noqa: E402

PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
S32 = "C:\\Windows\\System32\\"


def encoded(command):
    return base64.b64encode(command.encode("utf-16-le")).decode()


def ordinary(folder):
    script, page, download = folder / "a.vbs", folder / "a.hta", folder / "Downloads"
    script.write_text("WScript.Sleep 600000")
    page.write_text("<html><head><title>x</title><hta:application windowState='minimize'></head><body>hello</body></html>")
    download.mkdir()
    shutil.copy(S32 + "PING.EXE", download / "tool.exe")
    wait = "; Start-Sleep 600"
    rows = {
        "Notepad": [S32 + "notepad.exe"],
        "Command prompt": [S32 + "cmd.exe", "/k", "dir"],
        "Ping in a user folder": [str(download / "tool.exe"), "-n", "600", "127.0.0.1"],
        "PowerShell idle": [PS, "-NoProfile", "-Command", "Start-Sleep 600"],
        "PowerShell inventory": [PS, "-NoProfile", "-Command", "Get-Process | Sort CPU | Out-Null; Get-Service | Out-Null; Get-CimInstance Win32_OperatingSystem | Out-Null" + wait],
        "PowerShell event log": [PS, "-NoProfile", "-Command", "Get-WinEvent -LogName System -MaxEvents 200 | Out-Null" + wait],
        "PowerShell registry read": [PS, "-NoProfile", "-Command", "Get-ChildItem HKLM:\\SOFTWARE -Recurse -Depth 1 -ea 0 | Out-Null" + wait],
        "PowerShell file hashes": [PS, "-NoProfile", "-Command", "Get-ChildItem C:\\Windows\\*.exe | Get-FileHash | Out-Null" + wait],
        "PowerShell compiles C#": [PS, "-NoProfile", "-Command", "Add-Type 'public class A { public static int B() { return 1; } }'; [A]::B()" + wait],
        "PowerShell encoded command": [PS, "-NoProfile", "-EncodedCommand", encoded("Get-Service | Out-Null" + wait)],
        "PowerShell 7": [shutil.which("pwsh") or "", "-NoProfile", "-Command", "Get-Process | Out-Null" + wait],
        "VBScript": [S32 + "wscript.exe", str(script)],
        "HTML application": [S32 + "mshta.exe", str(page)],
        "WMI console": [S32 + "wbem\\WMIC.exe"],
        "Registry editor": ["C:\\Windows\\regedit.exe"],
        "Task manager": [S32 + "Taskmgr.exe"],
        "Management console": [S32 + "mmc.exe"],
        "Explorer window": ["C:\\Windows\\explorer.exe", "C:\\Windows"],
        "32-bit command prompt": ["C:\\Windows\\SysWOW64\\cmd.exe", "/k", "dir"],
        "32-bit PowerShell": [PS.replace("System32", "SysWOW64"), "-NoProfile", "-Command", "Get-Process | Out-Null" + wait],
        "Python": [sys.executable, "-c", "import ctypes, ssl, time; time.sleep(600)"],
        "Node.js": [shutil.which("node") or "", "-e", "let s=0; for (let i=0;i<5e7;i++) s+=i%7; setTimeout(()=>{}, 600000)"],
        "Java": [shutil.which("jshell") or ""],
        "Git Bash": ["C:\\Program Files\\Git\\bin\\bash.exe", "-c", "sleep 600"],
        "Edge": ["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "--no-first-run", f"--user-data-dir={folder / 'edge'}", "about:blank"],
        "Chrome": ["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "--no-first-run", f"--user-data-dir={folder / 'chrome'}", "about:blank"],
        "Firefox": ["C:\\Program Files\\Mozilla Firefox\\firefox.exe", "-no-remote", "-profile", str(folder / "firefox"), "about:blank"],
    }
    (folder / "firefox").mkdir()
    return {name: command for name, command in rows.items() if command[0] and os.path.exists(command[0])}


def examine(pid, folder, signed):
    process = evidence.process_metadata(pid, cpu_seconds=0, with_modules=False)
    path = folder / "p.dmp"
    dump = acquisition.dump_process(pid, path)
    found = evidence.run_checks(pid, dump=dump, process_name=process["name"])
    path.unlink()
    sign = signed.setdefault(process["path"], evidence.signature(process["path"])) if process["path"] not in signed else signed[process["path"]]
    alarms = [(name[8:], f["severity"], f["reason"], str(f.get("detail", ""))[:110]) for name, r in found.items() for f in r["findings"] if f["severity"] in ("HIGH", "MEDIUM")]
    broken = [f"{name}: {r['error'] or r['fallback_reason']}" for name, r in found.items() if r["status"] != "ok" or r["proxy"]]
    scored = triage.score(process["name"], process["path"], process["cpu_percent"], process["memory_mb"], process["connections"])
    return {"name": process["name"], "size": dump["size"] // 2 ** 20, "slowest": max(r["duration_s"] for r in found.values()), "alarms": alarms,
            "broken": broken, "triage": scored["score"], "signature": sign["status"],
            "checks_only": baselines.checks_only({"checks": found})["prediction"]}


def main() -> int:
    folder, signed, rows, skipped = Path(tempfile.mkdtemp()), {}, [], []
    started, waiting = {}, []  # a console program ends when its input is closed, so keep hold of it
    for title, command in ordinary(folder).items():
        waiting.append(subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        started[title] = waiting[-1].pid
    time.sleep(25)
    mine = {pid: title for title, pid in started.items()}
    own = {os.getpid(), *(p.pid for p in psutil.Process().parents())}
    children = {c.pid for pid in mine if psutil.pid_exists(pid) for c in psutil.Process(pid).children(recursive=True)}
    others = sorted(p.pid for p in psutil.process_iter() if p.pid not in own and p.pid not in mine and p.pid > 4)
    for pid in [*mine, *others]:
        try:
            row = examine(pid, folder, signed)
        except (acquisition.AcquisitionError, psutil.Error) as exc:
            skipped.append(f"{mine.get(pid) or pid}: {str(exc)[:110]}")
            continue
        row["title"] = mine.get(pid) or ("(child of a test program)" if pid in children else "(already running)")
        rows.append(row)
        print(f"{row['title']:28} {row['name']:32} {row['size']:5} MB {row['slowest']:5.1f} s  triage {row['triage']:3} {row['signature']:9} "
              f"{'ok' if not row['alarms'] else row['alarms']} {row['broken'] or ''}", flush=True)
    for pid in started.values():
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)

    memory = [r for r in rows if any(a[0] in ("codeinjection", "hollowing") for a in r["alarms"])]
    lines = [f"Processes examined: {len(rows)} ({sum(r['title'][0] != '(' for r in rows)} started for this test). Could not be dumped: {len(skipped)}.",
             f"False alarms of the memory checks: {len(memory)} of {len(rows)}.",
             f"Called malicious by the six checks alone, without a model: {sum(r['checks_only'] == 'Malicious' for r in rows)} of {len(rows)}.",
             f"Flagged by the paper's triage score: {sum(r['triage'] > 0 for r in rows)} of {len(rows)}.",
             f"Memory could not be read: {sum(bool(r['broken']) for r in rows)}. Slowest check: {max(r['slowest'] for r in rows)} s.",
             f"Signatures: {dict(Counter(r['signature'] for r in rows))}"]
    print("\n".join(["", *lines, "", "Alarms:", *[f"  {r['title']} {r['name']}: {a}" for r in rows for a in r["alarms"]], "", "Not dumped:", *skipped]))
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text("\n".join(f"- {line}" for line in lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
