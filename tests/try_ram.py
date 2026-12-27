"""Capture all RAM with WinPmem and run the memory checks on a harmless process. Needs Windows and administrator rights.

    python tests/try_ram.py D:/ram/memory.raw
"""
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "custom plugins")]

from altered_process import PING, RWX, Paused  # noqa: E402
from server import acquisition  # noqa: E402
from server.pipeline import checks  # noqa: E402


def main() -> int:
    image = Path(sys.argv[1])
    altered = Paused([PING, "-n", "3000", "127.0.0.1"])
    altered.allocate(Path(PING).read_bytes(), RWX)
    target = subprocess.Popen([r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "-NoProfile", "-Command", "Get-Process | Out-Null; Start-Sleep 3000"])
    time.sleep(8)
    try:
        info = acquisition.capture_ram(image)
        print(f"Captured {info['size'] / 2 ** 30:.1f} GB with {info['tool']} in {info['duration_s']} s. {info['message']}")
        about = checks.run_volatility("windows.info.Info", str(image), None, timeout=900)
        print("\n".join(f"  {r['Variable']}: {r['Value']}" for r in about["rows"] or []) or about["error"])
        failed = []
        for name in [*checks.SPECTRA_CHECKS, *checks.VOLATILITY_CHECKS]:
            record = checks.run_check(name, target.pid, str(image), allow_live=False, timeout=900)
            print(f"{name}: {record['status']}, {record['source']}, {record['duration_s']} s. {record['summary'] or record['error'][-600:]}")
            for f in record["findings"][:12]:
                print(f"    [{f['severity']}] {f['reason']} {str(f['detail'])[:110]}" if "severity" in f else f"    {str(f)[:150]}")
            if record["status"] != "ok" or record["source"] != "memory_image":
                failed.append(name)
        record = checks.run_check("spectra_codeinjection", altered.pid, str(image), allow_live=False, timeout=900)
        print("Program with a second program in its memory:", *[f"  [{f['severity']}] {f['reason']}" for f in record["findings"]], sep="\n")
        if not any(f["severity"] == "HIGH" for f in record["findings"]):
            failed.append("injected program not found")
        print("Failed: " + ", ".join(failed) if failed else "All checks read the RAM image")
        return bool(failed)
    finally:
        target.kill()
        altered.__exit__()


if __name__ == "__main__":
    raise SystemExit(main())
