"""Capture all RAM with WinPmem and run the memory checks on a harmless process. Needs Windows and administrator rights.

    python tests/try_ram.py D:/ram/memory.raw
"""
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "custom plugins")]

from server import acquisition  # noqa: E402
from server.pipeline import checks  # noqa: E402


def main() -> int:
    image = Path(sys.argv[1])
    target = subprocess.Popen(["powershell", "-NoProfile", "-Command", "Start-Sleep 3000"])
    time.sleep(3)
    try:
        info = acquisition.capture_ram(image)
        print(f"Captured {info['size'] / 2 ** 30:.1f} GB with {info['tool']} in {info['duration_s']} s. {info['message']}")
        done = subprocess.run([*checks.volatility_command(), "-vvvvv", "-f", str(image), "windows.info.Info"], capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=900)
        print(done.stdout[:1500], "\n".join(line[:300] for line in done.stderr.splitlines() if "volatility3.plugins" not in line)[-14000:])
        from server import pmem
        cr3, base = 0x7D5000, 0xFFFFF80046A00000
        with open(image, "rb") as raw:
            def page(at):
                raw.seek(at)
                return raw.read(4096)
            table = page(cr3)
            print("tables", sum(b != 0 for b in table), [(i, hex(int.from_bytes(table[8*i:8*i+8], "little"))) for i in range(512) if table[8*i] & 1])
        failed = []
        for name in [*checks.SPECTRA_CHECKS, *checks.VOLATILITY_CHECKS]:
            record = checks.run_check(name, target.pid, str(image), allow_live=False, timeout=900)
            print(f"{name}: {record['status']}, {record['source']}, {record['duration_s']} s. {record['summary'] or record['error'][-600:]}")
            if record["status"] != "ok" or record["source"] != "memory_image":
                failed.append(name)
        print("Failed: " + ", ".join(failed) if failed else "All checks read the RAM image")
        return bool(failed)
    finally:
        target.kill()


if __name__ == "__main__":
    raise SystemExit(main())
