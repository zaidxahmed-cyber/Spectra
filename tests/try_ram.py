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
