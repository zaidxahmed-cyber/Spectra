from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DIST_EXE = ROOT / "dist" / "spectra.exe"
def run_step(title: str, command: list[str], env: dict[str, str] | None = None) -> None:
    print()
    print("=" * 60)
    print(f"  {title}")
    print("=" * 60)
    print()
    resolved_command = list(command)
    if os.name == "nt" and resolved_command and resolved_command[0].lower().endswith(".cmd"):
        resolved_command = ["cmd", "/c", *resolved_command]
    completed = subprocess.run(resolved_command, cwd=ROOT, env=env)
    if completed.returncode != 0:
        raise subprocess.CalledProcessError(completed.returncode, command)


def run_powershell_step(title: str, script: str, env: dict[str, str] | None = None) -> None:
    run_step(
        title,
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        env=env,
    )


def kill_running_spectra() -> None:
    subprocess.run(
        ["taskkill", "/IM", "spectra.exe", "/F"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )


def remove_old_exe() -> None:
    if DIST_EXE.exists():
        try:
            DIST_EXE.unlink()
        except PermissionError:
            kill_running_spectra()
            DIST_EXE.unlink(missing_ok=True)


def refresh_windows_icon_cache() -> None:
    if os.name != "nt":
        return
    for command in (
        ["ie4uinit.exe", "-show"],
        ["ie4uinit.exe", "-ClearIconCache"],
    ):
        subprocess.run(
            command,
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def main() -> int:
    os.chdir(ROOT)
    env = os.environ.copy()

    print()
    print("=" * 64)
    print("  SPECTRA DESKTOP APP - BUILD SCRIPT")
    print("=" * 64)
    print()

    kill_running_spectra()
    remove_old_exe()

    run_powershell_step(
        "Building the pages",
        f"Set-Location -LiteralPath '{ROOT}'; $env:VITE_SKIP_NODE_VERSION_CHECK='true'; npm install; if ($LASTEXITCODE -eq 0) { npm run build }; exit $LASTEXITCODE",
        env=env,
    )
    run_step("Building spectra.exe", [sys.executable, "-m", "PyInstaller", "spectra.spec", "--clean", "--noconfirm"], env=env)
    refresh_windows_icon_cache()

    if not DIST_EXE.exists():
        raise FileNotFoundError(f"Expected executable was not created: {DIST_EXE}")

    size_mb = DIST_EXE.stat().st_size / (1024 * 1024)
    print()
    print("=" * 60)
    print("  BUILD SUCCESSFUL")
    print("=" * 60)
    print(f"Executable: {DIST_EXE}")
    print(f"Size: {size_mb:.1f} MB")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as exc:
        print(f"[FAIL] Command failed: {' '.join(exc.cmd)}")
        raise SystemExit(exc.returncode)
    except Exception as exc:
        print(f"[FAIL] {exc}")
        raise SystemExit(1)
