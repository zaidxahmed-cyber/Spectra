"""
Takes process dumps and full RAM images on Windows. The app and the evaluation
runner both use this file.

Process dump: ProcDump, then the MiniDumpWriteDump API, then comsvcs.dll. The
first that works wins, and the record says which one it was.
RAM image: WinPmem, or Magnet RAM Capture if WinPmem is not there.
"""

import ctypes
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, BinaryIO, Callable, Dict, List, Optional

import psutil

from server import config
from server.pipeline.evidence import now_iso, sha256_file

RAM_TIMEOUT_S = 3600
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class AcquisitionError(RuntimeError):
    """A dump or image could not be taken. The text says why and what to do."""


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except AttributeError:  # not Windows
        return False


# ── process dump ─────────────────────────────────────────────────────────────

def _procdump(pid: int, path: Path) -> str:
    if not Path(config.PROCDUMP_PATH).exists():
        return f"not found at {config.PROCDUMP_PATH}"
    done = subprocess.run([config.PROCDUMP_PATH, "-accepteula", "-ma", str(pid), str(path)], capture_output=True,
                          text=True, errors="replace", timeout=config.PROCDUMP_TIMEOUT, creationflags=_NO_WINDOW)
    # ProcDump's exit code is the number of dumps, so the file decides.
    lines = [line for line in done.stdout.splitlines() if "error" in line.lower()]
    return lines[0].strip() if lines else f"exit code {done.returncode}"


def _minidump_api(pid: int, path: Path) -> str:
    import msvcrt
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    dbghelp = ctypes.WinDLL("dbghelp", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    dbghelp.MiniDumpWriteDump.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.HANDLE, wintypes.DWORD,
                                          ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    process = kernel32.OpenProcess(0x0400 | 0x0010 | 0x0040, False, pid)  # query information, read memory, handles
    if not process:
        return f"Windows error {ctypes.get_last_error()}"
    try:
        with open(path, "wb") as handle:
            # Full memory, handle data, unloaded modules, the list of memory regions, thread start addresses.
            kind = 0x0002 | 0x0004 | 0x0020 | 0x0800 | 0x1000
            if not dbghelp.MiniDumpWriteDump(process, pid, msvcrt.get_osfhandle(handle.fileno()), kind, None, None, None):
                return f"Windows error {ctypes.get_last_error() & 0xFFFFFFFF}"
    finally:
        kernel32.CloseHandle(process)
    return ""


def _comsvcs(pid: int, path: Path) -> str:
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    # MiniDump splits its arguments at spaces and does not know quotes, so it gets the bare file name.
    done = subprocess.run(f'"{system32 / "rundll32.exe"}" "{system32 / "comsvcs.dll"}", MiniDump {pid} {path.name} full',
                          cwd=path.parent, capture_output=True, timeout=config.PROCDUMP_TIMEOUT, creationflags=_NO_WINDOW)
    return f"exit code {done.returncode}"


DUMP_METHODS = (("ProcDump", _procdump), ("MiniDumpWriteDump", _minidump_api), ("comsvcs.dll", _comsvcs))


def dump_process(pid: int, path: Path) -> Dict[str, Any]:
    """Write a full dump of one process and return its path, size, hash and method."""
    if os.name != "nt":
        raise AcquisitionError("Process dumps can only be taken on Windows.")
    if not psutil.pid_exists(pid):
        raise AcquisitionError(f"Process {pid} is not running any more.")
    path.parent.mkdir(parents=True, exist_ok=True)
    problems: List[str] = []
    for name, method in DUMP_METHODS:
        path.unlink(missing_ok=True)
        try:
            problem = method(pid, path)
        except (OSError, subprocess.SubprocessError) as exc:
            problem = str(exc)
        if path.exists() and path.stat().st_size:
            return {"path": str(path), "size": path.stat().st_size, "sha256": sha256_file(str(path)), "method": name}
        problems.append(f"{name}: {problem}")
    path.unlink(missing_ok=True)
    hint = "" if is_admin() else " Start SPECTRA as administrator and try again."
    raise AcquisitionError(f"No dump of process {pid} could be taken.{hint} Protected Windows processes cannot be "
                           f"dumped at all. {'; '.join(problems)}")


# ── full RAM image ───────────────────────────────────────────────────────────

def ram_tool() -> Optional[Path]:
    root = config.PROJECT_FILES
    for pattern in ("winpmem*.exe", "MRC*.exe"):
        for folder in (root / "server", root / "tools", root, config.PROJECT_ROOT):
            found = sorted(folder.glob(pattern))
            if found:
                return found[0]
    return None


def tool_label(tool: Path) -> str:
    return "WinPmem" if tool.name.lower().startswith("winpmem") else "Magnet RAM Capture"


def _start(tool: Path, image: Path, log: BinaryIO) -> subprocess.Popen:
    arguments = [str(image)] if tool_label(tool) == "WinPmem" else ["/accepteula", "/silent", "/go", str(image)]
    if is_admin():
        command, env = [str(tool)] + arguments, None
    else:
        # Windows asks the user for permission. The values go in through the environment, never into the script.
        env = {**os.environ, "SPECTRA_TOOL": str(tool), "SPECTRA_ARGS": subprocess.list2cmdline(arguments)}
        command = ["powershell", "-NoProfile", "-Command",
                   "$p = Start-Process -FilePath $env:SPECTRA_TOOL -ArgumentList $env:SPECTRA_ARGS "
                   "-Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode"]
    return subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env, creationflags=_NO_WINDOW)


def check_ram_capture(folder: Path) -> Path:
    """Return the capture tool, or raise if a capture cannot work here."""
    if os.name != "nt":
        raise AcquisitionError("RAM can only be captured on Windows.")
    tool = ram_tool()
    if tool is None:
        raise AcquisitionError("No capture tool found. Put winpmem_mini_x64.exe in the server folder.")
    folder.mkdir(parents=True, exist_ok=True)
    need, free = psutil.virtual_memory().total, shutil.disk_usage(folder).free
    if free < need * 1.05:
        raise AcquisitionError(f"The image needs about {need / 1024 ** 3:.0f} GB and only {free / 1024 ** 3:.0f} GB is "
                               f"free on the disk of {folder}. Free some space and try again.")
    return tool


def capture_ram(image: Path, progress: Callable[[int], None] = lambda written: None) -> Dict[str, Any]:
    """Capture all RAM into `image`. The start time is saved because it decides which processes the image can show."""
    # A failed capture must not leave the previous image looking current.
    image.unlink(missing_ok=True)
    tool = check_ram_capture(image.parent)
    info: Dict[str, Any] = {"path": str(image), "tool": tool.name, "started_at": now_iso(), "started_at_epoch": time.time()}
    clock = time.perf_counter()
    with tempfile.TemporaryFile() as log:
        running = _start(tool, image, log)
        while running.poll() is None:
            if time.perf_counter() - clock > RAM_TIMEOUT_S:
                running.kill()
                raise AcquisitionError("The RAM capture did not finish in one hour and was stopped.")
            time.sleep(1)
            progress(image.stat().st_size if image.exists() else 0)
        log.seek(0)
        said = " ".join(log.read().decode("utf-8", errors="replace").split())[-600:]
    info.update(finished_at=now_iso(), duration_s=round(time.perf_counter() - clock, 1), exit_code=running.returncode)
    # WinPmem can return 1 after a complete capture, so the size decides.
    size = image.stat().st_size if image.exists() else 0
    if size < psutil.virtual_memory().total * 0.9:
        image.unlink(missing_ok=True)
        raise AcquisitionError(f"{tool_label(tool)} wrote {size / 1024 ** 2:.0f} MB, which is not a complete image (exit code "
                               f"{running.returncode}). Allow the administrator prompt, or start SPECTRA as administrator. "
                               "Restart Windows before the next try, because a failed capture can leave the driver loaded. "
                               "Antivirus can also block the driver." + (f" The tool said: {said}" if said else ""))
    return {**info, "size": size}
