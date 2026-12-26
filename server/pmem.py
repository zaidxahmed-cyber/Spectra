"""
Reads all physical memory through the WinPmem driver and writes a raw image.

WinPmem's own program stopped with an empty file on Windows machines with
virtualization-based security. This reader loads the same signed driver, asks
it for the memory ranges and copies them. Pages that Windows does not give out
are written as zeros and counted.

    python -m server.pmem winpmem_mini_x64.exe C:/ram/memory.raw     (administrator)
"""

import ctypes
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import BinaryIO, Callable, List, Tuple

SERVICE, DEVICE = "SpectraPmem", r"\\.\pmem"
SET_MODE, GET_INFO = 0x22C407, 0x22C40F
INFO_SIZE, RANGES_AT = 0xB78, 0xA30
# Ways of the driver to reach a page: page table entry, the physical memory device, I/O mapping.
MODES = ((2, "page table"), (1, "memory device"), (0, "I/O mapping"))
PAGE, CHUNK = 0x1000, 0x100000
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class PmemError(RuntimeError):
    pass


def ranges(info: bytes) -> List[Tuple[int, int]]:
    """(start, length) of each block of RAM, from the driver's info structure."""
    count = struct.unpack_from("<Q", info, RANGES_AT)[0]
    if not 0 < count <= (INFO_SIZE - RANGES_AT - 8) // 16:
        raise PmemError(f"the driver reported {count} memory ranges")
    return [struct.unpack_from("<QQ", info, RANGES_AT + 8 + 16 * i) for i in range(count)]


def copy(blocks: List[Tuple[int, int]], read: Callable[[int, int], bytes], out: BinaryIO) -> Tuple[int, int]:
    """Write every block at its own address, so that the offset in the file is the physical address. Returns bytes read and bytes missing."""
    good = missing = 0
    for start, length in blocks:
        out.seek(start)
        for address in range(start, start + length, CHUNK):
            size = min(CHUNK, start + length - address)
            data = read(address, size)
            if len(data) != size:
                # One unreadable page spoils the whole chunk, so take it page by page.
                pages = []
                for page in range(address, address + size, PAGE):
                    wanted = min(PAGE, address + size - page)
                    part = read(page, wanted)
                    missing += wanted if len(part) != wanted else 0
                    pages.append(part if len(part) == wanted else bytes(wanted))
                data = b"".join(pages)
            out.write(data)
            good += size
    return good - missing, missing


def _sc(*arguments: str) -> str:
    done = subprocess.run(["sc.exe", *arguments], capture_output=True, text=True, errors="replace", creationflags=_NO_WINDOW)
    return "" if done.returncode == 0 else " ".join(done.stdout.split())


class Driver:
    """Loads the driver, and removes it again at the end of the with block."""

    def __init__(self, tool: Path):
        self.folder = Path(tempfile.mkdtemp())
        self.file = self.folder / "pmem.sys"
        self.tool = tool
        self.handle = None

    def __enter__(self) -> "Driver":
        try:
            subprocess.run([str(self.tool), "-d", str(self.file)], capture_output=True, timeout=60, creationflags=_NO_WINDOW)
            if not self.file.exists():
                raise PmemError("the driver could not be unpacked, antivirus may have blocked it")
            self._open()
            if self.handle is None:
                _sc("stop", SERVICE), _sc("delete", SERVICE)
                problem = _sc("create", SERVICE, "type=", "kernel", "binPath=", str(self.file)) or _sc("start", SERVICE)
                if problem:
                    raise PmemError(f"Windows did not load the driver: {problem}")
                self._open()
            if self.handle is None:
                raise PmemError(f"the driver could not be opened, Windows error {self.error}")
            return self
        except BaseException:
            self.__exit__()
            raise

    def __exit__(self, *exc) -> None:
        if self.handle is not None:
            self.api.CloseHandle(self.handle)
            self.handle = None
        _sc("stop", SERVICE), _sc("delete", SERVICE)
        shutil.rmtree(self.folder, ignore_errors=True)

    def _open(self) -> None:
        from ctypes import wintypes
        self.api = api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.CreateFileW.restype = wintypes.HANDLE
        api.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        api.CloseHandle.argtypes = [wintypes.HANDLE]
        api.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                                        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        api.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        api.SetFilePointerEx.argtypes = [wintypes.HANDLE, ctypes.c_longlong, ctypes.c_void_p, wintypes.DWORD]
        handle = api.CreateFileW(DEVICE, 0xC0000000, 3, None, 3, 0x80, None)
        self.error = ctypes.get_last_error()
        self.handle = None if handle in (None, ctypes.c_void_p(-1).value) else handle
        self._buffer = ctypes.create_string_buffer(CHUNK)
        self._count = wintypes.DWORD()

    def info(self) -> bytes:
        out = ctypes.create_string_buffer(INFO_SIZE)
        if not self.api.DeviceIoControl(self.handle, GET_INFO, None, 0, out, INFO_SIZE, ctypes.byref(self._count), None):
            raise PmemError(f"the driver gave no memory ranges, Windows error {ctypes.get_last_error()}")
        return out.raw

    def set_mode(self, mode: int) -> bool:
        value = ctypes.c_uint32(mode)
        return bool(self.api.DeviceIoControl(self.handle, SET_MODE, ctypes.byref(value), 4, None, 0, ctypes.byref(self._count), None))

    def read(self, address: int, size: int) -> bytes:
        if not self.api.SetFilePointerEx(self.handle, address, None, 0):
            return b""
        if not self.api.ReadFile(self.handle, self._buffer, size, ctypes.byref(self._count), None):
            return b""
        return self._buffer.raw[:self._count.value]


def capture(tool: Path, image: Path) -> str:
    with Driver(tool) as driver:
        info = driver.info()
        blocks = ranges(info)
        print(f"CR3 {int.from_bytes(info[:8], 'little'):#x}, build {int.from_bytes(info[8:16], 'little')}, "
              f"kernel {int.from_bytes(info[16:24], 'little'):#x}, ranges {[(hex(a), hex(n)) for a, n in blocks]}")
        for mode, name in MODES:
            # A mode is good if it can read a page in the middle of the largest block.
            start, length = max(blocks, key=lambda b: b[1])
            probe = (start + length // 2) & ~(PAGE - 1)
            if driver.set_mode(mode) and any(len(driver.read(probe + i * PAGE, PAGE)) == PAGE for i in range(16)):
                break
        else:
            raise PmemError("the driver is loaded but cannot read any memory. Core isolation (Memory integrity) in Windows Security can cause this")
        clock = time.perf_counter()
        with open(image, "wb") as out:
            good, missing = copy(blocks, driver.read, out)
        if not good:
            raise PmemError("no page of memory could be read")
        return (f"Read {good // 2 ** 20} MB through the {name} in {time.perf_counter() - clock:.0f} s. "
                f"{missing // 1024} KB could not be read and is zero in the image.")


def main(arguments: List[str]) -> int:
    try:
        print(capture(Path(arguments[0]), Path(arguments[1])))
        return 0
    except (PmemError, OSError, subprocess.SubprocessError) as exc:
        print(f"RAM capture failed: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
