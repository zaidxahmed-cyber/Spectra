"""
Reads a Windows process dump (the MDMP format of ProcDump and MiniDumpWriteDump).

A full process dump holds every readable page of one process plus lists of its
memory regions, modules and threads. That is enough to look for injected code
and a replaced program image. Only the Python standard library is used, and
every offset is checked, because the dumped program may be hostile.
"""

import bisect
import mmap
import struct
from typing import Dict, List, NamedTuple, Optional, Tuple

THREADS, MODULES, SYSTEM_INFO, MEMORY64, MEMORY_INFO, THREAD_INFO = 3, 4, 7, 9, 16, 17
MEM_COMMIT = 0x1000
MEM_PRIVATE, MEM_MAPPED, MEM_IMAGE = 0x20000, 0x40000, 0x1000000
PROTECTIONS = {0x01: "PAGE_NOACCESS", 0x02: "PAGE_READONLY", 0x04: "PAGE_READWRITE", 0x08: "PAGE_WRITECOPY",
               0x10: "PAGE_EXECUTE", 0x20: "PAGE_EXECUTE_READ", 0x40: "PAGE_EXECUTE_READWRITE",
               0x80: "PAGE_EXECUTE_WRITECOPY"}
MAX_ENTRIES = 1_000_000


class DumpError(ValueError):
    """The file is not a dump that can be analysed. The text says why."""


class Region(NamedTuple):
    base: int
    allocation_base: int
    allocation_protect: int
    size: int
    state: int
    protect: int
    kind: int

    @property
    def end(self) -> int:
        return self.base + self.size

    @property
    def executable(self) -> bool:
        return bool(self.protect & 0xF0)

    @property
    def protection(self) -> str:
        return PROTECTIONS.get(self.protect & 0xFF, hex(self.protect))


class Module(NamedTuple):
    base: int
    size: int
    timestamp: int
    path: str

    @property
    def name(self) -> str:
        return self.path.rsplit("\\", 1)[-1].lower()


class Thread(NamedTuple):
    id: int
    teb: int
    instruction: Optional[int]
    start: Optional[int]


class Minidump:
    """Use it in a with block. Raises DumpError if the file cannot be read."""

    def __init__(self, path: str):
        self._file = open(path, "rb")
        try:
            self._data = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
        except ValueError:
            self._file.close()
            raise DumpError("the dump file is empty")
        try:
            self._parse()
        except (struct.error, IndexError, OverflowError) as exc:
            self.close()
            raise DumpError(f"the dump file is damaged: {exc}")
        except DumpError:
            self.close()
            raise

    def __enter__(self) -> "Minidump":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        self._data.close()
        self._file.close()

    # ── reading memory ───────────────────────────────────────────────────────

    def read(self, address: int, size: int) -> bytes:
        """Bytes at an address of the dumped process. Shorter than asked where the dump has a gap."""
        out = []
        while size > 0:
            index = bisect.bisect_right(self._starts, address) - 1
            if index < 0:
                break
            start, length, offset = self._ranges[index]
            inside = address - start
            if inside >= length:
                break
            take = min(size, length - inside)
            out.append(self._data[offset + inside:offset + inside + take])
            address, size = address + take, size - take
        return b"".join(out)

    def number(self, address: int, size: int) -> Optional[int]:
        data = self.read(address, size)
        return int.from_bytes(data, "little") if len(data) == size else None

    def region_at(self, address: int) -> Optional[Region]:
        index = bisect.bisect_right(self._region_starts, address) - 1
        if index >= 0 and address < self.regions[index].end:
            return self.regions[index]
        return None

    # ── what the process says about itself ───────────────────────────────────

    def peb(self) -> Dict[str, object]:
        """Image base, program path and command line from the Process Environment Block, or {} if it is not readable."""
        wide = self.is_64bit
        size, teb_peb, base, params, path, command = (8, 0x60, 0x10, 0x20, 0x60, 0x70) if wide else (4, 0x30, 0x08, 0x10, 0x38, 0x40)
        for thread in self.threads:
            address = self.number(thread.teb + teb_peb, size)
            image = self.number(address + base, size) if address else None
            if not image:
                continue
            block = self.number(address + params, size)
            return {"image_base": image, "path": self._unicode(block + path) if block else "",
                    "command_line": self._unicode(block + command) if block else ""}
        return {}

    def _unicode(self, address: int) -> str:
        length = self.number(address, 2) or 0
        buffer = self.number(address + (8 if self.is_64bit else 4), 8 if self.is_64bit else 4)
        return self.read(buffer, length).decode("utf-16-le", errors="replace") if buffer else ""

    # ── file format ──────────────────────────────────────────────────────────

    def _parse(self) -> None:
        data = self._data
        if data[:4] != b"MDMP":
            raise DumpError("the file is not a process dump")
        count, directory = struct.unpack_from("<II", data, 8)
        streams: Dict[int, Tuple[int, int]] = {}
        for i in range(min(count, 1000)):
            kind, size, offset = struct.unpack_from("<III", data, directory + 12 * i)
            streams[kind] = (offset, size)
        if MEMORY64 not in streams:
            raise DumpError("the dump holds no full memory")
        architecture = struct.unpack_from("<H", data, streams[SYSTEM_INFO][0])[0] if SYSTEM_INFO in streams else 9
        self.is_64bit = architecture != 0

        offset = streams[MEMORY64][0]
        number, position = struct.unpack_from("<QQ", data, offset)
        self._ranges: List[Tuple[int, int, int]] = []
        for i in range(self._sane(number)):
            start, length = struct.unpack_from("<QQ", data, offset + 16 + 16 * i)
            self._ranges.append((start, length, position))
            position += length
        if position > len(data):
            raise DumpError("the dump file is cut off")
        self._ranges.sort()
        self._starts = [r[0] for r in self._ranges]

        self.regions: List[Region] = []
        if MEMORY_INFO in streams:
            offset = streams[MEMORY_INFO][0]
            header, entry, number = struct.unpack_from("<IIQ", data, offset)
            for i in range(self._sane(number)):
                base, owner, first_protect, _, size, state, protect, kind = struct.unpack_from("<QQIIQIII", data, offset + header + entry * i)
                self.regions.append(Region(base, owner, first_protect, size, state, protect, kind))
            self.regions.sort()
        self._region_starts = [r.base for r in self.regions]

        self.modules: List[Module] = []
        if MODULES in streams:
            offset, size = streams[MODULES]
            number = self._sane(struct.unpack_from("<I", data, offset)[0])
            first = offset + (8 if size >= 8 + 108 * number else 4)
            for i in range(number):
                base, length, _, stamp, name = struct.unpack_from("<QIIII", data, first + 108 * i)
                name_length = min(struct.unpack_from("<I", data, name)[0], 65536)
                self.modules.append(Module(base, length, stamp, data[name + 4:name + 4 + name_length].decode("utf-16-le", errors="replace")))

        starts: Dict[int, int] = {}
        if THREAD_INFO in streams:
            offset = streams[THREAD_INFO][0]
            header, entry, number = struct.unpack_from("<III", data, offset)
            for i in range(self._sane(number)):
                place = offset + header + entry * i
                starts[struct.unpack_from("<I", data, place)[0]] = struct.unpack_from("<Q", data, place + 48)[0]
        self.threads: List[Thread] = []
        if THREADS in streams:
            offset, size = streams[THREADS]
            number = self._sane(struct.unpack_from("<I", data, offset)[0])
            first = offset + (8 if size >= 8 + 48 * number else 4)
            for i in range(number):
                place = first + 48 * i
                thread, teb = struct.unpack_from("<I", data, place)[0], struct.unpack_from("<Q", data, place + 16)[0]
                size, context = struct.unpack_from("<II", data, place + 40)
                instruction = None
                if architecture == 9 and size >= 0x100:
                    instruction = struct.unpack_from("<Q", data, context + 0xF8)[0]
                elif architecture == 0 and size >= 0xBC:
                    instruction = struct.unpack_from("<I", data, context + 0xB8)[0]
                self.threads.append(Thread(thread, teb, instruction, starts.get(thread)))

    @staticmethod
    def _sane(number: int) -> int:
        if number > MAX_ENTRIES:
            raise DumpError("the dump file is damaged: a list is far too long")
        return number
