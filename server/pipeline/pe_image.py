"""Compares the code of a program in memory with its file on disk."""

import struct
from typing import Callable, List, NamedTuple, Optional, Tuple

PAGE = 0x1000
MAX_FILE_BYTES = 512 * 1024 * 1024
_EXECUTE, _WRITE = 0x20000000, 0x80000000


class PEError(ValueError):
    """The bytes are not a usable PE file."""


class Section(NamedTuple):
    address: int
    size: int
    offset: int
    raw_size: int
    flags: int


class PEFile:
    """Headers of a PE file, read from disk or from memory."""

    def __init__(self, data: bytes):
        self.data = data
        try:
            if data[:2] != b"MZ":
                raise PEError("no MZ header")
            pe = struct.unpack_from("<I", data, 0x3C)[0]
            if data[pe:pe + 4] != b"PE\0\0":
                raise PEError("no PE header")
            self.machine, count, self.timestamp, _, _, optional_size, _ = struct.unpack_from("<HHIIIHH", data, pe + 4)
            optional = pe + 24
            self.is_64bit = struct.unpack_from("<H", data, optional)[0] == 0x20B
            self.entry = struct.unpack_from("<I", data, optional + 16)[0]
            self.image_base = struct.unpack_from("<Q", data, optional + 24)[0] if self.is_64bit else struct.unpack_from("<I", data, optional + 28)[0]
            self.image_size = struct.unpack_from("<I", data, optional + 56)[0]
            first = optional + (112 if self.is_64bit else 96)
            number = min(struct.unpack_from("<I", data, first - 4)[0], 16)
            self.directories = [struct.unpack_from("<II", data, first + 8 * i) for i in range(number)] + [(0, 0)] * (16 - number)
            self.sections: List[Section] = []
            for i in range(min(count, 96)):
                size, address, raw_size, offset = struct.unpack_from("<IIII", data, optional + optional_size + 40 * i + 8)
                flags = struct.unpack_from("<I", data, optional + optional_size + 40 * i + 36)[0]
                self.sections.append(Section(address, size or raw_size, offset, raw_size, flags))
        except struct.error as exc:
            raise PEError(f"the header is cut off: {exc}")

    @property
    def is_dotnet(self) -> bool:
        return bool(self.directories[14][0])

    def same_program(self, other: "PEFile") -> bool:
        return (self.timestamp, self.image_size, self.entry) == (other.timestamp, other.image_size, other.entry)

    def offset(self, address: int) -> Optional[int]:
        for s in self.sections:
            if s.address <= address < s.address + s.raw_size:
                return s.offset + address - s.address
        return None

    def relocations(self) -> List[Tuple[int, int]]:
        """(address, size) of every place that Windows changes when it loads the file somewhere else."""
        address, size = self.directories[5]
        place = self.offset(address) if size else None
        out: List[Tuple[int, int]] = []
        if place is None:
            return out
        end = min(place + size, len(self.data))
        while place + 8 <= end:
            page, length = struct.unpack_from("<II", self.data, place)
            if length < 8 or place + length > end:
                break
            for value in struct.unpack_from(f"<{(length - 8) // 2}H", self.data, place + 8):
                if value >> 12 in (3, 10):
                    out.append((page + (value & 0xFFF), 8 if value >> 12 == 10 else 4))
            place += length
        return out


class CodeChange(NamedTuple):
    address: int   # relative to the image base
    length: int
    now: bytes     # first bytes in memory


def changed_code(file: PEFile, base: int, read: Callable[[int, int], bytes], gap: int = 16) -> Tuple[int, List[CodeChange]]:
    """
    Compare the executable sections of `file` with the memory at `base`.

    Returns the number of bytes compared and the runs that differ. Runs closer
    than `gap` bytes are one run. Writable code sections (packed programs) are
    left out, because they change by design.
    """
    delta = base - file.image_base
    fixes = sorted(file.relocations()) if delta else []
    # The import address table and delay-load table are filled in by Windows and can lie inside a code section.
    ignored = [d for d in (file.directories[12],) if d[1]]
    compared, changes = 0, []
    for section in file.sections:
        if not section.flags & _EXECUTE or section.flags & _WRITE:
            continue
        size = min(section.size, section.raw_size)
        disk = bytearray(file.data[section.offset:section.offset + size])
        for address, width in fixes:
            place = address - section.address
            if 0 <= place <= len(disk) - width:
                value = int.from_bytes(disk[place:place + width], "little") + delta
                disk[place:place + width] = (value & ((1 << 8 * width) - 1)).to_bytes(width, "little")
        differing: List[int] = []
        for start in range(0, len(disk), PAGE):
            wanted = bytes(disk[start:start + PAGE])
            found = read(base + section.address + start, len(wanted))
            if len(found) != len(wanted):
                continue
            compared += len(wanted)
            if found != wanted:
                differing += [start + i for i in range(len(wanted)) if found[i] != wanted[i]
                              and not any(a <= section.address + start + i < a + n for a, n in ignored)]
        first = last = None
        for place in differing + [None]:
            if first is not None and (place is None or place - last > gap):
                length = last - first + 1
                changes.append(CodeChange(section.address + first, length, read(base + section.address + first, min(length, 16))))
                first = None
            if place is not None:
                first, last = place if first is None else first, place
    return compared, changes


def exports(file: PEFile) -> List[Tuple[str, int]]:
    """Exported names with their address."""
    address, size = file.directories[0]
    place = file.offset(address) if size else None
    if place is None:
        return []
    out = []
    try:
        count, functions, names, ordinals = struct.unpack_from("<IIII", file.data, place + 24)
        functions, names, ordinals = (file.offset(a) for a in (functions, names, ordinals))
        if None in (functions, names, ordinals):
            return []
        for i in range(min(count, 65536)):
            text = file.offset(struct.unpack_from("<I", file.data, names + 4 * i)[0])
            index = struct.unpack_from("<H", file.data, ordinals + 2 * i)[0]
            if text is not None:
                name = file.data[text:file.data.index(b"\0", text)].decode("ascii", errors="replace")
                out.append((name, struct.unpack_from("<I", file.data, functions + 4 * index)[0]))
    except (struct.error, ValueError):
        pass
    return out
