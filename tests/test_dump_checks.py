"""Injection and hollowing from a process dump, on small dumps that are built here. Windows runs the same checks on real ones."""

import os
import struct

import pytest

from server.pipeline import checks, dump_checks
from server.pipeline.minidump import DumpError, Minidump
from server.pipeline.pe_image import PEFile, changed_code

COMMIT, PRIVATE, IMAGE = 0x1000, 0x20000, 0x1000000
RX, RWX, RW = 0x20, 0x40, 0x04
BASE, TEB, PEB = 0x140000000, 0x10000, 0x20000
CODE = bytes(range(1, 256)) * 32


def program(code=CODE, stamp=7):
    """A 64-bit PE file with one code section at 0x1000 (file offset 0x400)."""
    raw = (len(code) + 0x1FF) & ~0x1FF
    header = bytearray(0x400)
    header[:2], header[0x3C:0x40] = b"MZ", struct.pack("<I", 0x80)
    header[0x80:0x98] = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, stamp, 0, 0, 240, 0x22)
    optional = bytearray(240)
    struct.pack_into("<H", optional, 0, 0x20B)
    struct.pack_into("<I", optional, 16, 0x1000)
    struct.pack_into("<Q", optional, 24, BASE)
    struct.pack_into("<I", optional, 56, 0x4000)
    struct.pack_into("<I", optional, 108, 16)
    header[0x98:0x98 + 240] = optional
    header[0x188:0x188 + 40] = b".text\0\0\0" + struct.pack("<IIIIIIHHI", len(code), 0x1000, raw, 0x400, 0, 0, 0, 0, 0x60000020)
    return bytes(header) + code.ljust(raw, b"\0")


def loaded(file):
    return file[:0x400].ljust(0x1000, b"\0") + file[0x400:].ljust(0x3000, b"\0")


def write_dump(path, memory, modules, thread_start=0, peb_base=BASE):
    """memory: [(address, bytes, protection, type)], modules: [(address, size, path)]"""
    peb = bytearray(0x100)
    struct.pack_into("<Q", peb, 0x10, peb_base)
    teb = bytearray(0x100)
    struct.pack_into("<Q", teb, 0x60, PEB)
    memory = sorted(memory + [(TEB, bytes(teb), RW, PRIVATE), (PEB, bytes(peb), RW, PRIVATE)])
    body, streams = bytearray(32 + 12 * 6), []

    def add(kind, data):
        streams.append((kind, len(data), len(body)))
        body.extend(data)

    names = []
    for _, _, name in modules:
        text = name.encode("utf-16-le")
        names.append(len(body))
        body.extend(struct.pack("<I", len(text)) + text + b"\0\0")
    context = len(body)
    body.extend(bytes(0x4D0))
    add(7, struct.pack("<H", 9) + bytes(54))
    add(4, struct.pack("<I", len(modules)) + b"".join(
        struct.pack("<QIIII", base, size, 0, 7, name) + bytes(84) for (base, size, _), name in zip(modules, names)))
    add(3, struct.pack("<I", 1) + struct.pack("<IIIIQQIIII", 5, 0, 0, 0, TEB, 0, 0, 0, 0x4D0, context))
    add(17, struct.pack("<III", 12, 64, 1) + struct.pack("<IIIIQQQQQQ", 5, 0, 0, 0, 0, 0, 0, 0, thread_start, 0))
    add(16, struct.pack("<IIQ", 16, 48, len(memory)) + b"".join(
        struct.pack("<QQIIQIIII", a, a, p, 0, len(d), COMMIT, p, k, 0) for a, d, p, k in memory))
    start = len(body)
    listed = struct.pack("<QQ", len(memory), start + 16 + 16 * len(memory)) + b"".join(struct.pack("<QQ", a, len(d)) for a, d, _, _ in memory)
    add(9, listed)
    for _, data, _, _ in memory:
        body.extend(data)
    struct.pack_into("<4sIII", body, 0, b"MDMP", 0xA793, len(streams), 32)
    for i, stream in enumerate(streams):
        struct.pack_into("<III", body, 32 + 12 * i, *stream)
    path.write_bytes(body)
    return str(path)


@pytest.fixture
def scene(tmp_path):
    file = tmp_path / "app.exe"
    file.write_bytes(program())

    def make(extra=(), image=None, kind=IMAGE, modules=(), **more):
        memory = [(BASE, image or loaded(program()), RX, kind), *extra]
        return write_dump(tmp_path / "p.dmp", memory, [(BASE, 0x4000, str(file)), *modules], **more)
    return make


def worst(check, path):
    order = ["HIGH", "MEDIUM", "LOW", "INFO"]
    found = sorted(dump_checks.run(check, path, 5), key=lambda f: order.index(f["severity"]))
    return (found[0]["severity"], found[0]["reason"]) if found else ("", "")


def test_a_clean_program_is_clean(scene):
    path = scene()
    assert dump_checks.run("spectra_codeinjection", path, 5) == []
    assert worst("spectra_hollowing", path)[0] == "INFO"
    with Minidump(path) as dump:
        assert dump.peb()["image_base"] == BASE and dump.read(BASE + 0xFFE, 4) == b"\0\0\x01\x02" and dump.read(0x5, 4) == b""


@pytest.mark.parametrize("data, protection, start, severity, words", [
    (b"\x01" * 0x1000, RWX, 0, "MEDIUM", "holds code or data"),
    (b"\x01" * 0x1000, RW, 0, "", ""),
    (bytes(0x1000), RWX, 0, "", ""),
    (b"\x01" * 0x20 + bytes(0xFE0), RX, 0, "LOW", "small hooks"),
    (loaded(program()), RWX, 0, "HIGH", "whole program"),
    (b"\x01" * 0x1000, RX, 0x500010, "HIGH", "thread was started"),
    (b"\x01" * 0x100 + b"\xfc\x48\x83\xe4\xf0\xe8" + b"\x01" * 0x100, RWX, 0, "HIGH", "shellcode"),
])
def test_executable_memory_without_a_file(scene, data, protection, start, severity, words):
    found = worst("spectra_codeinjection", scene([(0x500000, data, protection, PRIVATE)], thread_start=start))
    assert found[0] == severity and words in found[1]


def test_programs_that_make_code_are_not_flagged_for_it(scene):
    region = [(0x500000, b"\x01" * 0x1000, RX, PRIVATE)]
    assert worst("spectra_codeinjection", scene(region, modules=[(0x7000000, 0x1000, "C:\\x\\clr.dll")]))[0] == "LOW"
    shellcode = [(0x500000, b"\xfc\x48\x83\xe4\xf0\xe8" + b"\x01" * 0x100, RX, PRIVATE)]
    assert worst("spectra_codeinjection", scene(shellcode, modules=[(0x7000000, 0x1000, "C:\\x\\clr.dll")]))[0] == "HIGH"


@pytest.mark.parametrize("change, severity, words", [
    (dict(kind=PRIVATE), "HIGH", "not backed by a file"),
    (dict(peb_base=0x900000), "HIGH", "Nothing is mapped"),
    (dict(image=loaded(program(b"\xcc" * len(CODE)))), "HIGH", "code in memory differs"),
    (dict(image=loaded(program(CODE[:512] + b"\xcc" * 300 + CODE[812:]))), "HIGH", "bytes of the program's code"),
    (dict(image=loaded(program(CODE[:512] + b"\xcc" * 5 + CODE[517:]))), "LOW", "small change"),
    (dict(image=loaded(program(stamp=8))), "MEDIUM", "not the one in its file"),
    (dict(image=bytes(0x4000)), "HIGH", "wiped"),
])
def test_hollowing(scene, change, severity, words):
    found = worst("spectra_hollowing", scene(**change))
    assert found[0] == severity and words in found[1]


def test_code_that_windows_moved_is_not_a_change():
    """A program loaded at another address has its pointers adjusted. The relocation table says where."""
    data = bytearray(program())
    struct.pack_into("<Q", data, 0x400 + 0x20, BASE + 0x1234)
    struct.pack_into("<II", data, 0x98 + 112 + 5 * 8, 0x1100, 12)
    struct.pack_into("<IIHH", data, 0x500, 0x1000, 12, 0xA020, 0)
    file, moved = PEFile(bytes(data)), 0x10000
    memory = bytearray(loaded(bytes(data)))
    struct.pack_into("<Q", memory, 0x1020, BASE + 0x1234 + moved)
    compared, changes = changed_code(file, BASE + moved, lambda a, n: bytes(memory[a - BASE - moved:a - BASE - moved + n]))
    assert compared and changes == []


def test_a_damaged_dump_is_an_error_and_not_a_clean_result(scene, tmp_path):
    whole = open(scene(), "rb").read()
    for bad in (b"", b"MDMP", whole[:200], whole[:-10], b"X" * 5000):
        (tmp_path / "bad.dmp").write_bytes(bad)
        with pytest.raises(DumpError):
            dump_checks.run("spectra_hollowing", str(tmp_path / "bad.dmp"), 5)
    record = checks.run_check("spectra_hollowing", os.getpid(), dump=str(tmp_path / "bad.dmp"))
    assert record["source"] == "live_host" and record["proxy"] and "not a process dump" in record["fallback_reason"]


def test_run_check_reads_the_dump_first(scene):
    path = scene([(0x500000, loaded(program()), RWX, PRIVATE)])
    record = checks.run_check("spectra_codeinjection", 99999999, dump=path, allow_live=False)
    assert (record["status"], record["source"], record["proxy"], record["fallback_reason"]) == ("ok", "process_dump", False, "")
    assert "first bytes" in record["findings"][0]["detail"] and "first bytes" not in str(checks.for_model(record))
