"""
Code injection and process hollowing, read from the dump of one process.

These checks see real memory, unlike the live checks of the same name. They do
not need a RAM image. Volatility is not involved: it needs the kernel's own
structures, and a process dump does not hold them.
"""

import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from server.pipeline.minidump import MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, DumpError, Minidump, Region
from server.pipeline.pe_image import MAX_FILE_BYTES, PEError, PEFile, changed_code, exports

Finding = Dict[str, Any]

SCAN_BYTES = 4 * 1024 * 1024
SMALL_STUB_BYTES = 64
STOMP_BYTES = 256
MODULE_FILE_LIMIT = 64 * 1024 * 1024
REPLACED_SHARE = 0.25

# Programs that hold these modules make code at run time, so executable private memory is normal in them.
CODE_GENERATORS = {
    "clr.dll": ".NET", "coreclr.dll": ".NET", "clrjit.dll": ".NET", "mscorwks.dll": ".NET",
    "jscript9.dll": "JavaScript", "chakra.dll": "JavaScript", "chakracore.dll": "JavaScript", "v8.dll": "JavaScript",
    "chrome.dll": "JavaScript", "msedge.dll": "JavaScript", "libcef.dll": "JavaScript", "libglesv2.dll": "JavaScript",
    "node.exe": "JavaScript", "xul.dll": "JavaScript", "jvm.dll": "Java",
}
FOREIGN_FUNCTION_LIBRARIES = ("libffi",)

# Code that finds Windows functions by itself. A normal compiler never writes these bytes.
SHELLCODE = (
    (re.compile(rb"\xfc\x48\x83\xe4\xf0\xe8"), "the start of common 64-bit shellcode"),
    (re.compile(rb"\xfc\xe8.\x00\x00\x00\x60", re.S), "the start of common 32-bit shellcode"),
    (re.compile(rb"\x65\x48\x8b[\x04\x0c\x14\x1c\x24\x2c\x34\x3c]\x25\x60\x00\x00\x00|\x65\x48\x8b[\x40-\x7f]\x60"),
     "code that reads the process block to find Windows functions"),
    (re.compile(rb"\x64\xa1\x30\x00\x00\x00|\x64\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]\x30\x00\x00\x00"),
     "code that reads the process block to find Windows functions"),
)

# Functions that report scripts and events to Windows and to antivirus. Malware turns them off by overwriting their start.
REPORTING = {"amsi.dll": ("AmsiScanBuffer", "AmsiScanString", "AmsiOpenSession", "AmsiInitialize"),
             "ntdll.dll": ("EtwEventWrite", "EtwEventWriteFull", "NtTraceEvent")}


def _is_pe(data: bytes) -> bool:
    try:
        PEFile(data)
        return True
    except PEError:
        return False


def _row(dump_pid: int, name: str, severity: str, reason: str, detail: str = "") -> Finding:
    return {"pid": dump_pid, "name": name, "severity": severity, "reason": reason, "detail": detail}


def _where(region: Region) -> str:
    return f"{region.base:#x}-{region.end - 1:#x}"


def generators(dump: Minidump) -> List[str]:
    found = {CODE_GENERATORS[m.name] for m in dump.modules if m.name in CODE_GENERATORS}
    if any(m.name.startswith(FOREIGN_FUNCTION_LIBRARIES) for m in dump.modules):
        found.add("libffi")
    return sorted(found)


def _starts_like_code(region: Region, data: bytes) -> bool:
    """
    Tells an injected block from the bookkeeping memory of .NET or a browser.

    Injected code is allocated writable and executable in one piece and starts with instructions. Run-time
    compilers reserve first and commit later, or begin a block with a heap header or with zeros.
    """
    heap_header = data[0x10:0x14] == b"\xee\xff\xee\xff"
    return (region.allocation_protect == 0x40 and region.base == region.allocation_base
            and not heap_header and data[:8] != bytes(8))


def assess_region(region: Region, data: bytes, makes_code: List[str], thread_starts: int, threads_inside: int) -> Optional[Finding]:
    """Judge one executable region that no program file backs. None means it is empty."""
    filled = len(data) - data.count(0)
    if not filled:
        return None
    kind = "mapped" if region.kind == MEM_MAPPED else "private"
    what = f"{region.protection} {kind} memory without a program file"
    marks = [text for pattern, text in SHELLCODE if pattern.search(data)]
    if data[:2] == b"MZ" and _is_pe(data):
        severity, reason = "HIGH", f"{what} holds a whole program (PE header), a sign of injected code"
    elif thread_starts:
        severity, reason = "HIGH", f"A thread was started inside {what}, a sign of injected code"
    elif marks:
        severity, reason = "HIGH", f"{what} holds {marks[0]}"
    elif data[:2] == b"MZ":
        severity, reason = "HIGH", f"{what} starts with a program header (MZ), a sign of injected code"
    elif filled < SMALL_STUB_BYTES:
        severity, reason = "LOW", f"{what} holds only {filled} bytes, as small hooks do"
    elif makes_code and ("libffi" in makes_code or not _starts_like_code(region, data)):
        severity, reason = "LOW", f"{what}, expected because this process makes code at run time ({', '.join(makes_code)})"
    elif threads_inside:
        severity, reason = "HIGH", f"A thread is running code in {what}"
    else:
        severity, reason = "MEDIUM", f"{what} holds code or data"
    return {"severity": severity, "reason": reason}


def _open_file(path: str, wide: bool, limit: int) -> Optional[PEFile]:
    """The program file of a module. A 32-bit process says System32 when it means SysWOW64."""
    if not wide:
        path = re.sub(r"(?i)\\system32\\", r"\\SysWOW64\\", path)
    try:
        file = Path(path)
        return PEFile(file.read_bytes()) if file.stat().st_size <= limit else None
    except (OSError, ValueError):
        return None


def _patched_functions(file: PEFile, name: str, changes) -> List[str]:
    wanted = REPORTING.get(name, ())
    out = []
    for function, address in exports(file) if wanted else []:
        if function in wanted and any(c.address < address + 16 and c.address + c.length > address for c in changes):
            out.append(function)
    return out


def code_injection(dump: Minidump, pid: int, name: str) -> List[Finding]:
    if not dump.regions:
        raise DumpError("the dump has no list of memory regions")
    makes_code, out, quiet = generators(dump), [], []
    for region in dump.regions:
        if region.state != MEM_COMMIT or region.kind == MEM_IMAGE or not region.executable:
            continue
        data = dump.read(region.base, min(region.size, SCAN_BYTES))
        starts = sum(1 for t in dump.threads if t.start and region.base <= t.start < region.end)
        inside = sum(1 for t in dump.threads if t.instruction and region.base <= t.instruction < region.end)
        found = assess_region(region, data, makes_code, starts, inside)
        if not found:
            continue
        row = _row(pid, name, found["severity"], found["reason"], f"{_where(region)} first bytes {data[:16].hex()}")
        (quiet if found["severity"] == "LOW" else out).append(row)

    main = dump.modules[0].base if dump.modules else None
    for module in dump.modules:
        if module.base == main:
            continue  # the hollowing check compares the program itself
        file = _open_file(module.path, dump.is_64bit, MODULE_FILE_LIMIT)
        if file is None or file.is_dotnet:
            continue
        try:
            loaded = PEFile(dump.read(module.base, 0x1000))
        except PEError:
            continue
        if not loaded.same_program(file):
            continue  # updated on disk since it was loaded, so there is nothing to compare with
        _, changes = changed_code(file, module.base, dump.read)
        disabled = _patched_functions(file, module.name, changes)
        largest = max(changes, key=lambda c: c.length, default=None)
        if disabled:
            out.append(_row(pid, name, "HIGH", f"{', '.join(disabled)} in {module.name} was overwritten in memory, "
                                               "which turns off reporting to Windows or antivirus", module.path))
        elif largest and largest.length >= STOMP_BYTES:
            out.append(_row(pid, name, "MEDIUM", f"{largest.length} bytes of code in {module.name} differ from its file",
                            f"{module.path} at {module.base + largest.address:#x}"))
        elif changes:
            quiet.append(_row(pid, name, "LOW", f"{len(changes)} small change(s) in the code of {module.name}, as antivirus hooks make",
                              module.path))
    return out + quiet[:20]


def hollowing(dump: Minidump, pid: int, name: str) -> List[Finding]:
    if not dump.modules:
        raise DumpError("the dump has no list of modules")
    out: List[Finding] = []
    peb, main = dump.peb(), dump.modules[0]
    base = peb.get("image_base") or main.base
    region = dump.region_at(base)
    if region and region.state == MEM_COMMIT and region.kind != MEM_IMAGE:
        out.append(_row(pid, name, "HIGH", "The program at the image base is not backed by a file, so the original was replaced", _where(region)))
    elif dump.regions and (region is None or region.state != MEM_COMMIT):
        out.append(_row(pid, name, "HIGH", "Nothing is mapped at the image base, so the original program was removed", hex(base)))
    elif base != main.base:
        out.append(_row(pid, name, "HIGH", f"The process block points to {base:#x}, but {main.name} is loaded at {main.base:#x}", main.path))
    if out:
        return out

    file = _open_file(main.path, dump.is_64bit, MAX_FILE_BYTES)
    if file is None:
        return [_row(pid, name, "MEDIUM", "The program file is gone or cannot be read, so the code in memory could not be compared", main.path)]
    try:
        loaded = PEFile(dump.read(base, 0x1000))
    except PEError:
        return [_row(pid, name, "HIGH", "The program header in memory was wiped or overwritten", main.path)]
    # Windows rewrites the header of .NET programs while it loads them.
    if not file.is_dotnet and not loaded.same_program(file):
        return [_row(pid, name, "MEDIUM", "The program in memory is not the one in its file. It was replaced, or updated while it ran", main.path)]
    compared, changes = changed_code(file, base, dump.read)
    total = sum(c.length for c in changes)
    if compared and total / compared >= REPLACED_SHARE:
        out.append(_row(pid, name, "HIGH", f"{100 * total / compared:.0f}% of the program's code in memory differs from its file", main.path))
    elif any(c.length >= STOMP_BYTES for c in changes):
        out.append(_row(pid, name, "HIGH", f"{total} bytes of the program's code in memory differ from its file", main.path))
    elif changes:
        out.append(_row(pid, name, "LOW", f"{len(changes)} small change(s) in the program's code", main.path))
    if not compared:
        out.append(_row(pid, name, "INFO", "The program has no fixed code to compare (packed program)", main.path))
    else:
        out.append(_row(pid, name, "INFO", f"Compared {compared // 1024} KB of code in memory with the file", main.path))
    return out


CHECKS: Dict[str, Callable[[Minidump, int, str], List[Finding]]] = {
    "spectra_codeinjection": code_injection, "spectra_hollowing": hollowing}


def run(check: str, path: str, pid: int, name: str = "") -> List[Finding]:
    """Raises DumpError if the dump cannot answer the check."""
    try:
        with Minidump(path) as dump:
            return CHECKS[check](dump, pid, name or (dump.modules[0].name if dump.modules else ""))
    except OSError as exc:
        raise DumpError(f"the dump file cannot be opened: {exc}")
