"""
Code injection and process hollowing, read from the dump of one process.

These checks see real memory, unlike the live checks of the same name. They do
not need a RAM image. Volatility is not involved: it needs the kernel's own
structures, and a process dump does not hold them.
"""

import importlib.util
import re
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from server.pipeline.minidump import MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, DumpError, Minidump, Region
from server.pipeline.pe_image import MAX_FILE_BYTES, PEError, PEFile, changed_code, exports

Finding = Dict[str, Any]


def _load_rules():
    """The rules that the Volatility plugins use as well. The folder name has a space, so it is no package."""
    root = Path(getattr(sys, "_MEIPASS", "")) if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("spectra_rules", root / "custom plugins" / "spectra_rules.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rules = _load_rules()

SCAN_BYTES = 4 * 1024 * 1024
STOMP_BYTES = 256
MODULE_FILE_LIMIT = 64 * 1024 * 1024
REPLACED_SHARE = 0.25

# Functions that report scripts and events to Windows and to antivirus. Malware turns them off by overwriting their start.
REPORTING = {"amsi.dll": ("AmsiScanBuffer", "AmsiScanString", "AmsiOpenSession", "AmsiInitialize"),
             "ntdll.dll": ("EtwEventWrite", "EtwEventWriteFull", "NtTraceEvent")}


def _row(dump_pid: int, name: str, severity: str, reason: str, detail: str = "") -> Finding:
    return {"pid": dump_pid, "name": name, "severity": severity, "reason": reason, "detail": detail}


def _grouped(rows: List[Finding]) -> List[Finding]:
    """One line for each kind of finding. A process can have dozens of regions with the same story."""
    out: Dict[str, Finding] = {}
    for row in rows:
        first = out.setdefault(row["reason"], {**row, "count": 0})
        first["count"] += 1
    for row in out.values():
        if row["count"] == 1:
            del row["count"]
    return list(out.values())


def _where(region: Region) -> str:
    return f"{region.base:#x}-{region.end - 1:#x}"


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
    makes_code, out, quiet = rules.code_generators(m.name for m in dump.modules), [], []
    for region in dump.regions:
        if region.state != MEM_COMMIT or region.kind == MEM_IMAGE or not region.executable:
            continue
        data = dump.read(region.base, min(region.size, SCAN_BYTES))
        starts = sum(1 for t in dump.threads if t.start and region.base <= t.start < region.end)
        inside = sum(1 for t in dump.threads if t.instruction and region.base <= t.instruction < region.end)
        found = rules.assess_private_code(
            f"{region.protection} {'mapped' if region.kind == MEM_MAPPED else 'private'} memory without a program file", data, makes_code,
            whole_block=region.kind != MEM_MAPPED and region.allocation_protect == 0x40 and region.base == region.allocation_base, thread_starts=starts, threads_inside=inside)
        if not found:
            continue
        row = _row(pid, name, found["severity"], found["reason"], f"{_where(region)} first bytes {data[:16].hex()}")
        (quiet if found["severity"] == "LOW" else out).append(row)

    main = dump.modules[0].base if dump.modules else None
    for module in dump.modules:
        if module.base == main:
            continue  # the hollowing check compares the program itself
        file = _open_file(module.path, dump.is_64bit, MODULE_FILE_LIMIT)
        if file is None or file.is_dotnet or module.name in rules.SELF_CHANGING:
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
    return _grouped(out) + _grouped(quiet)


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
        out.append(_row(pid, name, "INFO", f"Compared {compared // 1024} KB of code in memory with the program file: {'some of it differs, see above' if changes else 'it is the same'}", main.path))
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
