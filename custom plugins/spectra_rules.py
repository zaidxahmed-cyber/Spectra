"""
Decision rules shared by the six SPECTRA checks.

The live checks (spectra_live.py) and the Volatility 3 plugins (spectra_*.py)
collect their facts in different ways but judge them here, so "suspicious
parent" means the same thing in both. Everything in this file is a pure
function: no process, registry or memory access.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional

Finding = Dict[str, Any]

SYSTEM32 = "c:\\windows\\system32\\"
SYSWOW64 = "c:\\windows\\syswow64\\"
TRUSTED_FOLDERS = (SYSTEM32, SYSWOW64, "c:\\program files\\", "c:\\program files (x86)\\")
USER_WRITABLE = ("\\appdata\\", "\\temp\\", "\\tmp\\", "\\downloads\\", "\\users\\public\\", "\\programdata\\")

EXPECTED_PARENTS: Dict[str, List[str]] = {
    "svchost.exe": ["services.exe"],
    "lsass.exe": ["wininit.exe"],
    "services.exe": ["wininit.exe"],
    "spoolsv.exe": ["services.exe"],
    "taskhostw.exe": ["svchost.exe"],
    "winlogon.exe": ["smss.exe"],
    "csrss.exe": ["smss.exe"],
    "wininit.exe": ["smss.exe"],
    "explorer.exe": ["userinit.exe", "explorer.exe", "winlogon.exe", "svchost.exe"],
}

# The parents of these exit during a normal boot or logon, so a missing parent
# says nothing about them.
PARENT_NORMALLY_EXITS = {"winlogon.exe", "csrss.exe", "wininit.exe", "explorer.exe"}

EXPECTED_FOLDERS: Dict[str, str] = {
    name: SYSTEM32
    for name in ("svchost.exe", "lsass.exe", "winlogon.exe", "csrss.exe", "services.exe",
                 "spoolsv.exe", "taskhostw.exe", "smss.exe", "wininit.exe")
}
EXPECTED_FOLDERS["explorer.exe"] = "c:\\windows\\"

SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe",
                "mshta.exe", "wscript.exe", "cscript.exe"}
# Web, mail, name lookup, remote shell, push messages, calls.
USUAL_PORTS = {22, 25, 53, 80, 110, 143, 443, 465, 587, 853, 993, 995, 3478, 5222, 5228, 8080, 8443}
DOCUMENT_APPS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
                 "acrord32.exe", "acrobat.exe"}

_CMDLINE_PATTERNS = (
    (re.compile(r"(?<!\S)[-/]e(?:c|nc?o?d?e?d?c?o?m?m?a?n?d?)?\s+[a-z0-9+/=]{16,}", re.I), "encoded PowerShell command"),
    (re.compile(r"frombase64string", re.I), "Base64 decoding in the command line"),
    (re.compile(r"download(?:string|data|file)", re.I), "download call in the command line"),
    (re.compile(r"invoke-expression|(?<![\w-])iex(?![\w-])", re.I), "Invoke-Expression in the command line"),
    (re.compile(r"reflection\.assembly", re.I), "in-memory .NET assembly load"),
    (re.compile(r"(?:javascript|vbscript):", re.I), "script URI in the command line"),
)


def canonical_path(path: str) -> str:
    """Lower-case a Windows path and turn kernel path forms into drive form.

    Volatility reports paths such as \\Device\\HarddiskVolume3\\Windows\\... .
    The volume is assumed to be C:, because a memory image does not say which
    letter it was mounted as.
    """
    p = (path or "").strip().strip('"').replace("/", "\\").lower()
    for prefix in ("\\??\\", "\\\\?\\"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    if p.startswith("\\systemroot\\"):
        p = "c:\\windows\\" + p[len("\\systemroot\\"):]
    p = re.sub(r"^\\device\\harddiskvolume\d+\\", r"c:\\", p)
    if p.startswith("\\") and not p.startswith("\\\\"):
        p = "c:" + p
    return p


def in_trusted_folder(path: str) -> bool:
    return canonical_path(path).startswith(TRUSTED_FOLDERS)


def in_user_writable_folder(path: str) -> bool:
    p = canonical_path(path)
    return not p.startswith(TRUSTED_FOLDERS) and any(part in p for part in USER_WRITABLE)


def finding(severity: str, reason: str, **detail: Any) -> Finding:
    return {"severity": severity, "reason": reason, **detail}


def assess_parent(name: str, parent_name: Optional[str]) -> Optional[Finding]:
    """parent_name is None when the parent has exited."""
    child = (name or "").lower()
    parent = (parent_name or "").lower() or None
    if child in SCRIPT_HOSTS and parent in DOCUMENT_APPS:
        return finding("HIGH", f"{child} was started by the document application {parent}")
    expected = EXPECTED_PARENTS.get(child)
    if not expected:
        return None
    if parent is None:
        if child in PARENT_NORMALLY_EXITS:
            return None
        return finding("MEDIUM", f"{child} should be started by {expected[0]}, but its parent has exited")
    if parent in expected:
        return None
    return finding("HIGH", f"{child} should be started by {expected[0]}, but was started by {parent}")


def assess_path(name: str, path: str) -> Optional[Finding]:
    child = (name or "").lower()
    if not path:
        return None
    actual = canonical_path(path)
    expected = EXPECTED_FOLDERS.get(child)
    if expected:
        if actual == expected + child:
            return None
        return finding("HIGH", f"{child} should run from {expected}, but runs from {actual}")
    if in_user_writable_folder(path):
        return finding("MEDIUM", f"{child} runs from a user-writable folder: {actual}")
    return None


def assess_cmdline(name: str, cmdline: str) -> List[Finding]:
    child = (name or "").lower()
    if child not in SCRIPT_HOSTS or not cmdline:
        return []
    found = [finding("HIGH", f"{child}: {label}") for rx, label in _CMDLINE_PATTERNS if rx.search(cmdline)]
    if child in ("rundll32.exe", "regsvr32.exe") and any(part in cmdline.lower() for part in USER_WRITABLE):
        found.append(finding("HIGH", f"{child} loads a file from a user-writable folder"))
    return found


def assess_autorun(value_data: str, target_name: str = "", target_path: str = "") -> Finding:
    """An autorun entry counts against the target only when it points at it."""
    data = canonical_path(str(value_data))
    path = canonical_path(target_path) if target_path else ""
    linked = bool(path and path in data)
    if any(rx.search(data) for rx, _ in _CMDLINE_PATTERNS):
        return finding("HIGH", "Autorun entry holds an encoded or in-memory command", points_to_target=linked)
    if linked and path.startswith(("c:\\program files\\", "c:\\program files (x86)\\")) and path.rsplit("\\", 1)[-1] not in SCRIPT_HOSTS:
        # Only an administrator can write there, and many installed programs start with Windows.
        return finding("LOW", "Autorun entry starts the examined program, which is installed in Program Files", points_to_target=True)
    if linked:
        # MEDIUM only: OneDrive, Teams and many others start this way from AppData.
        return finding("MEDIUM", "Autorun entry starts the examined program", points_to_target=True)
    return finding("LOW", "Autorun entry not linked to the examined process", points_to_target=False)


def is_external_ip(ip: str) -> bool:
    try:
        address = ipaddress.ip_address((ip or "").split("%")[0])
    except ValueError:
        return False
    if getattr(address, "ipv4_mapped", None):
        address = address.ipv4_mapped
    return not (address.is_private or address.is_loopback or address.is_link_local
                or address.is_unspecified or address.is_multicast)


def assess_connection(remote_ip: str, state: str, name: str = "", port: int = 0) -> Finding:
    """Almost every program goes online, so an external address counts only for script hosts and unusual ports."""
    if is_external_ip(remote_ip):
        what = f"onnection to external address {remote_ip} port {port} ({state or 'no state'})"
        if (name or "").lower() in SCRIPT_HOSTS:
            return finding("MEDIUM", f"{name.lower()} has a c{what}", external=True)
        if port not in USUAL_PORTS:
            return finding("MEDIUM", f"C{what}, an unusual port", external=True)
        return finding("LOW", f"C{what}", external=True)
    return finding("LOW", "Local or private address, or a listening socket", external=False)


# Programs that hold these modules make code at run time, so executable private memory is normal in them.
CODE_GENERATORS = {
    "clr.dll": ".NET", "coreclr.dll": ".NET", "clrjit.dll": ".NET", "mscorwks.dll": ".NET",
    "jscript9.dll": "JavaScript", "chakra.dll": "JavaScript", "chakracore.dll": "JavaScript", "v8.dll": "JavaScript",
    "chrome.dll": "JavaScript", "msedge.dll": "JavaScript", "libcef.dll": "JavaScript", "libglesv2.dll": "JavaScript",
    "node.exe": "JavaScript", "d3d10warp.dll": "software graphics", "xul.dll": "JavaScript", "jvm.dll": "Java",
}
SMALL_STUB_BYTES = 64

# Code that finds Windows functions by itself. A normal compiler never writes these bytes.
SHELLCODE = (
    (re.compile(rb"\xfc\x48\x83\xe4\xf0\xe8"), "the start of common 64-bit shellcode"),
    (re.compile(rb"\xfc\xe8.\x00\x00\x00\x60", re.S), "the start of common 32-bit shellcode"),
    (re.compile(rb"\x65\x48\x8b[\x04\x0c\x14\x1c\x24\x2c\x34\x3c]\x25\x60\x00\x00\x00|\x65\x48\x8b[\x40-\x7f]\x60"),
     "code that reads the process block to find Windows functions"),
    (re.compile(rb"\x64\xa1\x30\x00\x00\x00|\x64\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]\x30\x00\x00\x00"),
     "code that reads the process block to find Windows functions"),
)

# These patch their own code while they start.
SELF_CHANGING = {"clr.dll", "coreclr.dll", "mscorwks.dll", "jvm.dll"}


def code_generators(module_names: Iterable[str]) -> List[str]:
    names = {name.lower() for name in module_names if name}
    found = {CODE_GENERATORS[name] for name in names if name in CODE_GENERATORS}
    if any(name.startswith("libffi") for name in names):
        found.add("libffi")
    return sorted(found)


def is_pe(data: bytes) -> bool:
    at = int.from_bytes(data[0x3C:0x40], "little")
    return data[:2] == b"MZ" and 0 < at < len(data) - 4 and data[at:at + 4] == b"PE\0\0"


def starts_like_code(data: bytes) -> bool:
    """
    Run-time compilers begin a block with a heap header, zeros or a table of numbers. Injected code begins with
    instructions, and six FF bytes in a row there are a negative number, not instructions.
    """
    heap = b"\xee\xff\xee\xff"
    return heap not in (data[0x10:0x14], data[0x08:0x0C]) and data[:4] != bytes(4) and data[2:8] != b"\xff" * 6


def assess_private_code(what: str, data: bytes, makes_code: List[str], whole_block: bool,
                        thread_starts: int = 0, threads_inside: int = 0) -> Optional[Finding]:
    """
    Judge executable memory that no program file backs. None means it is empty.

    whole_block  it was allocated writable and executable in one piece, as injected code is.
                 Run-time compilers reserve first and commit later.
    """
    filled = len(data) - data.count(0)
    if not filled:
        return None
    marks = [text for pattern, text in SHELLCODE if pattern.search(data)]
    if is_pe(data):
        return finding("HIGH", f"{what} holds a whole program (PE header), a sign of injected code")
    if thread_starts:
        return finding("HIGH", f"A thread was started inside {what}, a sign of injected code")
    if marks:
        return finding("HIGH", f"{what} holds {marks[0]}")
    if data[:2] == b"MZ":
        return finding("HIGH", f"{what} starts with a program header (MZ), a sign of injected code")
    if filled < SMALL_STUB_BYTES:
        return finding("LOW", f"{what} holds only {filled} bytes, as small hooks do")
    if makes_code and ("libffi" in makes_code or not whole_block or not starts_like_code(data)):
        return finding("LOW", f"{what}, expected because this process makes code at run time ({', '.join(makes_code)})")
    if threads_inside:
        return finding("HIGH", f"A thread is running code in {what}")
    return finding("MEDIUM", f"{what} holds code or data")


def basename(path: str) -> str:
    return (path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def assess_image_mapping(name: str, peb_base: Optional[int], section_base: Optional[int],
                         mapped_file: Optional[str], base_has_vad: bool, protection: str = "") -> List[Finding]:
    """Compare what the PEB claims with what the kernel mapped (process hollowing)."""
    out: List[Finding] = []
    if peb_base is not None and section_base is not None and peb_base != section_base:
        out.append(finding("HIGH", f"PEB image base {peb_base:#x} differs from the kernel section base {section_base:#x}"))
    if not base_has_vad:
        out.append(finding("HIGH", "No memory region exists at the image base, so the original image was unmapped"))
    elif not mapped_file:
        out.append(finding("HIGH", "The memory at the image base is not backed by a file"))
    else:
        # EPROCESS keeps only the first 15 characters of the name.
        mapped, claimed = basename(mapped_file), (name or "").lower()
        if claimed and not (mapped == claimed or (len(claimed) >= 14 and mapped.startswith(claimed[:14]))):
            out.append(finding("HIGH", f"Process is named {claimed}, but {mapped} is mapped at its image base"))
        if protection and protection != "PAGE_EXECUTE_WRITECOPY":
            out.append(finding("MEDIUM", f"Image is mapped {protection} instead of PAGE_EXECUTE_WRITECOPY"))
    return out
