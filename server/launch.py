"""
Start a program the way a user does, so that its parent is Explorer.

A sample started by this tool directly has python.exe as its parent. The
language model then calls every program suspicious because of that parent, also
Notepad, and the result says nothing about SPECTRA.
"""
import ctypes
import os
import shlex
import subprocess
from typing import Dict, List, Union

import psutil

_EXTENDED_STARTUPINFO, _NEW_CONSOLE, _UNICODE_ENV = 0x80000, 0x10, 0x400
_ATTRIBUTE_PARENT = 0x20000


def _explorer() -> int:
    """The Explorer that shows the desktop, or 0."""
    user = ctypes.WinDLL("user32")
    user.GetShellWindow.restype = ctypes.c_void_p
    pid = ctypes.c_ulong()
    window = user.GetShellWindow()
    if window:
        user.GetWindowThreadProcessId(ctypes.c_void_p(window), ctypes.byref(pid))
    try:
        return pid.value if pid.value and psutil.Process(pid.value).name().lower() == "explorer.exe" else 0
    except psutil.Error:
        return 0


def _start_under(parent: int, command: str, folder: str) -> int:
    from ctypes import wintypes as w

    class StartupInfo(ctypes.Structure):
        _fields_ = [("cb", w.DWORD), ("reserved", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR),
                    *[(n, w.DWORD) for n in ("x", "y", "width", "height", "columns", "rows", "fill", "flags")],
                    ("show", w.WORD), ("reserved_size", w.WORD), ("reserved_data", ctypes.c_void_p),
                    ("stdin", w.HANDLE), ("stdout", w.HANDLE), ("stderr", w.HANDLE), ("attributes", ctypes.c_void_p)]

    class ProcessInformation(ctypes.Structure):
        _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]

    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.restype = w.HANDLE
    k.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, w.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
                                            ctypes.c_void_p, ctypes.c_void_p]
    k.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, w.DWORD, w.DWORD, ctypes.POINTER(ctypes.c_size_t)]
    k.CloseHandle.argtypes = [w.HANDLE]
    handle = w.HANDLE(k.OpenProcess(0x80, False, parent))  # PROCESS_CREATE_PROCESS
    if not handle.value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = ctypes.c_size_t()
        k.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
        attributes = ctypes.create_string_buffer(size.value)
        info, started = StartupInfo(), ProcessInformation()
        info.cb, info.attributes = ctypes.sizeof(info), ctypes.addressof(attributes)
        if not (k.InitializeProcThreadAttributeList(attributes, 1, 0, ctypes.byref(size))
                and k.UpdateProcThreadAttribute(attributes, 0, _ATTRIBUTE_PARENT, ctypes.byref(handle), ctypes.sizeof(handle), None, None)
                and k.CreateProcessW(None, ctypes.create_unicode_buffer(command), None, None, False,
                                     _EXTENDED_STARTUPINFO | _NEW_CONSOLE | _UNICODE_ENV, None, folder or None,
                                     ctypes.byref(info), ctypes.byref(started))):
            raise ctypes.WinError(ctypes.get_last_error())
        k.CloseHandle(started.thread)
        k.CloseHandle(started.process)
        return started.pid
    finally:
        k.CloseHandle(handle)


def start(command: Union[str, List[str]], folder: str = "") -> Dict[str, object]:
    """Start a command. Returns its PID and who its parent is. The program gets the rights of the desktop user."""
    if os.name == "nt":
        line = command if isinstance(command, str) else subprocess.list2cmdline(command)
        shell = _explorer()
        if shell:
            return {"pid": _start_under(shell, line, folder), "parent": "explorer.exe"}
        started = subprocess.Popen(line, cwd=folder or None, creationflags=_NEW_CONSOLE)
    else:
        started = subprocess.Popen(shlex.split(command) if isinstance(command, str) else command, cwd=folder or None,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return {"pid": started.pid, "parent": "this tool, because no desktop was found"}
