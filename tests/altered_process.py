"""
Puts a paused, harmless Windows program into the states that injection and hollowing leave behind.

Nothing here runs: the program is paused before it is changed and ended after
the dump, and the bytes that are written do nothing useful. Only for testing
the memory checks.
"""
import ctypes
import sys
import time
from ctypes import wintypes
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from server import launch  # noqa: E402

PING = r"C:\Windows\System32\PING.EXE"
RWX, RX = 0x40, 0x20


class Paused:
    def __init__(self, command):
        self.pid = launch.start(command)["pid"]
        self.process = psutil.Process(self.pid)
        time.sleep(4)
        self.name = Path(command[0]).name
        psutil.Process(self.pid).suspend()
        self.api = k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.OpenProcess.restype = wintypes.HANDLE
        k.VirtualAllocEx.restype = ctypes.c_void_p
        k.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        k.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        k.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]
        k.CreateRemoteThread.restype = wintypes.HANDLE
        k.CreateRemoteThread.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
        self.handle = k.OpenProcess(0x1FFFFF, False, self.pid)
        assert self.handle, ctypes.get_last_error()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.process.kill()
        self.process.wait(10)

    def allocate(self, data, protection):
        address = self.api.VirtualAllocEx(self.handle, None, len(data), 0x3000, RWX)
        assert address, ctypes.get_last_error()
        self.write(address, data)
        if protection != RWX:
            old = wintypes.DWORD()
            assert self.api.VirtualProtectEx(self.handle, address, len(data), protection, ctypes.byref(old))
        return address

    def write(self, address, data, already_writable=False):
        if already_writable:
            assert self.api.WriteProcessMemory(self.handle, address, data, len(data), None), ctypes.get_last_error()
            return
        old = wintypes.DWORD()
        assert self.api.VirtualProtectEx(self.handle, address, len(data), RWX, ctypes.byref(old)), ctypes.get_last_error()
        assert self.api.WriteProcessMemory(self.handle, address, data, len(data), None), ctypes.get_last_error()
        self.api.VirtualProtectEx(self.handle, address, len(data), old.value, ctypes.byref(old))

    def paused_thread_at(self, address):
        """CREATE_SUSPENDED, so the thread exists but never runs."""
        assert self.api.CreateRemoteThread(self.handle, None, 0, address, None, 0x4, None), ctypes.get_last_error()
