"""
[INPUT]: Uses the inherited Windows shutdown event from the native process launcher.
[OUTPUT]: Provides a nonblocking shutdown check for the local ASGI server.
[POS]: Allows contained Windows engines to close cleanly before job termination.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import ctypes
from collections.abc import Callable
from ctypes import wintypes


def shutdown_probe(encoded_handle: str | None) -> Callable[[], bool]:
    if (
        encoded_handle is None or not 1 <= len(encoded_handle) <= 20
        or not encoded_handle.isascii() or not encoded_handle.isdecimal()
    ):
        raise ValueError("Invalid inherited shutdown event")
    handle = int(encoded_handle)
    if not 1 <= handle < (1 << (8 * ctypes.sizeof(ctypes.c_void_p))) - 1:
        raise ValueError("Invalid inherited shutdown event")

    kernel = ctypes.WinDLL("kernel32.dll", winmode=0x00000800)
    wait = kernel.WaitForSingleObject
    wait.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    wait.restype = wintypes.DWORD

    # The parent passes a wait-only handle. An invalid handle prevents startup.
    if wait(handle, 0) not in (0, 258):
        raise ValueError("Invalid inherited shutdown event")

    def requested() -> bool:
        # A signaled event or an invalid wait ends the worker.
        return wait(handle, 0) != 258

    return requested
