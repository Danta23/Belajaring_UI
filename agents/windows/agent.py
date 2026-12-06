"""Windows 11 authorized endpoint agent."""

from __future__ import annotations

import ctypes
import platform
from typing import Optional, Tuple

import psutil

from agents.common.runner import NetmonAgentRunner


def windows_foreground_app() -> Optional[Tuple[str, str]]:
    """Query active foreground window process name and executable on Windows."""
    if platform.system().lower() != "windows":
        return None
    try:
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid = ctypes.c_ulong(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value:
            return None
        proc = psutil.Process(pid.value)
        name = proc.name()
        exe = proc.exe() or name
        return (name[:-4] if name.lower().endswith(".exe") else name, exe)
    except Exception:
        return None


def windows_idle_seconds() -> float:
    """Query idle duration using Win32 GetLastInputInfo."""
    if platform.system().lower() != "windows":
        return 0.0
    try:
        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):  # type: ignore[attr-defined]
            tick = ctypes.windll.kernel32.GetTickCount()  # type: ignore[attr-defined]
            return max(0.0, (tick - lii.dwTime) / 1000.0)
    except Exception:
        pass
    return 0.0


def main() -> int:
    runner = NetmonAgentRunner(
        os_label="Windows 11",
        category="windows",
        foreground_fn=windows_foreground_app,
        idle_fn=windows_idle_seconds,
        limitation_note="Windows foreground detection reads active process executable only; UAC elevated windows may report limited path metadata.",
    )
    return runner.run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
