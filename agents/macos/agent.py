"""macOS 27 authorized endpoint agent."""

from __future__ import annotations

import ctypes
import platform
import re
import subprocess
from typing import Optional, Tuple

from agents.common.runner import NetmonAgentRunner


def check_macos_accessibility_trusted() -> bool:
    """Transparently inspect macOS Accessibility permission (AXIsProcessTrusted) without bypassing TCC."""
    if platform.system().lower() != "darwin":
        return False
    try:
        lib = ctypes.cdll.LoadLibrary(
            "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices"
        )
        lib.AXIsProcessTrusted.restype = ctypes.c_bool
        return bool(lib.AXIsProcessTrusted())
    except Exception:
        return False


def macos_foreground_app() -> Optional[Tuple[str, str]]:
    """Query active foreground application name and CFBundleIdentifier via lsappinfo."""
    if platform.system().lower() != "darwin":
        return None
    try:
        front_asn = subprocess.check_output(
            ["lsappinfo", "front"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=2,
        ).strip()
        if not front_asn:
            return None
        info = subprocess.check_output(
            ["lsappinfo", "info", "-only", "name,bundleID", front_asn],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        name_m = re.search(r'"LSDisplayName"\s*=\s*"([^"]+)"', info)
        bundle_m = re.search(r'"CFBundleIdentifier"\s*=\s*"([^"]+)"', info)
        if name_m:
            return (name_m.group(1), bundle_m.group(1) if bundle_m else "")
    except Exception:
        pass
    return None


def macos_idle_seconds() -> float:
    """Query HIDIdleTime via IOKit ioreg."""
    if platform.system().lower() != "darwin":
        return 0.0
    try:
        out = subprocess.check_output(
            ["ioreg", "-c", "IOHIDSystem"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        m = re.search(r'"HIDIdleTime"\s*=\s*(\d+)', out)
        if m:
            return int(m.group(1)) / 1_000_000_000.0
    except Exception:
        pass
    return 0.0


def main() -> int:
    ax_ok = check_macos_accessibility_trusted()
    note = (
        f"macOS Accessibility trusted={ax_ok}. App bundle tracking uses lsappinfo front/bundleID; "
        "grant Accessibility in System Settings -> Privacy & Security only if extended window features are enabled."
    )
    runner = NetmonAgentRunner(
        os_label="macOS",
        category="mac",
        foreground_fn=macos_foreground_app,
        idle_fn=macos_idle_seconds,
        limitation_note=note,
    )
    return runner.run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
