"""Arch & Debian Linux authorized endpoint agent."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
from typing import Optional, Tuple

import psutil

from agents.common.runner import NetmonAgentRunner


def _detect_linux_distro() -> str:
    if os.path.exists("/etc/os-release"):
        try:
            content = open("/etc/os-release", "r", encoding="utf-8").read()
            m = re.search(r'^PRETTY_NAME="([^"]+)"', content, re.MULTILINE)
            if m:
                return m.group(1)
        except OSError:
            pass
    return "Linux"


def linux_foreground_app() -> Optional[Tuple[str, str]]:
    """
    Detect foreground app transparently on X11 (xprop/xdotool) or supported Wayland compositors.
    Under strict Wayland isolation without compositor introspection, returns None rather than guessing.
    """
    if platform.system().lower() != "linux":
        return None
    session_type = os.getenv("XDG_SESSION_TYPE", "").lower()

    # Wayland compositor-native queries (only if explicitly exposed by compositor)
    if session_type == "wayland":
        if shutil.which("hyprctl") and os.getenv("HYPRLAND_INSTANCE_SIGNATURE"):
            try:
                out = subprocess.check_output(["hyprctl", "activewindow", "-j"], text=True, timeout=2)
                data = json.loads(out)
                cls = data.get("class") or ""
                if cls:
                    return (cls, cls)
            except Exception:
                pass
        if shutil.which("swaymsg") and os.getenv("SWAYSOCK"):
            try:
                out = subprocess.check_output(["swaymsg", "-t", "get_tree"], text=True, timeout=2)
                tree = json.loads(out)
                focused = _find_sway_focused(tree)
                if focused:
                    return focused
            except Exception:
                pass

    # X11 / XWayland fallback
    if shutil.which("xprop") and os.getenv("DISPLAY"):
        try:
            root_out = subprocess.check_output(
                ["xprop", "-root", "_NET_ACTIVE_WINDOW"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=2,
            )
            m = re.search(r"window id #\s*(0x[0-9a-fA-F]+)", root_out)
            if m and m.group(1) != "0x0":
                wid = m.group(1)
                win_out = subprocess.check_output(
                    ["xprop", "-id", wid, "WM_CLASS", "_NET_WM_PID"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=2,
                )
                cls_m = re.search(r'WM_CLASS\(STRING\)\s*=\s*"[^"]*",\s*"([^"]+)"', win_out)
                pid_m = re.search(r"_NET_WM_PID\(CARDINAL\)\s*=\s*(\d+)", win_out)
                app_name = cls_m.group(1) if cls_m else ""
                exe_id = app_name
                if pid_m:
                    try:
                        proc = psutil.Process(int(pid_m.group(1)))
                        app_name = app_name or proc.name()
                        exe_id = proc.exe() or app_name
                    except Exception:
                        pass
                if app_name:
                    return (app_name, exe_id)
        except Exception:
            pass
    return None


def _find_sway_focused(node: dict) -> Optional[Tuple[str, str]]:
    if node.get("focused") and (node.get("app_id") or (node.get("window_properties") or {}).get("class")):
        app_id = node.get("app_id") or (node.get("window_properties") or {}).get("class")
        return (str(app_id), str(app_id))
    for child in node.get("nodes", []) + node.get("floating_nodes", []):
        found = _find_sway_focused(child)
        if found:
            return found
    return None


def linux_idle_seconds() -> float:
    if shutil.which("xprintidle") and os.getenv("DISPLAY"):
        try:
            ms = int(subprocess.check_output(["xprintidle"], text=True, timeout=2).strip())
            return ms / 1000.0
        except Exception:
            pass
    return 0.0


def main() -> int:
    distro = _detect_linux_distro()
    session_type = os.getenv("XDG_SESSION_TYPE", "unknown")
    note = (
        f"Session type: {session_type}. On Wayland, compositors isolate cross-window focus metadata unless "
        "explicitly exposed (e.g., Sway/Hyprland); X11 sessions use _NET_ACTIVE_WINDOW."
    )
    runner = NetmonAgentRunner(
        os_label=distro,
        category="linux",
        foreground_fn=linux_foreground_app,
        idle_fn=linux_idle_seconds,
        limitation_note=note,
    )
    return runner.run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
