"""Persistent user preferences for theme, typography, accessibility, and connection."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Optional


ACCENT_PRESETS: Dict[str, str] = {
    "Azure Pulse": "#3B82F6",
    "Cyan Signal": "#06B6D4",
    "Emerald Core": "#10B981",
    "Violet Glass": "#8B5CF6",
    "Rose Nova": "#EC4899",
    "Amber Alert": "#F59E0B",
    "Crimson Line": "#EF4444",
    "Indigo Deep": "#6366F1",
}

_DEFAULT_SERVER_URL = "http://127.0.0.1:8745"
_DEFAULT_VISIBLE_DEVICE_COLUMNS = [
    "display_name",
    "status",
    "ipv4",
    "os_name",
    "display_category",
    "latency_ms",
    "agent_paired",
    "mac_address",
    "manufacturer",
]
_PREVIOUS_COMPACT_DEVICE_COLUMNS = [
    "display_name",
    "status",
    "ipv4",
    "os_name",
    "display_category",
    "latency_ms",
    "agent_paired",
]
_LEGACY_VISIBLE_DEVICE_COLUMNS = [
    "display_name",
    "status",
    "ipv4",
    "mac_address",
    "manufacturer",
    "display_category",
    "os_name",
    "latency_ms",
    "agent_paired",
]
_ALL_VISIBLE_DEVICE_COLUMNS = [
    "display_name",
    "status",
    "ipv4",
    "device_model",
    "os_name",
    "live_bandwidth",
    "display_category",
    "latency_ms",
    "agent_paired",
    "data_source",
    "last_seen",
    "mac_address",
    "manufacturer",
]


def default_server_url() -> str:
    configured_url = os.getenv("NETMON_SERVER_URL", "").strip()
    if configured_url:
        return configured_url.rstrip("/")

    port = os.getenv("NETMON_PORT", "8745").strip() or "8745"
    return f"http://127.0.0.1:{port}"


def _configured_bind_url() -> Optional[str]:
    host = os.getenv("NETMON_HOST", "").strip()
    if not host:
        return None
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        host = f"[{host}]"
    port = os.getenv("NETMON_PORT", "8745").strip() or "8745"
    return f"http://{host}:{port}"


def default_settings_path() -> Path:
    override = os.getenv("NETMON_SETTINGS_PATH")
    if override:
        return Path(override).expanduser().resolve()
    if os.name == "nt":
        base = Path(os.getenv("APPDATA", Path.home() / "AppData" / "Roaming"))
    elif os.uname().sysname.lower() == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.getenv("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "Netmon_UI" / "settings.json"


@dataclass
class DesktopSettings:
    server_url: str = field(default_factory=default_server_url)
    verify_tls: bool = True
    last_username: str = "admin"

    # Appearance
    theme_mode: str = "dark"  # dark | light | system
    accent_color: str = "#3B82F6"
    transparency_intensity: int = 75  # 0..100
    interface_density: str = "comfortable"  # compact | comfortable | spacious

    # Typography
    font_family: str = ""  # empty = platform UI default
    font_size: int = 12
    font_weight: str = "regular"  # light | regular | medium | semibold | bold
    monospace_font: str = ""
    ui_scale: float = 1.0

    # Accessibility
    reduced_motion: bool = False
    high_contrast: bool = False
    larger_text: bool = False
    clear_focus_indicators: bool = True

    # Table / UI preferences
    visible_device_columns: list[str] = field(
        default_factory=lambda: list(_DEFAULT_VISIBLE_DEVICE_COLUMNS)
    )

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "DesktopSettings":
        target = path or default_settings_path()
        if not target.exists():
            return cls()
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
            known = {f for f in cls.__dataclass_fields__}
            filtered = {k: v for k, v in raw.items() if k in known}
            if filtered.get("visible_device_columns") in (
                _LEGACY_VISIBLE_DEVICE_COLUMNS,
                _PREVIOUS_COMPACT_DEVICE_COLUMNS,
                _ALL_VISIBLE_DEVICE_COLUMNS,
            ):
                filtered["visible_device_columns"] = list(
                    _DEFAULT_VISIBLE_DEVICE_COLUMNS
                )
            has_server_override = any(
                name in os.environ
                for name in ("NETMON_SERVER_URL", "NETMON_HOST", "NETMON_PORT")
            )
            legacy_urls = {_DEFAULT_SERVER_URL}
            bind_url = _configured_bind_url()
            if bind_url:
                legacy_urls.add(bind_url)
            if has_server_override and filtered.get("server_url") in legacy_urls:
                filtered["server_url"] = default_server_url()
            return cls(**filtered)
        except Exception:
            return cls()

    def save(self, path: Optional[Path] = None) -> Optional[Path]:
        target = path or default_settings_path()
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")
            return target
        except OSError:
            return None
