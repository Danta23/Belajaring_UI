"""Backend configuration management for Netmon_UI."""

from __future__ import annotations

import ipaddress
import os
import secrets
from pathlib import Path
from typing import List

from dotenv import load_dotenv
from pydantic import BaseModel, Field

_ENV_FILE = Path(__file__).resolve().parents[1] / ".env"


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _parse_subnets(raw: str | None) -> List[str]:
    if not raw:
        return []
    cidrs: List[str] = []
    for part in raw.split(","):
        candidate = part.strip()
        if not candidate:
            continue
        try:
            net = ipaddress.ip_network(candidate, strict=False)
            cidrs.append(str(net))
        except ValueError:
            continue
    return cidrs


def _parse_github_admin_ids(raw: str | None) -> List[str]:
    admin_ids = set()
    for value in (raw or "").split(","):
        candidate = value.strip()
        if not candidate:
            continue
        if not candidate.isdecimal() or int(candidate) < 1:
            raise ValueError("NETMON_GITHUB_ADMIN_IDS must contain positive numeric GitHub IDs")
        admin_ids.add(str(int(candidate)))
    return sorted(admin_ids)


class BackendSettings(BaseModel):
    """Runtime settings loaded from environment variables with safe defaults."""

    app_name: str = "Netmon_UI"
    version: str = "1.0.0"
    host: str = Field(default_factory=lambda: os.getenv("NETMON_HOST", "127.0.0.1"))
    port: int = Field(default_factory=lambda: _env_int("NETMON_PORT", 8745, 1))
    data_dir: Path = Field(
        default_factory=lambda: Path(os.getenv("NETMON_DATA_DIR", "./data")).resolve()
    )
    database_url: str = Field(
        default_factory=lambda: os.getenv(
            "NETMON_DATABASE_URL",
            f"sqlite:///{(Path(os.getenv('NETMON_DATA_DIR', './data')).resolve() / 'netmon.db')}",
        )
    )
    secret_key: str = Field(
        default_factory=lambda: os.getenv("NETMON_SECRET_KEY") or secrets.token_hex(32)
    )
    admin_username: str = Field(
        default_factory=lambda: os.getenv("NETMON_ADMIN_USERNAME", "admin")
    )
    admin_password: str = Field(
        default_factory=lambda: os.getenv("NETMON_ADMIN_PASSWORD", "netmon-admin-change-me")
    )
    session_ttl_minutes: int = Field(
        default_factory=lambda: _env_int("NETMON_SESSION_TTL_MINUTES", 480, 5)
    )
    data_retention_days: int = Field(
        default_factory=lambda: _env_int("NETMON_DATA_RETENTION_DAYS", 90, 1)
    )
    audit_retention_days: int = Field(
        default_factory=lambda: _env_int("NETMON_AUDIT_LOG_RETENTION_DAYS", 365, 1)
    )
    authorized_subnets: List[str] = Field(
        default_factory=lambda: _parse_subnets(os.getenv("NETMON_AUTHORIZED_SUBNETS"))
    )
    pairing_allowed_subnets: List[str] = Field(
        default_factory=lambda: _parse_subnets(
            os.getenv("NETMON_PAIRING_ALLOWED_CIDRS")
            or os.getenv("NETMON_AUTHORIZED_SUBNETS")
        )
    )
    pairing_public_url: str = Field(
        default_factory=lambda: os.getenv("NETMON_PAIRING_PUBLIC_URL", "").rstrip("/")
    )
    discovery_interval_seconds: int = Field(
        default_factory=lambda: _env_int("NETMON_DISCOVERY_INTERVAL_SECONDS", 120, 15)
    )
    latency_interval_seconds: int = Field(
        default_factory=lambda: _env_int("NETMON_LATENCY_INTERVAL_SECONDS", 30, 5)
    )
    server_metric_interval_seconds: int = Field(
        default_factory=lambda: _env_int("NETMON_SERVER_METRIC_INTERVAL_SECONDS", 10, 3)
    )
    nmap_enable_os_detection: bool = Field(
        default_factory=lambda: _env_bool("NETMON_NMAP_ENABLE_OS_DETECTION", False)
    )
    traffic_enabled: bool = Field(
        default_factory=lambda: _env_bool("NETMON_TRAFFIC_ENABLED", False)
    )
    traffic_interface: str = Field(
        default_factory=lambda: os.getenv("NETMON_TRAFFIC_INTERFACE", "")
    )
    glances_url: str = Field(
        default_factory=lambda: os.getenv("NETMON_GLANCES_URL", "http://127.0.0.1:61208/api/4")
    )
    mqtt_enabled: bool = Field(
        default_factory=lambda: _env_bool("NETMON_MQTT_ENABLED", False)
    )
    mqtt_broker: str = Field(
        default_factory=lambda: os.getenv("NETMON_MQTT_BROKER", "127.0.0.1")
    )
    mqtt_port: int = Field(
        default_factory=lambda: _env_int("NETMON_MQTT_PORT", 1883, 1)
    )
    mqtt_tls: bool = Field(
        default_factory=lambda: _env_bool("NETMON_MQTT_TLS", False)
    )
    tls_cert: str = Field(default_factory=lambda: os.getenv("NETMON_TLS_CERT", ""))
    tls_key: str = Field(default_factory=lambda: os.getenv("NETMON_TLS_KEY", ""))
    smtp_host: str = Field(default_factory=lambda: os.getenv("NETMON_SMTP_HOST", ""))
    smtp_port: int = Field(default_factory=lambda: _env_int("NETMON_SMTP_PORT", 587, 1))
    smtp_username: str = Field(default_factory=lambda: os.getenv("NETMON_SMTP_USERNAME", ""))
    smtp_password: str = Field(default_factory=lambda: os.getenv("NETMON_SMTP_PASSWORD", ""))
    smtp_sender: str = Field(default_factory=lambda: os.getenv("NETMON_SMTP_SENDER", ""))
    smtp_starttls: bool = Field(default_factory=lambda: _env_bool("NETMON_SMTP_STARTTLS", True))
    smtp_ssl: bool = Field(default_factory=lambda: _env_bool("NETMON_SMTP_SSL", False))
    github_oauth_client_id: str = Field(
        default_factory=lambda: os.getenv("NETMON_GITHUB_CLIENT_ID", "")
    )
    github_oauth_client_secret: str = Field(
        default_factory=lambda: os.getenv("NETMON_GITHUB_CLIENT_SECRET", "")
    )
    github_oauth_callback_url: str = Field(
        default_factory=lambda: os.getenv(
            "NETMON_GITHUB_CALLBACK_URL",
            "http://127.0.0.1:8745/api/auth/github/callback",
        )
    )
    github_admin_ids: List[str] = Field(
        default_factory=lambda: _parse_github_admin_ids(
            os.getenv("NETMON_GITHUB_ADMIN_IDS")
        )
    )
    email_verification_base_url: str = Field(
        default_factory=lambda: os.getenv(
            "NETMON_EMAIL_VERIFICATION_BASE_URL", "http://127.0.0.1:8745"
        )
    )
    email_verification_ttl_minutes: int = Field(
        default_factory=lambda: _env_int("NETMON_EMAIL_VERIFICATION_TTL_MINUTES", 30, 5)
    )
    enable_background_workers: bool = Field(
        default_factory=lambda: _env_bool("NETMON_ENABLE_WORKERS", True)
    )


def load_settings() -> BackendSettings:
    """Create settings and ensure data directory exists."""
    load_dotenv(dotenv_path=_ENV_FILE, override=False)
    settings = BackendSettings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    secret_file = settings.data_dir / ".secret_key"
    if not os.getenv("NETMON_SECRET_KEY"):
        if secret_file.exists():
            stored = secret_file.read_text(encoding="utf-8").strip()
            if len(stored) >= 32:
                settings.secret_key = stored
        else:
            secret_file.write_text(settings.secret_key, encoding="utf-8")
            try:
                os.chmod(secret_file, 0o600)
            except OSError:
                pass
    return settings
