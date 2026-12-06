"""SQLAlchemy ORM models for Netmon_UI."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database.engine import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[Optional[str]] = mapped_column(String(254), unique=True, nullable=True, index=True)
    email_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    auth_provider: Mapped[str] = mapped_column(String(32), nullable=False, default="local")
    provider_subject: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="admin")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class GitHubOAuthFlow(Base):
    __tablename__ = "github_oauth_flows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    state_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    poll_token_hash: Mapped[str] = mapped_column(
        String(128), unique=True, nullable=False, index=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    user_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    error: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EmailVerificationToken(Base):
    __tablename__ = "email_verification_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class UserSession(Base):
    __tablename__ = "user_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_jti: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    client_info: Mapped[str] = mapped_column(String(255), nullable=False, default="")


class ApiToken(Base):
    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    token_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    scope: Mapped[str] = mapped_column(String(64), nullable=False, default="read_write")
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PairingToken(Base):
    __tablename__ = "pairing_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    created_by_user_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    device_label: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    used_by_device_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PairingRequest(Base):
    __tablename__ = "pairing_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    pairing_token_id: Mapped[int] = mapped_column(
        ForeignKey("pairing_tokens.id", ondelete="CASCADE"), index=True
    )
    poll_token_hash: Mapped[str] = mapped_column(
        String(128), unique=True, nullable=False, index=True
    )
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    agent_public_key: Mapped[str] = mapped_column(String(128), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    mac_address: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    ipv4: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    os_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    os_version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, default="desktop")
    agent_version: Mapped[str] = mapped_column(String(32), nullable=False, default="1.0.0")
    consent_app_tracking: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    consent_web_tracking: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    consent_software_inventory: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    pairing_mode: Mapped[str] = mapped_column(String(24), nullable=False, default="agent")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending", index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    device_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    decided_by_user_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PairingPortalGrant(Base):
    __tablename__ = "pairing_portal_grants"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PairingPortalSession(Base):
    __tablename__ = "pairing_portal_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AgentRequestNonce(Base):
    __tablename__ = "agent_request_nonces"
    __table_args__ = (
        UniqueConstraint("device_id", "nonce", name="uq_agent_request_device_nonce"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    logical_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, default="Unknown Device")
    custom_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    ipv4: Mapped[Optional[str]] = mapped_column(String(45), nullable=True, index=True)
    ipv6: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    mac_address: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    previous_macs_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    mac_randomized: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    manufacturer: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, default="other")
    custom_category: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    os_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    os_version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    os_confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    network_interface: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    connection_type: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    gateway_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    parent_switch_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    segment: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="online", index=True)
    latency_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    packet_loss_pct: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    discovery_method: Mapped[str] = mapped_column(String(64), nullable=False, default="manual")
    identification_confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    data_source: Mapped[str] = mapped_column(String(32), nullable=False, default="network_inferred")
    is_gateway: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_new: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    owner_user_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )

    # Authorized agent & consent flags
    agent_paired: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    pairing_mode: Mapped[str] = mapped_column(String(24), nullable=False, default="agent")
    browser_token_hash: Mapped[Optional[str]] = mapped_column(
        String(128), nullable=True, unique=True, index=True
    )
    agent_id: Mapped[Optional[str]] = mapped_column(String(128), unique=True, nullable=True, index=True)
    agent_token_hash: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    agent_public_key: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    agent_version: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    agent_last_sync: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    agent_paired_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    agent_revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    agent_paused: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    agent_consent_app_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    agent_consent_web_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    agent_consent_software_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    monitoring_app_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    monitoring_web_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    software_inventory_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")

    specification: Mapped[Optional["DeviceSpecification"]] = relationship(
        back_populates="device", uselist=False, cascade="all, delete-orphan"
    )
    observations: Mapped[list["DiscoveryObservation"]] = relationship(
        back_populates="device", cascade="all, delete-orphan"
    )


class DeviceSpecification(Base):
    __tablename__ = "device_specifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    system_manufacturer: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    system_model: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    model_identifier: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    cpu_vendor: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    cpu_model: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    cpu_arch: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    cpu_cores: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    cpu_logical: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    ram_total_bytes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    ram_available_bytes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    gpu_model: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    disks_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    interfaces_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    battery_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    temperatures_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    uptime_seconds: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    kernel_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    kernel_version: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    boot_time: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    process_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    installed_software_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="unavailable")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    device: Mapped[Device] = relationship(back_populates="specification")


class DeviceInterfaceMetric(Base):
    __tablename__ = "device_interface_metrics"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    rx_bytes_per_sec: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    tx_bytes_per_sec: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    cpu_percent: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    ram_percent: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    disk_percent: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    active_connections: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="agent_reported")


class DiscoveryObservation(Base):
    __tablename__ = "discovery_observations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    method: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    observed_mac: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    os_guess: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    open_ports_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    services_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    raw_summary_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    device: Mapped[Device] = relationship(back_populates="observations")


class MonitoringScope(Base):
    __tablename__ = "monitoring_scope"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    traffic_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    interface_name: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    capture_filter: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    authorized_subnets_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    tshark_metadata_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TrafficFlow(Base):
    __tablename__ = "traffic_flows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    dst_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    src_device_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    dst_device_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    protocol: Mapped[str] = mapped_column(String(32), nullable=False, default="TCP", index=True)
    src_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    bytes_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    packets_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    interface_name: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="tshark_metadata")


class DnsStat(Base):
    __tablename__ = "dns_stats"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    device_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False, default="")
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    query_type: Mapped[str] = mapped_column(String(16), nullable=False, default="A")
    query_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="network_inferred")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.55)


class LatencySample(Base):
    __tablename__ = "latency_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), nullable=True, index=True
    )
    target_host: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    is_gateway: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    rtt_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    min_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    max_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    jitter_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    packet_loss_pct: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    tool: Mapped[str] = mapped_column(String(32), nullable=False, default="gping")
    sampled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class SpeedtestRun(Base):
    __tablename__ = "speedtest_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    download_mbps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    upload_mbps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    ping_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    jitter_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    server_name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    server_location: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    isp: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    client_ip: Mapped[str] = mapped_column(String(45), nullable=False, default="")
    is_error: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    error_message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class ServerMetric(Base):
    __tablename__ = "server_metrics"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cpu_percent: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    ram_percent: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    ram_used_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ram_total_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    swap_percent: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    disk_percent: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    disk_read_bps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    disk_write_bps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    load_1m: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    load_5m: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    load_15m: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    process_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    net_rx_bps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    net_tx_bps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    docker_containers_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="psutil")
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class ApplicationSession(Base):
    __tablename__ = "application_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    app_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    executable_id: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    start_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    end_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    duration_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    is_foreground: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="agent_reported")
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WebsiteVisit(Base):
    __tablename__ = "website_visits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    browser: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown", index=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, default="general")
    start_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    end_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    active_duration_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    visit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="browser_extension")
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EventLog(Base):
    __tablename__ = "event_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="info")
    device_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    details_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    target_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    details_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
