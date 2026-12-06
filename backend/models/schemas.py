"""Pydantic schemas for Netmon_UI API requests and responses."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=254)
    password: str = Field(..., min_length=1, max_length=256)
    client_info: str = Field(default="Netmon_UI Desktop", max_length=255)


class RegistrationRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern="^[A-Za-z0-9_.-]+$")
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=10, max_length=256)


class ResendVerificationRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)


class GitHubPollRequest(BaseModel):
    poll_token: str = Field(..., min_length=16, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=10, max_length=256)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    username: str
    role: str


class ApiTokenCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    scope: str = Field(default="read_write", pattern="^(read_only|read_write|admin)$")
    expires_days: Optional[int] = Field(default=90, ge=1, le=3650)


class ApiTokenOut(BaseModel):
    id: int
    name: str
    token_prefix: str
    scope: str
    expires_at: Optional[datetime]
    revoked: bool
    last_used_at: Optional[datetime]
    created_at: datetime


class PairingTokenCreate(BaseModel):
    device_label: str = Field(default="", max_length=128)
    ttl_minutes: int = Field(default=30, ge=1, le=1440)


class PairingTokenOut(BaseModel):
    pairing_token: str
    expires_at: datetime
    device_label: str


class DevicePatch(BaseModel):
    custom_name: Optional[str] = Field(default=None, max_length=128)
    custom_category: Optional[str] = Field(default=None, max_length=64)
    monitoring_app_enabled: Optional[bool] = None
    monitoring_web_enabled: Optional[bool] = None
    software_inventory_enabled: Optional[bool] = None
    agent_paused: Optional[bool] = None
    notes: Optional[str] = Field(default=None, max_length=4000)


class ManualDeviceCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    ipv4: Optional[str] = Field(default=None, max_length=45)
    mac_address: Optional[str] = Field(default=None, max_length=32)
    category: str = Field(default="other", max_length=64)
    hostname: Optional[str] = Field(default=None, max_length=255)
    os_name: Optional[str] = Field(default=None, max_length=128)
    is_gateway: bool = False
    notes: str = ""


class DeviceSpecOut(BaseModel):
    system_manufacturer: Optional[str] = None
    system_model: Optional[str] = None
    model_identifier: Optional[str] = None
    cpu_vendor: Optional[str] = None
    cpu_model: Optional[str] = None
    cpu_arch: Optional[str] = None
    cpu_cores: Optional[int] = None
    cpu_logical: Optional[int] = None
    ram_total_bytes: Optional[int] = None
    ram_available_bytes: Optional[int] = None
    gpu_model: Optional[str] = None
    disks: List[Dict[str, Any]] = Field(default_factory=list)
    interfaces: List[Dict[str, Any]] = Field(default_factory=list)
    battery: Dict[str, Any] = Field(default_factory=dict)
    temperatures: Dict[str, Any] = Field(default_factory=dict)
    uptime_seconds: Optional[int] = None
    kernel_name: Optional[str] = None
    kernel_version: Optional[str] = None
    boot_time: Optional[datetime] = None
    process_count: Optional[int] = None
    installed_software: List[Dict[str, Any]] = Field(default_factory=list)
    source: str = "unavailable"
    confidence: float = 0.0
    updated_at: Optional[datetime] = None


class DeviceOut(BaseModel):
    id: int
    logical_key: str
    name: str
    display_name: str
    custom_name: Optional[str]
    hostname: Optional[str]
    ipv4: Optional[str]
    ipv6: Optional[str]
    mac_address: Optional[str]
    device_model: Optional[str] = None
    kernel_name: Optional[str] = None
    kernel_version: Optional[str] = None
    previous_macs: List[str] = Field(default_factory=list)
    mac_randomized: bool
    manufacturer: Optional[str]
    category: str
    display_category: str
    custom_category: Optional[str]
    os_name: Optional[str]
    os_version: Optional[str]
    os_confidence: float
    network_interface: Optional[str]
    connection_type: str
    gateway_ip: Optional[str]
    parent_switch_id: Optional[int]
    segment: Optional[str]
    first_seen: datetime
    last_seen: datetime
    status: str
    latency_ms: Optional[float]
    packet_loss_pct: Optional[float]
    discovery_method: str
    identification_confidence: float
    data_source: str
    is_gateway: bool
    is_new: bool
    agent_paired: bool
    agent_id: Optional[str]
    agent_version: Optional[str]
    agent_last_sync: Optional[datetime]
    agent_paused: bool
    monitoring_app_enabled: bool
    monitoring_web_enabled: bool
    software_inventory_enabled: bool
    notes: str


class AgentPairRequest(BaseModel):
    pairing_token: str = Field(..., min_length=8)
    agent_id: str = Field(..., min_length=4, max_length=128)
    hostname: str = Field(..., min_length=1, max_length=255)
    mac_address: Optional[str] = Field(default=None, max_length=32)
    ipv4: Optional[str] = Field(default=None, max_length=45)
    os_name: Optional[str] = Field(default=None, max_length=128)
    os_version: Optional[str] = Field(default=None, max_length=128)
    category: str = Field(default="desktop", max_length=64)
    agent_version: str = Field(default="1.0.0", max_length=32)
    consent_app_tracking: bool = False
    consent_web_tracking: bool = False
    consent_software_inventory: bool = False


class AgentPairResponse(BaseModel):
    device_id: int
    agent_id: str
    agent_token: str
    monitoring_app_enabled: bool
    monitoring_web_enabled: bool
    software_inventory_enabled: bool


class AgentHardwarePayload(BaseModel):
    system_manufacturer: Optional[str] = None
    system_model: Optional[str] = None
    model_identifier: Optional[str] = None
    cpu_vendor: Optional[str] = None
    cpu_model: Optional[str] = None
    cpu_arch: Optional[str] = None
    cpu_cores: Optional[int] = None
    cpu_logical: Optional[int] = None
    ram_total_bytes: Optional[int] = None
    ram_available_bytes: Optional[int] = None
    gpu_model: Optional[str] = None
    disks: List[Dict[str, Any]] = Field(default_factory=list)
    interfaces: List[Dict[str, Any]] = Field(default_factory=list)
    battery: Dict[str, Any] = Field(default_factory=dict)
    temperatures: Dict[str, Any] = Field(default_factory=dict)
    uptime_seconds: Optional[int] = None
    kernel_name: Optional[str] = None
    kernel_version: Optional[str] = None
    boot_time: Optional[datetime] = None
    process_count: Optional[int] = None
    installed_software: List[Dict[str, Any]] = Field(default_factory=list)


class AppSessionIn(BaseModel):
    app_name: str = Field(..., min_length=1, max_length=255)
    executable_id: str = Field(default="", max_length=255)
    start_time: datetime
    end_time: datetime
    duration_seconds: float = Field(..., ge=0.0)
    is_foreground: bool = True


class WebsiteVisitIn(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255)
    browser: str = Field(default="unknown", max_length=64)
    category: str = Field(default="general", max_length=64)
    start_time: datetime
    end_time: datetime
    active_duration_seconds: float = Field(..., ge=0.0)
    visit_count: int = Field(default=1, ge=1)


class AgentTelemetryPayload(BaseModel):
    hostname: Optional[str] = None
    ipv4: Optional[str] = None
    ipv6: Optional[str] = None
    mac_address: Optional[str] = None
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    agent_version: Optional[str] = None
    agent_paused: bool = False
    cpu_percent: Optional[float] = None
    ram_percent: Optional[float] = None
    disk_percent: Optional[float] = None
    rx_bytes_per_sec: float = 0.0
    tx_bytes_per_sec: float = 0.0
    active_connections: Optional[int] = None
    hardware: Optional[AgentHardwarePayload] = None
    app_sessions: List[AppSessionIn] = Field(default_factory=list)
    website_visits: List[WebsiteVisitIn] = Field(default_factory=list)


class DiscoveryTriggerRequest(BaseModel):
    subnets: List[str] = Field(default_factory=list)
    enable_os_detection: bool = False
    methods: List[str] = Field(default_factory=lambda: ["arp", "icmp", "dns", "mdns", "ssdp", "nmap"])


class MonitoringScopeUpdate(BaseModel):
    traffic_enabled: bool
    interface_name: str = Field(default="", max_length=64)
    capture_filter: str = Field(default="", max_length=255)
    authorized_subnets: List[str] = Field(default_factory=list)
