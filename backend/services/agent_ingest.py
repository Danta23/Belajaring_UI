"""Shared authorized agent telemetry ingestion service."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy.orm import Session

from backend.analytics.service import classify_domain
from backend.discovery.mac_vendor import normalize_mac
from backend.models.orm import (
    ApplicationSession,
    Device,
    DeviceInterfaceMetric,
    DeviceSpecification,
    EventLog,
    WebsiteVisit,
)
from backend.models.schemas import AgentTelemetryPayload


def ingest_agent_telemetry(
    db: Session,
    device: Device,
    payload: AgentTelemetryPayload,
) -> Dict[str, Any]:
    """Persist authorized agent heartbeat, hardware specs, and consented usage logs."""
    now = datetime.now(timezone.utc)
    was_offline = device.status == "offline"
    device.status = "online"
    device.last_seen = now
    device.agent_last_sync = now
    device.data_source = "agent_reported"
    device.identification_confidence = 0.99
    if payload.hostname:
        device.hostname = payload.hostname
        if not device.custom_name:
            device.name = payload.hostname[:128]
    if payload.ipv4:
        device.ipv4 = payload.ipv4
    if payload.ipv6:
        device.ipv6 = payload.ipv6
    if payload.mac_address:
        device.mac_address = normalize_mac(payload.mac_address) or device.mac_address
    if payload.os_name:
        device.os_name = payload.os_name
        device.os_confidence = 1.0
    if payload.os_version:
        device.os_version = payload.os_version
    if payload.agent_version:
        device.agent_version = payload.agent_version
    device.agent_paused = payload.agent_paused

    if was_offline:
        db.add(
            EventLog(
                event_type="device_reconnected",
                severity="info",
                device_id=device.id,
                title=f"Agent online: {device.custom_name or device.name}",
                message="Authorized endpoint agent resumed synchronization.",
            )
        )

    db.add(
        DeviceInterfaceMetric(
            device_id=device.id,
            timestamp=now,
            rx_bytes_per_sec=payload.rx_bytes_per_sec,
            tx_bytes_per_sec=payload.tx_bytes_per_sec,
            cpu_percent=payload.cpu_percent,
            ram_percent=payload.ram_percent,
            disk_percent=payload.disk_percent,
            active_connections=payload.active_connections,
            source="agent_reported",
        )
    )

    if payload.hardware:
        hw = payload.hardware
        spec = (
            db.query(DeviceSpecification)
            .filter(DeviceSpecification.device_id == device.id)
            .first()
        )
        if spec is None:
            spec = DeviceSpecification(device_id=device.id)
            db.add(spec)
        spec.system_manufacturer = hw.system_manufacturer
        spec.system_model = hw.system_model
        spec.model_identifier = hw.model_identifier
        spec.cpu_vendor = hw.cpu_vendor
        spec.cpu_model = hw.cpu_model
        spec.cpu_arch = hw.cpu_arch
        spec.cpu_cores = hw.cpu_cores
        spec.cpu_logical = hw.cpu_logical
        spec.ram_total_bytes = hw.ram_total_bytes
        spec.ram_available_bytes = hw.ram_available_bytes
        spec.gpu_model = hw.gpu_model
        spec.disks_json = json.dumps(hw.disks)
        spec.interfaces_json = json.dumps(hw.interfaces)
        spec.battery_json = json.dumps(hw.battery)
        spec.temperatures_json = json.dumps(hw.temperatures)
        spec.uptime_seconds = hw.uptime_seconds
        spec.kernel_name = hw.kernel_name
        spec.kernel_version = hw.kernel_version
        spec.boot_time = hw.boot_time
        spec.process_count = hw.process_count
        if device.software_inventory_enabled:
            spec.installed_software_json = json.dumps(hw.installed_software)
        else:
            spec.installed_software_json = "[]"
        spec.source = "agent_reported"
        spec.confidence = 1.0
        spec.updated_at = now

    apps_stored = 0
    if not payload.agent_paused and not device.agent_paused and device.monitoring_app_enabled:
        for item in payload.app_sessions:
            db.add(
                ApplicationSession(
                    device_id=device.id,
                    app_name=item.app_name[:255],
                    executable_id=item.executable_id[:255],
                    start_time=item.start_time,
                    end_time=item.end_time,
                    duration_seconds=item.duration_seconds,
                    is_foreground=item.is_foreground,
                    source="agent_reported",
                )
            )
            apps_stored += 1

    sites_stored = 0
    if not payload.agent_paused and not device.agent_paused and device.monitoring_web_enabled:
        for item in payload.website_visits:
            clean_domain = item.domain.split("/")[0].split("?")[0].strip().lower()[:255]
            if not clean_domain:
                continue
            cat = (
                item.category
                if item.category and item.category != "general"
                else classify_domain(clean_domain)
            )
            db.add(
                WebsiteVisit(
                    device_id=device.id,
                    domain=clean_domain,
                    browser=item.browser[:64],
                    category=cat,
                    start_time=item.start_time,
                    end_time=item.end_time,
                    active_duration_seconds=item.active_duration_seconds,
                    visit_count=item.visit_count,
                    source="browser_extension",
                )
            )
            sites_stored += 1

    db.commit()
    return {
        "device_id": device.id,
        "synced_at": now.isoformat(),
        "apps_stored": apps_stored,
        "websites_stored": sites_stored,
        "monitoring_app_enabled": device.monitoring_app_enabled,
        "monitoring_web_enabled": device.monitoring_web_enabled,
        "software_inventory_enabled": device.software_inventory_enabled,
        "agent_paused": device.agent_paused,
    }
