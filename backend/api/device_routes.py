"""Device inventory, specifications, permissions, and timeline routes."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload

from backend.analytics.service import compute_application_analytics, compute_website_analytics
from backend.models.orm import (
    ApplicationSession,
    Device,
    DeviceInterfaceMetric,
    DeviceSpecification,
    DiscoveryObservation,
    EventLog,
    LatencySample,
    WebsiteVisit,
)
from backend.models.schemas import DeviceOut, DevicePatch, DeviceSpecOut, ManualDeviceCreate
from backend.security.auth import (
    get_current_auth,
    get_db_from_request,
    record_audit_event,
    require_write_access,
    visible_devices_query,
)

router = APIRouter(prefix="/api/devices", tags=["devices"])


def serialize_device(dev: Device) -> Dict[str, Any]:
    return DeviceOut(
        id=dev.id,
        logical_key=dev.logical_key,
        name=dev.name,
        display_name=dev.custom_name or dev.name,
        custom_name=dev.custom_name,
        hostname=dev.hostname,
        ipv4=dev.ipv4,
        ipv6=dev.ipv6,
        mac_address=dev.mac_address,
        device_model=dev.specification.system_model if dev.specification else None,
        kernel_name=dev.specification.kernel_name if dev.specification else None,
        kernel_version=dev.specification.kernel_version if dev.specification else None,
        previous_macs=json.loads(dev.previous_macs_json or "[]"),
        mac_randomized=dev.mac_randomized,
        manufacturer=dev.manufacturer,
        category=dev.category,
        display_category=dev.custom_category or dev.category,
        custom_category=dev.custom_category,
        os_name=dev.os_name,
        os_version=dev.os_version,
        os_confidence=dev.os_confidence,
        network_interface=dev.network_interface,
        connection_type=dev.connection_type,
        gateway_ip=dev.gateway_ip,
        parent_switch_id=dev.parent_switch_id,
        segment=dev.segment,
        first_seen=dev.first_seen,
        last_seen=dev.last_seen,
        status=dev.status,
        latency_ms=dev.latency_ms,
        packet_loss_pct=dev.packet_loss_pct,
        discovery_method=dev.discovery_method,
        identification_confidence=dev.identification_confidence,
        data_source=dev.data_source,
        is_gateway=dev.is_gateway,
        is_new=dev.is_new,
        agent_paired=dev.agent_paired,
        pairing_mode=dev.pairing_mode,
        monitoring_capabilities={
            "network_presence": True,
            "hardware_inventory": dev.agent_paired,
            "application_activity": (
                dev.agent_paired and dev.agent_consent_app_enabled
            ),
            "browser_activity": (
                dev.agent_paired and dev.agent_consent_web_enabled
            ),
            "software_inventory": (
                dev.agent_paired and dev.agent_consent_software_enabled
            ),
        },
        agent_id=dev.agent_id,
        agent_version=dev.agent_version,
        agent_last_sync=dev.agent_last_sync,
        agent_paused=dev.agent_paused,
        monitoring_app_enabled=dev.monitoring_app_enabled,
        monitoring_web_enabled=dev.monitoring_web_enabled,
        software_inventory_enabled=dev.software_inventory_enabled,
        notes=dev.notes,
    ).model_dump(mode="json")


def serialize_spec(spec: Optional[DeviceSpecification]) -> Dict[str, Any]:
    if spec is None:
        return DeviceSpecOut().model_dump(mode="json")
    return DeviceSpecOut(
        system_manufacturer=spec.system_manufacturer,
        system_model=spec.system_model,
        model_identifier=spec.model_identifier,
        cpu_vendor=spec.cpu_vendor,
        cpu_model=spec.cpu_model,
        cpu_arch=spec.cpu_arch,
        cpu_cores=spec.cpu_cores,
        cpu_logical=spec.cpu_logical,
        ram_total_bytes=spec.ram_total_bytes,
        ram_available_bytes=spec.ram_available_bytes,
        gpu_model=spec.gpu_model,
        disks=json.loads(spec.disks_json or "[]"),
        interfaces=json.loads(spec.interfaces_json or "[]"),
        battery=json.loads(spec.battery_json or "{}"),
        temperatures=json.loads(spec.temperatures_json or "{}"),
        uptime_seconds=spec.uptime_seconds,
        kernel_name=spec.kernel_name,
        kernel_version=spec.kernel_version,
        boot_time=spec.boot_time,
        process_count=spec.process_count,
        installed_software=json.loads(spec.installed_software_json or "[]"),
        source=spec.source,
        confidence=spec.confidence,
        updated_at=spec.updated_at,
    ).model_dump(mode="json")


@router.get("")
def list_devices(
    search: Optional[str] = None,
    status: Optional[str] = None,
    category: Optional[str] = None,
    agent_only: bool = False,
    sort_by: str = Query(default="last_seen", pattern="^(name|ipv4|status|last_seen|first_seen|latency_ms|category)$"),
    sort_dir: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    _auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    q = visible_devices_query(db, _auth).options(joinedload(Device.specification))
    if search:
        like = f"%{search.strip()}%"
        q = q.filter(
            or_(
                Device.name.ilike(like),
                Device.custom_name.ilike(like),
                Device.hostname.ilike(like),
                Device.ipv4.ilike(like),
                Device.mac_address.ilike(like),
                Device.manufacturer.ilike(like),
                Device.os_name.ilike(like),
                Device.specification.has(
                    or_(
                        DeviceSpecification.system_model.ilike(like),
                        DeviceSpecification.model_identifier.ilike(like),
                    )
                ),
            )
        )
    if status:
        q = q.filter(Device.status == status)
    if category:
        q = q.filter(or_(Device.custom_category == category, Device.category == category))
    if agent_only:
        q = q.filter(Device.agent_paired.is_(True))

    col = getattr(Device, sort_by, Device.last_seen)
    q = q.order_by(col.asc() if sort_dir == "asc" else col.desc())
    total = q.count()
    items = q.offset((page - 1) * page_size).limit(page_size).all()
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [serialize_device(d) for d in items],
    }


@router.post("", status_code=201)
def create_manual_device(
    body: ManualDeviceCreate,
    auth: Dict = Depends(require_write_access),
    db: Session = Depends(get_db_from_request),
):
    from backend.discovery.mac_vendor import normalize_mac

    norm_mac = normalize_mac(body.mac_address)
    key = f"manual:{norm_mac or body.ipv4 or body.name}:{int(datetime.now(timezone.utc).timestamp())}"
    dev = Device(
        logical_key=key,
        name=body.name,
        custom_name=body.name,
        hostname=body.hostname,
        ipv4=body.ipv4,
        mac_address=norm_mac,
        category=body.category,
        custom_category=body.category,
        os_name=body.os_name,
        is_gateway=body.is_gateway,
        discovery_method="manual",
        data_source="user_registered",
        identification_confidence=1.0,
        notes=body.notes,
        is_new=False,
        owner_user_id=auth["user"].id if auth["user"].role != "admin" else None,
    )
    db.add(dev)
    db.commit()
    db.refresh(dev)
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="device_created",
        target_type="device",
        target_id=str(dev.id),
    )
    return serialize_device(dev)


@router.get("/{device_id}")
def get_device_detail(
    device_id: int,
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    dev = visible_devices_query(db, auth).filter(Device.id == device_id).first()
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")

    if dev.is_new:
        dev.is_new = False
        db.commit()

    observations = (
        db.query(DiscoveryObservation)
        .filter(DiscoveryObservation.device_id == device_id)
        .order_by(DiscoveryObservation.observed_at.desc())
        .limit(20)
        .all()
    )
    metrics = (
        db.query(DeviceInterfaceMetric)
        .filter(DeviceInterfaceMetric.device_id == device_id)
        .order_by(DeviceInterfaceMetric.timestamp.desc())
        .limit(60)
        .all()
    )
    latency = (
        db.query(LatencySample)
        .filter(LatencySample.device_id == device_id)
        .order_by(LatencySample.sampled_at.desc())
        .limit(60)
        .all()
    )
    events = (
        db.query(EventLog)
        .filter(EventLog.device_id == device_id)
        .order_by(EventLog.created_at.desc())
        .limit(50)
        .all()
    )
    owner_user_id = None if auth["user"].role == "admin" else auth["user"].id
    apps = compute_application_analytics(
        db, device_id=device_id, owner_user_id=owner_user_id, period="week"
    )
    websites = compute_website_analytics(
        db, device_id=device_id, owner_user_id=owner_user_id, period="week"
    )

    return {
        "device": serialize_device(dev),
        "specification": serialize_spec(dev.specification),
        "observations": [
            {
                "id": o.id,
                "method": o.method,
                "observed_ip": o.observed_ip,
                "observed_mac": o.observed_mac,
                "hostname": o.hostname,
                "os_guess": o.os_guess,
                "open_ports": json.loads(o.open_ports_json or "[]"),
                "services": json.loads(o.services_json or "[]"),
                "confidence": o.confidence,
                "observed_at": o.observed_at.isoformat(),
            }
            for o in observations
        ],
        "interface_metrics": [
            {
                "timestamp": m.timestamp.isoformat(),
                "rx_bytes_per_sec": m.rx_bytes_per_sec,
                "tx_bytes_per_sec": m.tx_bytes_per_sec,
                "cpu_percent": m.cpu_percent,
                "ram_percent": m.ram_percent,
                "disk_percent": m.disk_percent,
                "active_connections": m.active_connections,
                "source": m.source,
            }
            for m in reversed(metrics)
        ],
        "latency_history": [
            {
                "sampled_at": l.sampled_at.isoformat(),
                "rtt_ms": l.rtt_ms,
                "jitter_ms": l.jitter_ms,
                "packet_loss_pct": l.packet_loss_pct,
                "tool": l.tool,
            }
            for l in reversed(latency)
        ],
        "applications": apps,
        "websites": websites,
        "events": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "severity": e.severity,
                "title": e.title,
                "message": e.message,
                "created_at": e.created_at.isoformat(),
            }
            for e in events
        ],
    }


@router.patch("/{device_id}")
def update_device(
    device_id: int,
    body: DevicePatch,
    auth: Dict = Depends(require_write_access),
    db: Session = Depends(get_db_from_request),
):
    dev = db.query(Device).filter(Device.id == device_id).first()
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    if auth["user"].role != "admin" and dev.owner_user_id != auth["user"].id:
        raise HTTPException(status_code=404, detail="Device not found")

    if body.custom_name is not None:
        dev.custom_name = body.custom_name.strip() or None
    if body.custom_category is not None:
        dev.custom_category = body.custom_category.strip() or None
    if body.monitoring_app_enabled is not None:
        dev.monitoring_app_enabled = body.monitoring_app_enabled
    if body.monitoring_web_enabled is not None:
        dev.monitoring_web_enabled = body.monitoring_web_enabled
    if body.software_inventory_enabled is not None:
        dev.software_inventory_enabled = body.software_inventory_enabled
    if body.agent_paused is not None:
        dev.agent_paused = body.agent_paused
    if body.notes is not None:
        dev.notes = body.notes

    db.commit()
    db.refresh(dev)
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="device_updated",
        target_type="device",
        target_id=str(device_id),
        details=body.model_dump(exclude_none=True),
    )
    return serialize_device(dev)


@router.delete("/{device_id}")
def delete_device(
    device_id: int,
    auth: Dict = Depends(require_write_access),
    db: Session = Depends(get_db_from_request),
):
    dev = db.query(Device).filter(Device.id == device_id).first()
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    if auth["user"].role != "admin" and dev.owner_user_id != auth["user"].id:
        raise HTTPException(status_code=404, detail="Device not found")
    label = dev.custom_name or dev.name
    db.delete(dev)
    db.commit()
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="device_deleted",
        target_type="device",
        target_id=str(device_id),
        details={"name": label},
    )
    return {"status": "deleted", "device_id": device_id}


@router.get("/{device_id}/timeline")
def get_device_timeline(
    device_id: int,
    limit: int = Query(default=100, ge=1, le=500),
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    dev = visible_devices_query(db, auth).filter(Device.id == device_id).first()
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    if auth["user"].role != "admin" and dev.owner_user_id != auth["user"].id:
        return {"device_id": device_id, "items": []}

    entries: List[Dict[str, Any]] = []
    for ev in (
        db.query(EventLog)
        .filter(EventLog.device_id == device_id)
        .order_by(EventLog.created_at.desc())
        .limit(limit)
        .all()
    ):
        entries.append(
            {
                "kind": "event",
                "timestamp": ev.created_at.isoformat(),
                "title": ev.title,
                "detail": ev.message,
                "severity": ev.severity,
            }
        )
    for app in (
        db.query(ApplicationSession)
        .filter(ApplicationSession.device_id == device_id)
        .order_by(ApplicationSession.start_time.desc())
        .limit(limit)
        .all()
    ):
        entries.append(
            {
                "kind": "application",
                "timestamp": app.start_time.isoformat(),
                "title": f"App: {app.app_name}",
                "detail": f"Foreground session ({round(app.duration_seconds / 60.0, 1)} min)",
                "severity": "info",
            }
        )
    for web in (
        db.query(WebsiteVisit)
        .filter(WebsiteVisit.device_id == device_id)
        .order_by(WebsiteVisit.start_time.desc())
        .limit(limit)
        .all()
    ):
        entries.append(
            {
                "kind": "website",
                "timestamp": web.start_time.isoformat(),
                "title": f"Domain: {web.domain}",
                "detail": f"{web.browser} ({round(web.active_duration_seconds / 60.0, 1)} min)",
                "severity": "info",
            }
        )
    entries.sort(key=lambda x: x["timestamp"], reverse=True)
    return {"device_id": device_id, "items": entries[:limit]}
