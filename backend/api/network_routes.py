"""Overview, topology, discovery, traffic, latency, and speedtest endpoints."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from backend.discovery.engine import detect_network_context
from backend.models.orm import (
    Device,
    DeviceInterfaceMetric,
    DnsStat,
    EventLog,
    LatencySample,
    ServerMetric,
    SpeedtestRun,
    TrafficFlow,
)
from backend.models.schemas import DiscoveryTriggerRequest, MonitoringScopeUpdate
from backend.security.auth import (
    get_current_auth,
    get_db_from_request,
    record_audit_event,
    require_admin,
    owned_device_ids,
    visible_devices_query,
)
from backend.security.network_scope import validate_private_lan_subnets
from backend.traffic.latency_service import gping_status, sample_devices_latency
from backend.traffic.speedtest_service import _serialize_run, run_speedtest
from backend.traffic.tshark_service import get_or_create_scope, list_capture_interfaces

router = APIRouter(prefix="/api", tags=["network"])


@router.get("/overview")
def get_overview(
    request: Request,
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    devices = db.query(Device).all()
    total = len(devices)
    online = sum(1 for d in devices if d.status == "online")
    offline = sum(1 for d in devices if d.status == "offline")
    unknown_status = sum(1 for d in devices if d.status not in {"online", "offline"})
    newly_discovered = sum(1 for d in devices if d.is_new)
    unknown = sum(1 for d in devices if (d.custom_category or d.category) == "other")

    ctx = detect_network_context()
    gateway_dev = next((d for d in devices if d.is_gateway or (ctx.get("gateway_ip") and d.ipv4 == ctx["gateway_ip"])), None)
    gateway_online = bool(gateway_dev and gateway_dev.status == "online")

    latest_server = db.query(ServerMetric).order_by(ServerMetric.collected_at.desc()).first()
    latest_speed = (
        db.query(SpeedtestRun)
        .filter(SpeedtestRun.is_error.is_(False))
        .order_by(SpeedtestRun.executed_at.desc())
        .first()
    )
    events_query = db.query(EventLog)
    if auth["user"].role != "admin":
        events_query = events_query.filter(
            EventLog.device_id.in_(owned_device_ids(db, auth))
        )
    recent_events = events_query.order_by(EventLog.created_at.desc()).limit(25).all()

    since = datetime.now(timezone.utc) - timedelta(minutes=15)
    recent_flows = db.query(TrafficFlow).filter(TrafficFlow.timestamp >= since).all()
    proto_dist: Dict[str, int] = defaultdict(int)
    total_flow_bytes = 0
    for f in recent_flows:
        proto_dist[f.protocol] += f.bytes_count
        total_flow_bytes += f.bytes_count

    latest_latencies = (
        db.query(LatencySample)
        .filter(LatencySample.is_gateway.is_(True))
        .order_by(LatencySample.sampled_at.desc())
        .limit(30)
        .all()
    )
    gw_rtt = latest_latencies[0].rtt_ms if latest_latencies else None
    gw_loss = latest_latencies[0].packet_loss_pct if latest_latencies else None

    scope = get_or_create_scope(db, request.app.state.settings.authorized_subnets)

    return {
        "network_overview": {
            "total_devices": total,
            "online_devices": online,
            "offline_devices": offline,
            "unknown_status_devices": unknown_status,
            "newly_discovered": newly_discovered,
            "unknown_devices": unknown,
            "active_interfaces": ctx.get("interfaces", []),
            "gateway_ip": ctx.get("gateway_ip"),
            "gateway_available": gateway_online,
            "internet_connected": bool(latest_speed and not latest_speed.is_error) or gateway_online,
        },
        "live_traffic": {
            "traffic_monitoring_enabled": scope.traffic_enabled,
            "capture_interface": scope.interface_name,
            "server_rx_bps": latest_server.net_rx_bps if latest_server else 0.0,
            "server_tx_bps": latest_server.net_tx_bps if latest_server else 0.0,
            "recent_flow_bytes_15m": total_flow_bytes,
            "connection_count_15m": len(recent_flows),
            "protocol_distribution": [
                {"protocol": k, "bytes": v}
                for k, v in sorted(proto_dist.items(), key=lambda x: x[1], reverse=True)
            ],
            "gateway_latency_ms": gw_rtt,
            "gateway_packet_loss_pct": gw_loss,
        },
        "server_health": {
            "api_healthy": True,
            "database_healthy": True,
            "scheduler_running": request.app.state.scheduler.status_info.get("running", False),
            "cpu_percent": latest_server.cpu_percent if latest_server else 0.0,
            "ram_percent": latest_server.ram_percent if latest_server else 0.0,
            "disk_percent": latest_server.disk_percent if latest_server else 0.0,
            "docker_containers": json.loads(latest_server.docker_containers_json or "[]")
            if latest_server
            else [],
            "source": latest_server.source if latest_server else "unavailable",
        },
        "recent_events": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "severity": e.severity,
                "device_id": e.device_id,
                "title": e.title,
                "message": e.message,
                "created_at": e.created_at.isoformat(),
            }
            for e in recent_events
        ],
    }


@router.get("/topology")
def get_topology(
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    """Build logical LAN topology using verified gateway/switch/segment links."""
    devices = visible_devices_query(db, auth).all()
    ctx = detect_network_context()
    gateway_ip = ctx.get("gateway_ip")

    nodes: List[Dict[str, Any]] = [
        {
            "id": "internet",
            "label": "Internet / WAN",
            "kind": "internet",
            "status": "online",
            "device_id": None,
        }
    ]
    edges: List[Dict[str, Any]] = []

    gateway_node_id: Optional[str] = None
    switches: Dict[int, str] = {}

    for d in devices:
        cat = d.custom_category or d.category
        node_id = f"dev:{d.id}"
        is_gw = d.is_gateway or (gateway_ip and d.ipv4 == gateway_ip)
        if is_gw and gateway_node_id is None:
            gateway_node_id = node_id
        if cat == "switch":
            switches[d.id] = node_id

        nodes.append(
            {
                "id": node_id,
                "device_id": d.id,
                "label": d.custom_name or d.name,
                "ipv4": d.ipv4,
                "mac_address": d.mac_address,
                "category": cat,
                "status": d.status,
                "latency_ms": d.latency_ms,
                "segment": d.segment or "LAN",
                "is_gateway": bool(is_gw),
                "agent_paired": d.agent_paired,
            }
        )

    if gateway_node_id is None:
        gateway_node_id = "gateway:inferred"
        nodes.append(
            {
                "id": gateway_node_id,
                "device_id": None,
                "label": f"Gateway ({gateway_ip or 'Unknown'})",
                "ipv4": gateway_ip,
                "category": "router",
                "status": "unknown",
                "is_gateway": True,
                "segment": ctx["subnets"][0] if ctx.get("subnets") else "LAN",
            }
        )

    edges.append(
        {
            "source": "internet",
            "target": gateway_node_id,
            "relation": "wan_uplink",
            "verified": True,
        }
    )

    for d in devices:
        node_id = f"dev:{d.id}"
        if node_id == gateway_node_id:
            continue
        if d.parent_switch_id and d.parent_switch_id in switches:
            edges.append(
                {
                    "source": switches[d.parent_switch_id],
                    "target": node_id,
                    "relation": "switch_port",
                    "verified": True,
                }
            )
        else:
            edges.append(
                {
                    "source": gateway_node_id,
                    "target": node_id,
                    "relation": "l3_gateway_segment",
                    "verified": False,
                }
            )

    return {
        "nodes": nodes,
        "edges": edges,
        "note": (
            "Physical switch-to-device paths are shown only when switch/router data provides them; "
            "all other devices connect logically to the discovered L3 gateway segment."
        ),
    }


@router.post("/discovery/scan")
def trigger_discovery_scan(
    body: DiscoveryTriggerRequest,
    request: Request,
    auth: Dict = Depends(require_admin),
    db: Session = Depends(get_db_from_request),
):
    methods = set(body.methods)
    allowed_methods = {"arp", "icmp", "dns", "mdns", "ssdp", "nmap"}
    if not methods or not methods.issubset(allowed_methods):
        raise HTTPException(
            status_code=400,
            detail="Select at least one supported discovery method.",
        )
    subnets = validate_private_lan_subnets(
        body.subnets,
        request.app.state.settings.authorized_subnets,
        detect_network_context().get("subnets", []),
    )
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="discovery_scan_authorized",
        details={
            "subnets": subnets,
            "methods": sorted(methods),
            "os_detection": body.enable_os_detection,
            "status": "started",
        },
    )
    try:
        res = request.app.state.discovery_engine.run_scan(
            db,
            authorized_subnets=subnets,
            methods=sorted(methods),
            enable_os_detection=body.enable_os_detection,
        )
    except Exception as exc:
        record_audit_event(
            db,
            actor=auth["user"].username,
            action="discovery_scan_failed",
            details={
                "subnets": subnets,
                "methods": sorted(methods),
                "error_type": type(exc).__name__,
            },
        )
        raise
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="discovery_scan_triggered",
        details={"subnets": res.get("subnets"), "discovered": res.get("discovered_total")},
    )
    request.app.state.ws_hub.emit_threadsafe("discovery_completed", res)
    return res


@router.get("/traffic/scope")
def get_traffic_scope(
    request: Request,
    _auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    scope = get_or_create_scope(db, request.app.state.settings.authorized_subnets)
    try:
        authorized_subnets = validate_private_lan_subnets(
            json.loads(scope.authorized_subnets_json or "[]"),
            request.app.state.settings.authorized_subnets,
            detect_network_context().get("subnets", []),
        )
    except HTTPException as exc:
        if exc.status_code != 400 or not str(exc.detail).startswith("No authorized private LAN"):
            raise
        authorized_subnets = []
    capture_supported, capture_reason = request.app.state.tshark_service.capture_support()
    capture_status = request.app.state.scheduler.status_info.get("last_traffic_capture")
    last_automatic_capture = (
        {
            key: capture_status[key]
            for key in ("captured_at", "status", "flows_recorded", "dns_recorded")
            if key in capture_status
        }
        if isinstance(capture_status, dict)
        else None
    )
    return {
        "traffic_enabled": scope.traffic_enabled,
        "interface_name": scope.interface_name,
        "capture_filter": scope.capture_filter,
        "authorized_subnets": authorized_subnets,
        "tshark_metadata_only": True,
        "tshark_available": request.app.state.tshark_service.available(),
        "capture_supported": capture_supported,
        "capture_unavailable_reason": capture_reason,
        "last_error": request.app.state.tshark_service.last_error,
        "last_automatic_capture": last_automatic_capture,
        "available_interfaces": list_capture_interfaces(),
        "observation_note": (
            "Metadata-only mode never records passwords, cookies, payloads, or decrypted HTTPS. "
            "Observing all switched LAN traffic requires router flow export or switch port mirroring."
        ),
    }


@router.put("/traffic/scope")
def update_traffic_scope(
    body: MonitoringScopeUpdate,
    request: Request,
    auth: Dict = Depends(require_admin),
    db: Session = Depends(get_db_from_request),
):
    scope = get_or_create_scope(db, request.app.state.settings.authorized_subnets)
    authorized_subnets = validate_private_lan_subnets(
        body.authorized_subnets,
        request.app.state.settings.authorized_subnets,
        detect_network_context().get("subnets", []),
    )
    scope.traffic_enabled = body.traffic_enabled
    scope.interface_name = body.interface_name.strip()
    scope.capture_filter = body.capture_filter.strip()
    scope.authorized_subnets_json = json.dumps(authorized_subnets)
    scope.tshark_metadata_only = True
    scope.updated_by = auth["user"].username
    scope.updated_at = datetime.now(timezone.utc)
    db.commit()
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="traffic_scope_updated",
        details=body.model_dump(),
    )
    return {"status": "updated", "traffic_enabled": scope.traffic_enabled, "interface_name": scope.interface_name}


@router.post("/traffic/capture-once")
def capture_traffic_once(
    request: Request,
    duration_seconds: int = Query(default=4, ge=2, le=20),
    auth: Dict = Depends(require_admin),
    db: Session = Depends(get_db_from_request),
):
    scope = get_or_create_scope(db, request.app.state.settings.authorized_subnets)
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="traffic_capture_authorized",
        details={
            "interface": scope.interface_name,
            "authorized_subnets": json.loads(scope.authorized_subnets_json or "[]"),
            "duration_seconds": duration_seconds,
            "status": "started",
        },
    )
    res = request.app.state.tshark_service.capture_once(
        db,
        duration_seconds=duration_seconds,
        authorized_subnets=request.app.state.settings.authorized_subnets,
    )
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="traffic_capture_once",
        details={
            "interface": scope.interface_name,
            "duration_seconds": duration_seconds,
            "status": res.get("status"),
            "flows_recorded": res.get("flows_recorded", 0),
            "dns_recorded": res.get("dns_recorded", 0),
        },
    )
    request.app.state.ws_hub.emit_threadsafe("traffic_capture_completed", res)
    return res


@router.get("/traffic/live")
def get_live_traffic(
    minutes: int = Query(default=60, ge=1, le=1440),
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    since = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    flows_query = db.query(TrafficFlow).filter(TrafficFlow.timestamp >= since)
    dns_query = db.query(DnsStat).filter(DnsStat.timestamp >= since)
    metrics_query = db.query(DeviceInterfaceMetric).filter(
        DeviceInterfaceMetric.timestamp >= since
    )
    if auth["user"].role != "admin":
        owned_ids = owned_device_ids(db, auth)
        flows_query = flows_query.filter(
            (TrafficFlow.src_device_id.in_(owned_ids))
            | (TrafficFlow.dst_device_id.in_(owned_ids))
        )
        dns_query = dns_query.filter(DnsStat.device_id.in_(owned_ids))
        metrics_query = metrics_query.filter(DeviceInterfaceMetric.device_id.in_(owned_ids))
    flows = flows_query.order_by(TrafficFlow.timestamp.desc()).limit(500).all()
    dns_rows = dns_query.order_by(DnsStat.timestamp.desc()).limit(200).all()
    dev_metrics = metrics_query.order_by(DeviceInterfaceMetric.timestamp.desc()).limit(200).all()

    proto_totals: Dict[str, int] = defaultdict(int)
    per_ip_bytes: Dict[str, int] = defaultdict(int)
    for f in flows:
        proto_totals[f.protocol] += f.bytes_count
        per_ip_bytes[f.src_ip] += f.bytes_count
        per_ip_bytes[f.dst_ip] += f.bytes_count

    names_query = visible_devices_query(db, auth).with_entities(
        Device.id, Device.name, Device.custom_name
    )
    dev_names = {d.id: (d.custom_name or d.name) for d in names_query.all()}
    per_device_latest: Dict[int, Dict[str, Any]] = {}
    for m in dev_metrics:
        if m.device_id not in per_device_latest:
            per_device_latest[m.device_id] = {
                "device_id": m.device_id,
                "device_name": dev_names.get(m.device_id, f"Device #{m.device_id}"),
                "rx_bytes_per_sec": m.rx_bytes_per_sec,
                "tx_bytes_per_sec": m.tx_bytes_per_sec,
                "source": m.source,
                "timestamp": m.timestamp.isoformat(),
            }

    return {
        "flows": [
            {
                "timestamp": f.timestamp.isoformat(),
                "src_ip": f.src_ip,
                "dst_ip": f.dst_ip,
                "protocol": f.protocol,
                "src_port": f.src_port,
                "dst_port": f.dst_port,
                "bytes_count": f.bytes_count,
                "packets_count": f.packets_count,
                "interface_name": f.interface_name,
            }
            for f in flows[:150]
        ],
        "protocol_distribution": [
            {"protocol": k, "bytes": v}
            for k, v in sorted(proto_totals.items(), key=lambda x: x[1], reverse=True)
        ],
        "top_endpoints": [
            {"ip": ip, "bytes": b}
            for ip, b in sorted(per_ip_bytes.items(), key=lambda x: x[1], reverse=True)[:15]
        ],
        "per_device_bandwidth": list(per_device_latest.values()),
        "dns_queries": [
            {
                "timestamp": d.timestamp.isoformat(),
                "src_ip": d.src_ip,
                "domain": d.domain,
                "query_type": d.query_type,
                "query_count": d.query_count,
                "source": d.source,
            }
            for d in dns_rows[:100]
        ],
    }


@router.get("/latency")
def get_latency_history(
    device_id: Optional[int] = None,
    limit: int = Query(default=120, ge=1, le=500),
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    q = db.query(LatencySample)
    if auth["user"].role != "admin":
        q = q.filter(
            (LatencySample.device_id.in_(owned_device_ids(db, auth)))
            | ((LatencySample.device_id.is_(None)) & LatencySample.is_gateway.is_(True))
        )
    if device_id is not None:
        q = q.filter(LatencySample.device_id == device_id)
    rows = q.order_by(LatencySample.sampled_at.desc()).limit(limit).all()
    return {
        "gping": gping_status(),
        "samples": [
            {
                "id": r.id,
                "device_id": r.device_id,
                "target_host": r.target_host,
                "is_gateway": r.is_gateway,
                "rtt_ms": r.rtt_ms,
                "min_ms": r.min_ms,
                "max_ms": r.max_ms,
                "jitter_ms": r.jitter_ms,
                "packet_loss_pct": r.packet_loss_pct,
                "tool": r.tool,
                "sampled_at": r.sampled_at.isoformat(),
            }
            for r in reversed(rows)
        ],
    }


@router.post("/latency/sample")
def trigger_latency_sample(
    _auth: Dict = Depends(require_admin),
    db: Session = Depends(get_db_from_request),
):
    ctx = detect_network_context()
    samples = sample_devices_latency(db, gateway_ip=ctx.get("gateway_ip"))
    return {"samples": samples}


@router.get("/speedtest")
def get_speedtest_history(
    limit: int = Query(default=30, ge=1, le=200),
    _auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    rows = db.query(SpeedtestRun).order_by(SpeedtestRun.executed_at.desc()).limit(limit).all()
    return {"items": [_serialize_run(r) for r in rows]}


@router.post("/speedtest/run")
def trigger_speedtest(
    request: Request,
    auth: Dict = Depends(require_admin),
    db: Session = Depends(get_db_from_request),
):
    result = run_speedtest(db)
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="speedtest_executed",
        details={"is_error": result.get("is_error"), "download_mbps": result.get("download_mbps")},
    )
    request.app.state.ws_hub.emit_threadsafe("speedtest_completed", result)
    return result
