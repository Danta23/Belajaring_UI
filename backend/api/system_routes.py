"""System health, server metrics, events, audit logs, retention, and backup routes."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.database.backup import backup_database
from backend.models.orm import (
    ApplicationSession,
    AuditLog,
    DnsStat,
    EventLog,
    LatencySample,
    ServerMetric,
    TrafficFlow,
    WebsiteVisit,
)
from backend.security.auth import (
    get_current_auth,
    get_db_from_request,
    owned_device_ids,
    record_audit_event,
    require_admin,
)
from backend.services.retention_service import enforce_retention

router = APIRouter(prefix="/api", tags=["system"])


@router.get("/health")
def healthcheck(request: Request, db: Session = Depends(get_db_from_request)):
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    scheduler_status = request.app.state.scheduler.status_info
    return {
        "status": "ok" if db_ok else "degraded",
        "version": request.app.state.settings.version,
        "database": "healthy" if db_ok else "error",
        "scheduler": scheduler_status.get("running", False),
        "mqtt_connected": request.app.state.mqtt_bridge.connected,
        "websocket_clients": request.app.state.ws_hub.client_count,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/server/metrics")
def get_server_metrics(
    request: Request,
    limit: int = Query(default=60, ge=1, le=500),
    _auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    rows = db.query(ServerMetric).order_by(ServerMetric.collected_at.desc()).limit(limit).all()
    if not rows:
        request.app.state.host_metrics.collect_and_store(db)
        rows = db.query(ServerMetric).order_by(ServerMetric.collected_at.desc()).limit(limit).all()

    return {
        "tools": request.app.state.host_metrics.tool_availability(),
        "items": [
            {
                "cpu_percent": r.cpu_percent,
                "ram_percent": r.ram_percent,
                "ram_used_bytes": r.ram_used_bytes,
                "ram_total_bytes": r.ram_total_bytes,
                "swap_percent": r.swap_percent,
                "disk_percent": r.disk_percent,
                "disk_read_bps": r.disk_read_bps,
                "disk_write_bps": r.disk_write_bps,
                "load_1m": r.load_1m,
                "load_5m": r.load_5m,
                "load_15m": r.load_15m,
                "process_count": r.process_count,
                "net_rx_bps": r.net_rx_bps,
                "net_tx_bps": r.net_tx_bps,
                "docker_containers": json.loads(r.docker_containers_json or "[]"),
                "source": r.source,
                "collected_at": r.collected_at.isoformat(),
            }
            for r in reversed(rows)
        ],
    }


@router.post("/server/metrics/collect")
def collect_server_metrics_now(
    request: Request,
    _auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    snap = request.app.state.host_metrics.collect_and_store(db)
    request.app.state.ws_hub.emit_threadsafe("server_metrics", snap)
    return snap


@router.get("/events")
def list_events(
    event_type: Optional[str] = None,
    severity: Optional[str] = None,
    device_id: Optional[int] = None,
    limit: int = Query(default=100, ge=1, le=500),
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    q = db.query(EventLog)
    if auth["user"].role != "admin":
        q = q.filter(EventLog.device_id.in_(owned_device_ids(db, auth)))
    if event_type:
        q = q.filter(EventLog.event_type == event_type)
    if severity:
        q = q.filter(EventLog.severity == severity)
    if device_id is not None:
        q = q.filter(EventLog.device_id == device_id)
    rows = q.order_by(EventLog.created_at.desc()).limit(limit).all()
    return {
        "items": [
            {
                "id": r.id,
                "event_type": r.event_type,
                "severity": r.severity,
                "device_id": r.device_id,
                "title": r.title,
                "message": r.message,
                "details": json.loads(r.details_json or "{}"),
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    _auth: Dict = Depends(require_admin),
    db: Session = Depends(get_db_from_request),
):
    rows = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).all()
    return {
        "items": [
            {
                "id": r.id,
                "actor": r.actor,
                "action": r.action,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "ip_address": r.ip_address,
                "details": json.loads(r.details_json or "{}"),
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/admin/retention/run")
def run_retention_now(
    request: Request,
    data_days: Optional[int] = Query(default=None, ge=1, le=3650),
    auth: Dict = Depends(require_admin),
    db: Session = Depends(get_db_from_request),
):
    settings = request.app.state.settings
    deleted = enforce_retention(
        db,
        data_retention_days=data_days or settings.data_retention_days,
        audit_retention_days=settings.audit_retention_days,
    )
    record_audit_event(db, actor=auth["user"].username, action="retention_executed", details=deleted)
    return {"deleted": deleted}


@router.post("/admin/backup")
def create_backup_now(
    request: Request,
    auth: Dict = Depends(require_admin),
    db: Session = Depends(get_db_from_request),
):
    settings = request.app.state.settings
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    dest = Path(settings.data_dir) / "backups" / f"netmon_backup_{stamp}.db"
    try:
        out_path = backup_database(settings.database_url, dest)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="database_backup_created",
        details={"path": str(out_path)},
    )
    return {"backup_path": str(out_path)}


@router.delete("/admin/telemetry")
def purge_activity_telemetry(
    scope: str = Query(..., pattern="^(applications|websites|traffic|all)$"),
    auth: Dict = Depends(require_admin),
    db: Session = Depends(get_db_from_request),
):
    counts: Dict[str, int] = {}
    if scope in ("applications", "all"):
        counts["application_sessions"] = db.query(ApplicationSession).delete()
    if scope in ("websites", "all"):
        counts["website_visits"] = db.query(WebsiteVisit).delete()
    if scope in ("traffic", "all"):
        counts["traffic_flows"] = db.query(TrafficFlow).delete()
        counts["dns_stats"] = db.query(DnsStat).delete()
        counts["latency_samples"] = db.query(LatencySample).delete()
    db.commit()
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="telemetry_purged",
        details={"scope": scope, "deleted": counts},
    )
    return {"status": "purged", "deleted": counts}
