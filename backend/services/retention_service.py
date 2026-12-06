"""Configurable data retention and cleanup service."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Dict

from sqlalchemy.orm import Session

from backend.models.orm import (
    ApplicationSession,
    AuditLog,
    DeviceInterfaceMetric,
    DiscoveryObservation,
    DnsStat,
    EventLog,
    LatencySample,
    ServerMetric,
    TrafficFlow,
    UserSession,
    WebsiteVisit,
)


def enforce_retention(
    db: Session,
    *,
    data_retention_days: int,
    audit_retention_days: int,
) -> Dict[str, int]:
    """Delete historical records older than configured retention windows."""
    now = datetime.now(timezone.utc)
    data_cutoff = now - timedelta(days=max(1, data_retention_days))
    audit_cutoff = now - timedelta(days=max(1, audit_retention_days))

    deleted: Dict[str, int] = {}
    targets = [
        ("traffic_flows", TrafficFlow, TrafficFlow.timestamp, data_cutoff),
        ("dns_stats", DnsStat, DnsStat.timestamp, data_cutoff),
        ("latency_samples", LatencySample, LatencySample.sampled_at, data_cutoff),
        ("server_metrics", ServerMetric, ServerMetric.collected_at, data_cutoff),
        ("device_interface_metrics", DeviceInterfaceMetric, DeviceInterfaceMetric.timestamp, data_cutoff),
        ("discovery_observations", DiscoveryObservation, DiscoveryObservation.observed_at, data_cutoff),
        ("application_sessions", ApplicationSession, ApplicationSession.start_time, data_cutoff),
        ("website_visits", WebsiteVisit, WebsiteVisit.start_time, data_cutoff),
        ("event_logs", EventLog, EventLog.created_at, data_cutoff),
        ("user_sessions", UserSession, UserSession.expires_at, now),
        ("audit_logs", AuditLog, AuditLog.created_at, audit_cutoff),
    ]
    for label, model, col, cutoff in targets:
        count = db.query(model).filter(col < cutoff).delete(synchronize_session=False)
        deleted[label] = int(count or 0)
    db.commit()
    return deleted
