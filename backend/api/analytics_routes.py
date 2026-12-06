"""Application, website, global search, and CSV/JSON export routes."""

from __future__ import annotations

from datetime import datetime
from typing import Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.analytics.service import (
    compute_application_analytics,
    compute_website_analytics,
    export_records,
)
from backend.api.device_routes import serialize_device
from backend.models.orm import ApplicationSession, Device, EventLog, WebsiteVisit
from backend.security.auth import (
    get_current_auth,
    get_db_from_request,
    owned_device_ids,
    visible_devices_query,
)

router = APIRouter(prefix="/api", tags=["analytics"])


def _parse_dt(val: Optional[str]) -> Optional[datetime]:
    if not val:
        return None
    try:
        return datetime.fromisoformat(val.replace("Z", "+00:00"))
    except ValueError:
        return None


@router.get("/analytics/applications")
def get_application_analytics(
    device_id: Optional[int] = None,
    app: Optional[str] = None,
    period: str = Query(default="week", pattern="^(day|daily|week|weekly|month|monthly)$"),
    start: Optional[str] = None,
    end: Optional[str] = None,
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    return compute_application_analytics(
        db,
        device_id=device_id,
        owner_user_id=None if auth["user"].role == "admin" else auth["user"].id,
        app_filter=app,
        period=period,
        start_date=_parse_dt(start),
        end_date=_parse_dt(end),
    )


@router.get("/analytics/websites")
def get_website_analytics(
    device_id: Optional[int] = None,
    domain: Optional[str] = None,
    browser: Optional[str] = None,
    category: Optional[str] = None,
    period: str = Query(default="week", pattern="^(day|daily|week|weekly|month|monthly)$"),
    start: Optional[str] = None,
    end: Optional[str] = None,
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    return compute_website_analytics(
        db,
        device_id=device_id,
        owner_user_id=None if auth["user"].role == "admin" else auth["user"].id,
        domain_filter=domain,
        browser_filter=browser,
        category_filter=category,
        period=period,
        start_date=_parse_dt(start),
        end_date=_parse_dt(end),
    )


@router.get("/analytics/export")
def export_analytics(
    dataset: str = Query(..., pattern="^(applications|websites|devices|events)$"),
    fmt: str = Query(default="csv", pattern="^(csv|json)$"),
    device_id: Optional[int] = None,
    period: str = Query(default="week"),
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    if dataset == "applications":
        rows = compute_application_analytics(
            db,
            device_id=device_id,
            owner_user_id=None if auth["user"].role == "admin" else auth["user"].id,
            period=period,
        )["rankings"]
    elif dataset == "websites":
        rows = compute_website_analytics(
            db,
            device_id=device_id,
            owner_user_id=None if auth["user"].role == "admin" else auth["user"].id,
            period=period,
        )["rankings"]
    elif dataset == "devices":
        rows = [serialize_device(d) for d in visible_devices_query(db, auth).all()]
    elif dataset == "events":
        events_query = db.query(EventLog)
        if auth["user"].role != "admin":
            events_query = events_query.filter(
                EventLog.device_id.in_(owned_device_ids(db, auth))
            )
        events = events_query.order_by(EventLog.created_at.desc()).limit(500).all()
        rows = [
            {
                "id": e.id,
                "event_type": e.event_type,
                "severity": e.severity,
                "device_id": e.device_id,
                "title": e.title,
                "message": e.message,
                "created_at": e.created_at.isoformat(),
            }
            for e in events
        ]
    else:
        raise HTTPException(status_code=400, detail="Unsupported export dataset")

    content, media_type = export_records(rows, fmt)
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="netmon_{dataset}.{fmt}"'
        },
    )


@router.get("/search")
def global_search(
    q: str = Query(..., min_length=1, max_length=128),
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    like = f"%{q.strip()}%"
    devices = (
        visible_devices_query(db, auth)
        .filter(
            or_(
                Device.name.ilike(like),
                Device.custom_name.ilike(like),
                Device.hostname.ilike(like),
                Device.ipv4.ilike(like),
                Device.mac_address.ilike(like),
                Device.manufacturer.ilike(like),
            )
        )
        .limit(20)
        .all()
    )
    apps_query = (
        db.query(ApplicationSession.app_name, ApplicationSession.device_id)
        .filter(ApplicationSession.app_name.ilike(like))
    )
    domains_query = (
        db.query(WebsiteVisit.domain, WebsiteVisit.device_id)
        .filter(WebsiteVisit.domain.ilike(like))
    )
    events_query = db.query(EventLog).filter(
        or_(EventLog.title.ilike(like), EventLog.message.ilike(like))
    )
    if auth["user"].role != "admin":
        ids = owned_device_ids(db, auth)
        apps_query = apps_query.filter(ApplicationSession.device_id.in_(ids))
        domains_query = domains_query.filter(WebsiteVisit.device_id.in_(ids))
        events_query = events_query.filter(EventLog.device_id.in_(ids))
    apps = (
        apps_query.distinct()
        .limit(20)
        .all()
    )
    domains = (
        domains_query.distinct()
        .limit(20)
        .all()
    )
    events = (
        events_query
        .order_by(EventLog.created_at.desc())
        .limit(20)
        .all()
    )
    return {
        "query": q,
        "devices": [serialize_device(d) for d in devices],
        "applications": [{"app_name": a[0], "device_id": a[1]} for a in apps],
        "domains": [{"domain": d[0], "device_id": d[1]} for d in domains],
        "events": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "severity": e.severity,
                "device_id": e.device_id,
                "title": e.title,
                "message": e.message,
                "created_at": e.created_at.isoformat(),
            }
            for e in events
        ],
    }
