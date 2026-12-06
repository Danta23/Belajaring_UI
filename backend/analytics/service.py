"""Application and domain-only website analytics engine with CSV/JSON export."""

from __future__ import annotations

import csv
import io
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from backend.models.orm import ApplicationSession, Device, DnsStat, WebsiteVisit


DOMAIN_CATEGORIES: Dict[str, str] = {
    "github.com": "development",
    "gitlab.com": "development",
    "stackoverflow.com": "development",
    "docs.python.org": "documentation",
    "wikipedia.org": "reference",
    "youtube.com": "media",
    "twitch.tv": "media",
    "netflix.com": "media",
    "reddit.com": "social",
    "news.ycombinator.com": "news",
    "mail.google.com": "communication",
    "slack.com": "communication",
    "discord.com": "communication",
}


def classify_domain(domain: str) -> str:
    low = domain.lower().lstrip("www.")
    if low in DOMAIN_CATEGORIES:
        return DOMAIN_CATEGORIES[low]
    for suffix, category in DOMAIN_CATEGORIES.items():
        if low.endswith("." + suffix):
            return category
    return "general"


def _period_bounds(
    period: str,
    start_date: Optional[datetime],
    end_date: Optional[datetime],
) -> tuple[datetime, datetime]:
    now = datetime.now(timezone.utc)
    end = end_date or now
    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    if start_date:
        start = start_date if start_date.tzinfo else start_date.replace(tzinfo=timezone.utc)
        return start, end
    days = {"day": 1, "daily": 1, "week": 7, "weekly": 7, "month": 30, "monthly": 30}.get(
        period.lower(), 7
    )
    return end - timedelta(days=days), end


def compute_application_analytics(
    db: Session,
    *,
    device_id: Optional[int] = None,
    owner_user_id: Optional[int] = None,
    app_filter: Optional[str] = None,
    period: str = "week",
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Aggregate foreground application usage rankings, daily/weekly/monthly totals, and trends."""
    start, end = _period_bounds(period, start_date, end_date)
    query = db.query(ApplicationSession).filter(
        ApplicationSession.start_time >= start,
        ApplicationSession.start_time <= end,
        ApplicationSession.is_foreground.is_(True),
    )
    if device_id is not None:
        query = query.filter(ApplicationSession.device_id == device_id)
    if owner_user_id is not None:
        query = query.filter(
            ApplicationSession.device_id.in_(
                db.query(Device.id).filter(Device.owner_user_id == owner_user_id)
            )
        )
    if app_filter:
        query = query.filter(ApplicationSession.app_name.ilike(f"%{app_filter}%"))

    sessions = query.order_by(ApplicationSession.start_time.desc()).all()
    now = datetime.now(timezone.utc)
    day_ago = now - timedelta(days=1)
    week_ago = now - timedelta(days=7)
    month_ago = now - timedelta(days=30)

    by_app: Dict[str, Dict[str, Any]] = {}
    daily_trend: Dict[str, float] = defaultdict(float)

    for s in sessions:
        st = s.start_time if s.start_time.tzinfo else s.start_time.replace(tzinfo=timezone.utc)
        entry = by_app.setdefault(
            s.app_name,
            {
                "app_name": s.app_name,
                "executable_id": s.executable_id,
                "total_seconds": 0.0,
                "daily_seconds": 0.0,
                "weekly_seconds": 0.0,
                "monthly_seconds": 0.0,
                "session_count": 0,
            },
        )
        entry["total_seconds"] += s.duration_seconds
        entry["session_count"] += 1
        if st >= day_ago:
            entry["daily_seconds"] += s.duration_seconds
        if st >= week_ago:
            entry["weekly_seconds"] += s.duration_seconds
        if st >= month_ago:
            entry["monthly_seconds"] += s.duration_seconds
        daily_trend[st.strftime("%Y-%m-%d")] += s.duration_seconds

    rankings = sorted(by_app.values(), key=lambda x: x["total_seconds"], reverse=True)
    least_used = list(reversed(rankings))[:10]
    days_span = max(1, (end - start).days or 1)
    total_seconds = sum(r["total_seconds"] for r in rankings)

    devices_query = db.query(Device.id, Device.name, Device.custom_name)
    if owner_user_id is not None:
        devices_query = devices_query.filter(Device.owner_user_id == owner_user_id)
    device_names = {d.id: (d.custom_name or d.name) for d in devices_query.all()}

    return {
        "period": period,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "total_foreground_seconds": round(total_seconds, 1),
        "average_daily_seconds": round(total_seconds / days_span, 1),
        "rankings": rankings,
        "least_used": least_used,
        "daily_trend": [
            {"date": day, "seconds": round(sec, 1)}
            for day, sec in sorted(daily_trend.items())
        ],
        "sessions": [
            {
                "id": s.id,
                "device_id": s.device_id,
                "device_name": device_names.get(s.device_id, f"Device #{s.device_id}"),
                "app_name": s.app_name,
                "executable_id": s.executable_id,
                "start_time": s.start_time.isoformat(),
                "end_time": s.end_time.isoformat(),
                "duration_seconds": round(s.duration_seconds, 1),
                "source": s.source,
            }
            for s in sessions[:200]
        ],
    }


def compute_website_analytics(
    db: Session,
    *,
    device_id: Optional[int] = None,
    owner_user_id: Optional[int] = None,
    domain_filter: Optional[str] = None,
    browser_filter: Optional[str] = None,
    category_filter: Optional[str] = None,
    period: str = "week",
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Aggregate domain-only browser analytics plus distinct DNS-inferred estimates."""
    start, end = _period_bounds(period, start_date, end_date)
    query = db.query(WebsiteVisit).filter(
        WebsiteVisit.start_time >= start,
        WebsiteVisit.start_time <= end,
    )
    if device_id is not None:
        query = query.filter(WebsiteVisit.device_id == device_id)
    if owner_user_id is not None:
        query = query.filter(
            WebsiteVisit.device_id.in_(
                db.query(Device.id).filter(Device.owner_user_id == owner_user_id)
            )
        )
    if domain_filter:
        query = query.filter(WebsiteVisit.domain.ilike(f"%{domain_filter}%"))
    if browser_filter:
        query = query.filter(WebsiteVisit.browser.ilike(f"%{browser_filter}%"))
    if category_filter:
        query = query.filter(WebsiteVisit.category.ilike(f"%{category_filter}%"))

    visits = query.order_by(WebsiteVisit.start_time.desc()).all()
    now = datetime.now(timezone.utc)
    day_ago = now - timedelta(days=1)
    week_ago = now - timedelta(days=7)
    month_ago = now - timedelta(days=30)

    by_domain: Dict[str, Dict[str, Any]] = {}
    by_browser: Dict[str, float] = defaultdict(float)
    by_category: Dict[str, float] = defaultdict(float)
    daily_trend: Dict[str, Dict[str, Any]] = {}

    for v in visits:
        st = v.start_time if v.start_time.tzinfo else v.start_time.replace(tzinfo=timezone.utc)
        cat = v.category if v.category and v.category != "general" else classify_domain(v.domain)
        entry = by_domain.setdefault(
            v.domain,
            {
                "domain": v.domain,
                "category": cat,
                "visits": 0,
                "active_duration_seconds": 0.0,
                "daily_seconds": 0.0,
                "weekly_seconds": 0.0,
                "monthly_seconds": 0.0,
                "browsers": set(),
                "source": v.source,
            },
        )
        entry["visits"] += v.visit_count
        entry["active_duration_seconds"] += v.active_duration_seconds
        entry["browsers"].add(v.browser)
        if st >= day_ago:
            entry["daily_seconds"] += v.active_duration_seconds
        if st >= week_ago:
            entry["weekly_seconds"] += v.active_duration_seconds
        if st >= month_ago:
            entry["monthly_seconds"] += v.active_duration_seconds

        by_browser[v.browser] += v.active_duration_seconds
        by_category[cat] += v.active_duration_seconds
        day_key = st.strftime("%Y-%m-%d")
        d_bucket = daily_trend.setdefault(day_key, {"date": day_key, "seconds": 0.0, "visits": 0})
        d_bucket["seconds"] += v.active_duration_seconds
        d_bucket["visits"] += v.visit_count

    rankings = []
    for item in by_domain.values():
        rankings.append(
            {
                **{k: v for k, v in item.items() if k != "browsers"},
                "browsers": sorted(item["browsers"]),
            }
        )
    rankings.sort(key=lambda x: (x["active_duration_seconds"], x["visits"]), reverse=True)

    # Distinct DNS-derived network estimates (explicitly labeled as estimated/unverified)
    dns_query = db.query(DnsStat).filter(DnsStat.timestamp >= start, DnsStat.timestamp <= end)
    if device_id is not None:
        dns_query = dns_query.filter(DnsStat.device_id == device_id)
    if owner_user_id is not None:
        dns_query = dns_query.filter(
            DnsStat.device_id.in_(
                db.query(Device.id).filter(Device.owner_user_id == owner_user_id)
            )
        )
    if domain_filter:
        dns_query = dns_query.filter(DnsStat.domain.ilike(f"%{domain_filter}%"))
    dns_counts: Dict[str, int] = defaultdict(int)
    for d in dns_query.all():
        dns_counts[d.domain] += d.query_count
    dns_estimates = [
        {"domain": dom, "query_count": cnt, "source": "dns_network_estimate", "confidence": 0.55}
        for dom, cnt in sorted(dns_counts.items(), key=lambda x: x[1], reverse=True)[:50]
    ]

    return {
        "period": period,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "total_active_seconds": round(sum(r["active_duration_seconds"] for r in rankings), 1),
        "total_visits": sum(r["visits"] for r in rankings),
        "rankings": rankings,
        "by_browser": [
            {"browser": b, "active_duration_seconds": round(sec, 1)}
            for b, sec in sorted(by_browser.items(), key=lambda x: x[1], reverse=True)
        ],
        "by_category": [
            {"category": c, "active_duration_seconds": round(sec, 1)}
            for c, sec in sorted(by_category.items(), key=lambda x: x[1], reverse=True)
        ],
        "daily_trend": [daily_trend[k] for k in sorted(daily_trend.keys())],
        "dns_estimates": dns_estimates,
        "privacy_notice": (
            "Browser-reported metrics record domain names only (no paths, queries, or page contents). "
            "Encrypted DNS/VPNs/HTTPS may restrict DNS-derived estimates."
        ),
    }


def export_records(rows: List[Dict[str, Any]], fmt: str) -> tuple[str, str]:
    """Serialize tabular analytics records as CSV or JSON."""
    fmt_l = fmt.lower()
    if fmt_l == "json":
        return json.dumps(rows, indent=2, default=str), "application/json"

    output = io.StringIO()
    if not rows:
        return "", "text/csv"
    fieldnames = list(rows[0].keys())
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        flat = {
            k: (", ".join(map(str, v)) if isinstance(v, (list, tuple, set)) else v)
            for k, v in row.items()
        }
        writer.writerow(flat)
    return output.getvalue(), "text/csv"
