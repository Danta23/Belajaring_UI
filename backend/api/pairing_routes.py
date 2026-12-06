"""HTTP pairing portal and approval APIs."""

from __future__ import annotations

import base64
import hmac
import ipaddress
import io
import json
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Deque, Dict, Optional
from urllib.parse import urlsplit

import qrcode
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.discovery.engine import detect_network_context
from backend.models.orm import (
    Device,
    EventLog,
    PairingPortalGrant,
    PairingPortalSession,
    PairingRequest,
    PairingToken,
    User,
)
from backend.models.schemas import (
    AgentPairPollRequest,
    AgentPairRequest,
    BrowserPairPollRequest,
    BrowserPairRequest,
    PairingDecisionRequest,
    PairingDevicePatch,
    PairingPortalExchangeRequest,
    PairingPortalGrantOut,
    PairingPortalSessionOut,
    PairingTokenCreate,
    PairingTokenOut,
)
from backend.security.auth import (
    authenticate_bearer_token,
    bearer_scheme,
    generate_opaque_token,
    get_db_from_request,
    hash_opaque_token,
    record_audit_event,
)
from backend.security.pairing_crypto import (
    decode_key,
    derive_browser_device_token,
    derive_pairing_poll_token,
    server_fingerprint,
    server_public_key,
    sign_server_payload,
    verify_agent_request,
)
from backend.security.pairing_network import (
    assert_pairing_network,
    client_ip,
)


router = APIRouter(tags=["pairing"])
_PORTAL_FILE = Path(__file__).resolve().parents[1] / "web" / "pairing.html"
_PORTAL_SESSION_MINUTES = 5
_PAIRING_CODE_MAX_MINUTES = 15
_RATE_LIMIT_LOCK = threading.Lock()
_RATE_ATTEMPTS: Dict[str, Deque[float]] = defaultdict(deque)


def _rate_limit(key: str, *, attempts: int, window_seconds: int) -> None:
    now = time.monotonic()
    with _RATE_LIMIT_LOCK:
        recent = _RATE_ATTEMPTS[key]
        while recent and now - recent[0] > window_seconds:
            recent.popleft()
        if len(recent) >= attempts:
            raise HTTPException(status_code=429, detail="Too many pairing attempts. Try again shortly.")
        recent.append(now)
        if len(_RATE_ATTEMPTS) > 2048:
            expired_keys = [
                candidate
                for candidate, values in _RATE_ATTEMPTS.items()
                if not values or now - values[-1] > window_seconds
            ]
            for candidate in expired_keys:
                _RATE_ATTEMPTS.pop(candidate, None)


def _portal_url(request: Request) -> str:
    settings = request.app.state.settings
    if settings.pairing_public_url:
        parsed = urlsplit(settings.pairing_public_url)
        if (
            parsed.scheme != "http"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
        ):
            raise HTTPException(
                status_code=500,
                detail="NETMON_PAIRING_PUBLIC_URL must be a plain http:// private LAN origin.",
            )
        try:
            address = ipaddress.ip_address(parsed.hostname)
            port = parsed.port if parsed.port is not None else settings.port
        except ValueError as exc:
            raise HTTPException(
                status_code=500,
                detail="NETMON_PAIRING_PUBLIC_URL must use a private IP address.",
            ) from exc
        if not (address.is_loopback or (address.is_private and not address.is_link_local)):
            raise HTTPException(
                status_code=500,
                detail="NETMON_PAIRING_PUBLIC_URL must use a private LAN address.",
            )
        formatted_host = f"[{address.compressed}]" if address.version == 6 else address.compressed
        return f"http://{formatted_host}:{port}"

    host = request.url.hostname or ""
    client = client_ip(request)
    if client.is_loopback:
        network = detect_network_context()
        host = next(
            (item["ipv4"] for item in network.get("interfaces", []) if item.get("ipv4")),
            "127.0.0.1",
        )
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Configure NETMON_PAIRING_PUBLIC_URL to a private LAN address.",
        ) from exc
    if not (address.is_loopback or (address.is_private and not address.is_link_local)):
        raise HTTPException(status_code=400, detail="Pairing links must use a private LAN address.")
    port = request.url.port or request.app.state.settings.port
    formatted_host = f"[{address.compressed}]" if address.version == 6 else address.compressed
    return f"http://{formatted_host}:{port}"


def _qr_png_data_uri(payload: Dict[str, Any] | str) -> str:
    code = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=6,
        border=3,
    )
    encoded_payload = (
        payload
        if isinstance(payload, str)
        else json.dumps(payload, separators=(",", ":"), sort_keys=True)
    )
    code.add_data(encoded_payload)
    code.make(fit=True)
    image = code.make_image(fill_color="#111827", back_color="#ffffff")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")


def _desktop_admin_auth(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db_from_request),
) -> Dict[str, Any]:
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=401, detail="Authenticated desktop session required.")
    raw_token = credentials.credentials
    if raw_token.startswith("nps_"):
        raise HTTPException(status_code=403, detail="A portal session cannot issue another portal grant.")
    auth = authenticate_bearer_token(raw_token, db, request.app.state.settings.secret_key)
    if auth.get("auth_type") == "api_token" and auth.get("scope") != "admin":
        raise HTTPException(status_code=403, detail="An administrator session is required.")
    user = auth.get("user")
    if not user or user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required.")
    return auth


def _admin_auth(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db_from_request),
) -> Dict[str, Any]:
    if not credentials or not credentials.credentials.startswith("nps_"):
        raise HTTPException(status_code=401, detail="Pairing portal session required.")
    session = (
        db.query(PairingPortalSession)
        .filter(
            PairingPortalSession.token_hash == hash_opaque_token(credentials.credentials),
            PairingPortalSession.revoked_at.is_(None),
        )
        .first()
    )
    if not session:
        raise HTTPException(status_code=401, detail="Pairing portal session is invalid.")
    expiry = session.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry <= datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Pairing portal session expired.")
    user = db.query(User).filter(User.id == session.user_id, User.is_active.is_(True)).first()
    if not user or user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required.")
    return {"user": user, "scope": "pairing_manage", "auth_type": "pairing_portal"}


def _record_admin_action(
    request: Request,
    db: Session,
    auth: Dict[str, Any],
    action: str,
    *,
    target_type: str = "",
    target_id: str = "",
    details: Optional[Dict[str, Any]] = None,
) -> None:
    record_audit_event(
        db,
        actor=auth["user"].username,
        action=action,
        target_type=target_type,
        target_id=target_id,
        ip_address=request.client.host if request.client else "",
        details=details,
    )


def _request_out(row: PairingRequest, token: Optional[PairingToken] = None) -> Dict[str, Any]:
    return {
        "id": row.id,
        "agent_id": row.agent_id,
        "device_label": token.device_label if token else "",
        "hostname": row.hostname,
        "mac_address": row.mac_address,
        "ipv4": row.ipv4,
        "os_name": row.os_name,
        "os_version": row.os_version,
        "category": row.category,
        "agent_version": row.agent_version,
        "pairing_mode": row.pairing_mode,
        "capabilities": {
            "network_presence": True,
            "hardware_inventory": row.pairing_mode == "agent",
            "application_activity": row.consent_app_tracking,
            "browser_activity": row.consent_web_tracking,
            "software_inventory": row.consent_software_inventory,
        },
        "consent_app_tracking": row.consent_app_tracking,
        "consent_web_tracking": row.consent_web_tracking,
        "consent_software_inventory": row.consent_software_inventory,
        "status": row.status,
        "expires_at": row.expires_at.isoformat(),
        "created_at": row.created_at.isoformat(),
        "decided_at": row.decided_at.isoformat() if row.decided_at else None,
        "device_id": row.device_id,
    }


@router.get("/", include_in_schema=False)
def pairing_portal(request: Request) -> FileResponse:
    assert_pairing_network(request)
    if not _PORTAL_FILE.is_file():
        raise HTTPException(status_code=404, detail="Pairing portal is not installed.")
    return FileResponse(
        _PORTAL_FILE,
        media_type="text/html; charset=utf-8",
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": (
                "default-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self' 'unsafe-inline'; connect-src 'self'; "
                "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
            ),
        },
    )


@router.get("/join", include_in_schema=False)
def browser_pairing_page(request: Request) -> FileResponse:
    assert_pairing_network(request)
    page = Path(__file__).resolve().parents[1] / "web" / "join.html"
    if not page.is_file():
        raise HTTPException(status_code=404, detail="Browser pairing page is not installed.")
    return FileResponse(
        page,
        media_type="text/html; charset=utf-8",
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'self' 'unsafe-inline'; "
                "script-src 'self' 'unsafe-inline'; connect-src 'self'; "
                "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
            ),
        },
    )


@router.get("/api/pairing/public-key")
def get_server_public_key(request: Request):
    assert_pairing_network(request)
    public_key = server_public_key(request.app.state.settings.secret_key)
    return {
        "server_public_key": public_key,
        "fingerprint": server_fingerprint(public_key),
        "transport": "http",
        "warning": "HTTP traffic is not encrypted. Use only on a trusted, authorized LAN.",
    }


@router.post(
    "/api/pairing/portal-grants",
    response_model=PairingPortalGrantOut,
    status_code=status.HTTP_201_CREATED,
)
def create_portal_grant(
    request: Request,
    auth: Dict[str, Any] = Depends(_desktop_admin_auth),
    db: Session = Depends(get_db_from_request),
):
    if not request.client or not client_ip(request).is_loopback:
        raise HTTPException(
            status_code=403,
            detail="Open the pairing portal from the authenticated Netmon_UI desktop on this server.",
        )
    _rate_limit(f"portal-grant:{auth['user'].id}", attempts=10, window_seconds=60)
    portal_url = _portal_url(request)
    raw = generate_opaque_token("npg")
    now = datetime.now(timezone.utc)
    expiry = now + timedelta(seconds=60)
    db.add(
        PairingPortalGrant(
            token_hash=hash_opaque_token(raw),
            user_id=auth["user"].id,
            expires_at=expiry,
        )
    )
    db.commit()
    _record_admin_action(
        request,
        db,
        auth,
        "pairing_portal_grant_created",
        target_type="user",
        target_id=str(auth["user"].id),
    )
    return PairingPortalGrantOut(
        grant=raw,
        expires_at=expiry,
        portal_url=portal_url,
    )


@router.post(
    "/api/pairing/portal-session",
    response_model=PairingPortalSessionOut,
    status_code=status.HTTP_201_CREATED,
)
def exchange_portal_grant(
    body: PairingPortalExchangeRequest,
    request: Request,
    db: Session = Depends(get_db_from_request),
):
    assert_pairing_network(request)
    address = request.client.host if request.client else "unknown"
    _rate_limit(f"portal-exchange:{address}", attempts=5, window_seconds=60)
    now = datetime.now(timezone.utc)
    grant_hash = hash_opaque_token(body.grant)
    row = (
        db.query(PairingPortalGrant)
        .filter(
            PairingPortalGrant.token_hash == grant_hash,
            PairingPortalGrant.used_at.is_(None),
        )
        .first()
    )
    if not row:
        raise HTTPException(status_code=401, detail="Portal grant is invalid or already used.")
    expiry = row.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry <= now:
        raise HTTPException(status_code=401, detail="Portal grant expired.")
    user_id = row.user_id
    claimed = (
        db.query(PairingPortalGrant)
        .filter(
            PairingPortalGrant.id == row.id,
            PairingPortalGrant.used_at.is_(None),
            PairingPortalGrant.expires_at > now,
        )
        .update({PairingPortalGrant.used_at: now}, synchronize_session=False)
    )
    if claimed != 1:
        db.rollback()
        raise HTTPException(status_code=401, detail="Portal grant is invalid or already used.")
    session_token = generate_opaque_token("nps")
    session_expiry = now + timedelta(minutes=_PORTAL_SESSION_MINUTES)
    db.add(
        PairingPortalSession(
            token_hash=hash_opaque_token(session_token),
            user_id=user_id,
            expires_at=session_expiry,
        )
    )
    db.commit()
    user = db.query(User).filter(User.id == user_id).first()
    record_audit_event(
        db,
        actor=user.username if user else "system",
        action="pairing_portal_session_created",
        target_type="user",
        target_id=str(user_id),
        ip_address=address,
    )
    return PairingPortalSessionOut(session_token=session_token, expires_at=session_expiry)


@router.get("/api/pairing/portal-info")
def get_portal_info(
    request: Request,
    _auth: Dict[str, Any] = Depends(_admin_auth),
):
    assert_pairing_network(request)
    _rate_limit(f"portal-info:{_auth['user'].id}", attempts=90, window_seconds=60)
    public_key = server_public_key(request.app.state.settings.secret_key)
    return {
        "portal_url": _portal_url(request),
        "server_public_key": public_key,
        "server_fingerprint": server_fingerprint(public_key),
        "transport": "http",
    }


@router.get("/api/pairing/settings")
def get_pairing_settings(
    request: Request,
    _auth: Dict[str, Any] = Depends(_admin_auth),
):
    assert_pairing_network(request)
    _rate_limit(f"portal-settings:{_auth['user'].id}", attempts=90, window_seconds=60)
    settings = request.app.state.settings
    return {
        "transport": "http",
        "allowed_cidrs": settings.pairing_allowed_subnets,
        "default_code_ttl_minutes": 5,
        "maximum_code_ttl_minutes": _PAIRING_CODE_MAX_MINUTES,
        "portal_session_minutes": _PORTAL_SESSION_MINUTES,
        "approval_required": True,
        "device_key_type": "Ed25519",
        "browser_pairing": True,
        "network_only_mode": True,
        "browser_device_credentials": "unique opaque per-device tokens",
        "hardware_and_application_data_require_agent": True,
    }


@router.post("/api/pairing/portal-session/logout")
def revoke_portal_session(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    auth: Dict[str, Any] = Depends(_admin_auth),
    db: Session = Depends(get_db_from_request),
):
    assert_pairing_network(request)
    if auth.get("auth_type") != "pairing_portal" or not credentials:
        raise HTTPException(status_code=403, detail="Only a pairing portal session can be revoked here.")
    session = (
        db.query(PairingPortalSession)
        .filter(
            PairingPortalSession.token_hash == hash_opaque_token(credentials.credentials),
            PairingPortalSession.revoked_at.is_(None),
        )
        .first()
    )
    if session:
        session.revoked_at = datetime.now(timezone.utc)
        db.commit()
    return {"status": "logged_out"}


@router.post(
    "/api/pairing/codes",
    response_model=PairingTokenOut,
    status_code=status.HTTP_201_CREATED,
)
def create_pairing_code(
    body: PairingTokenCreate,
    request: Request,
    auth: Dict[str, Any] = Depends(_admin_auth),
    db: Session = Depends(get_db_from_request),
):
    assert_pairing_network(request)
    if body.ttl_minutes > _PAIRING_CODE_MAX_MINUTES:
        raise HTTPException(status_code=400, detail="Pairing codes may last at most 15 minutes.")
    _rate_limit(f"pair-code:{auth['user'].id}", attempts=20, window_seconds=3600)
    server_url = _portal_url(request)
    public_key = server_public_key(request.app.state.settings.secret_key)
    raw = generate_opaque_token("nmp")
    expiry = datetime.now(timezone.utc) + timedelta(minutes=body.ttl_minutes)
    qr_payload = {
        "protocol": "netmon-pair-v1",
        "server_url": server_url,
        "pairing_token": raw,
        "server_public_key": public_key,
        "server_fingerprint": server_fingerprint(public_key),
    }
    qr_data_uri = _qr_png_data_uri(qr_payload)
    browser_join_url = f"{server_url}/join#code={raw}"
    browser_qr_data_uri = _qr_png_data_uri(browser_join_url)
    pairing = PairingToken(
        token_hash=hash_opaque_token(raw),
        created_by_user_id=auth["user"].id,
        device_label=body.device_label.strip(),
        expires_at=expiry,
    )
    db.add(pairing)
    db.commit()
    _record_admin_action(
        request,
        db,
        auth,
        "pairing_code_created",
        target_type="pairing_code",
        target_id=str(pairing.id),
        details={"device_label": pairing.device_label, "expires_at": expiry.isoformat()},
    )
    return PairingTokenOut(
        pairing_token=raw,
        expires_at=expiry,
        device_label=pairing.device_label,
        server_url=server_url,
        server_public_key=public_key,
        server_fingerprint=server_fingerprint(public_key),
        qr_png_data_uri=qr_data_uri,
        browser_join_url=browser_join_url,
        browser_qr_png_data_uri=browser_qr_data_uri,
    )


@router.get("/api/pairing/requests")
def list_pairing_requests(
    request: Request,
    history: bool = False,
    auth: Dict[str, Any] = Depends(_admin_auth),
    db: Session = Depends(get_db_from_request),
):
    assert_pairing_network(request)
    _rate_limit(f"portal-list:{auth['user'].id}", attempts=90, window_seconds=60)
    now = datetime.now(timezone.utc)
    query = db.query(PairingRequest)
    if history:
        query = query.filter(PairingRequest.status != "pending")
    else:
        query = query.filter(PairingRequest.status == "pending")
    rows = query.order_by(PairingRequest.created_at.desc()).limit(200).all()
    results = []
    for row in rows:
        expiry = row.expires_at
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if row.status == "pending" and expiry <= now:
            row.status = "expired"
        token = db.query(PairingToken).filter(PairingToken.id == row.pairing_token_id).first()
        results.append(_request_out(row, token))
    db.commit()
    return results


@router.get("/api/pairing/devices")
def list_paired_devices(
    request: Request,
    auth: Dict[str, Any] = Depends(_admin_auth),
    db: Session = Depends(get_db_from_request),
):
    assert_pairing_network(request)
    rows = (
        db.query(Device)
        .filter(
            (Device.agent_paired.is_(True))
            | (Device.agent_revoked_at.is_not(None))
            | (
                (Device.pairing_mode == "network_only")
                & (Device.agent_revoked_at.is_(None))
            )
        )
        .order_by(Device.agent_paired_at.desc(), Device.id.desc())
        .limit(500)
        .all()
    )
    now = datetime.now(timezone.utc)
    result = []
    for device in rows:
        last_sync = device.agent_last_sync
        if last_sync and last_sync.tzinfo is None:
            last_sync = last_sync.replace(tzinfo=timezone.utc)
        result.append(
            {
                "id": device.id,
                "name": device.custom_name or device.name,
                "hostname": device.hostname,
                "category": device.custom_category or device.category,
                "pairing_mode": device.pairing_mode,
                "os_name": device.os_name,
                "os_version": device.os_version,
                "ipv4": device.ipv4,
                "mac_address": device.mac_address,
                "paired_at": device.agent_paired_at.isoformat() if device.agent_paired_at else None,
                "last_sync": device.agent_last_sync.isoformat() if device.agent_last_sync else None,
                "status": (
                    "revoked"
                    if device.agent_revoked_at
                    else "network-only"
                    if device.pairing_mode == "network_only"
                    else "re-pair-required"
                    if not device.agent_public_key
                    else "online"
                    if last_sync and now - last_sync < timedelta(minutes=2)
                    else "offline"
                ),
                "network_status": device.status,
                "agent_version": device.agent_version,
                "authentication": (
                    "network-only"
                    if device.pairing_mode == "network_only"
                    else "signed"
                    if device.agent_public_key
                    else "legacy"
                ),
                "agent_paired": device.agent_paired,
                "agent_paused": device.agent_paused,
                "consent": {
                    "apps": device.agent_consent_app_enabled,
                    "web": device.agent_consent_web_enabled,
                    "software": device.agent_consent_software_enabled,
                },
                "permissions": {
                    "apps": device.monitoring_app_enabled,
                    "web": device.monitoring_web_enabled,
                    "software": device.software_inventory_enabled,
                },
                "capabilities": {
                    "network_presence": True,
                    "hardware_inventory": device.agent_paired,
                    "application_activity": (
                        device.agent_paired and device.agent_consent_app_enabled
                    ),
                    "browser_activity": (
                        device.agent_paired and device.agent_consent_web_enabled
                    ),
                    "software_inventory": (
                        device.agent_paired and device.agent_consent_software_enabled
                    ),
                },
            }
        )
    _rate_limit(f"portal-devices:{auth['user'].id}", attempts=90, window_seconds=60)
    return result


@router.post("/api/pairing/requests/{request_id}/approve")
def approve_pairing_request(
    request_id: int,
    body: PairingDecisionRequest,
    request: Request,
    auth: Dict[str, Any] = Depends(_admin_auth),
    db: Session = Depends(get_db_from_request),
):
    assert_pairing_network(request)
    row = db.query(PairingRequest).filter(PairingRequest.id == request_id).first()
    now = datetime.now(timezone.utc)
    if not row or row.status != "pending":
        raise HTTPException(status_code=404, detail="Pending pairing request not found.")
    expiry = row.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry <= now:
        row.status = "expired"
        db.commit()
        raise HTTPException(status_code=410, detail="Pairing request expired.")
    claimed = (
        db.query(PairingRequest)
        .filter(
            PairingRequest.id == request_id,
            PairingRequest.status == "pending",
            PairingRequest.expires_at > now,
        )
        .update({PairingRequest.status: "approved"}, synchronize_session=False)
    )
    if claimed != 1:
        db.rollback()
        raise HTTPException(status_code=409, detail="Pairing request was already decided.")
    db.refresh(row)
    if (
        (body.allow_app_tracking and not row.consent_app_tracking)
        or (body.allow_web_tracking and not row.consent_web_tracking)
        or (body.allow_software_inventory and not row.consent_software_inventory)
    ):
        raise HTTPException(
            status_code=400,
            detail="Administrator permissions cannot exceed the device's explicit consent.",
        )

    is_network_only = row.pairing_mode == "network_only"
    logical_key = f"network-pair:{row.id}" if is_network_only else f"agent:{row.agent_id}"
    existing = db.query(Device).filter(Device.logical_key == logical_key).first()
    pairing = db.query(PairingToken).filter(PairingToken.id == row.pairing_token_id).first()
    if not pairing or not pairing.created_by_user_id:
        raise HTTPException(status_code=409, detail="Pairing owner is unavailable.")
    if existing is None and is_network_only and row.ipv4:
        existing = (
            db.query(Device)
            .filter(
                Device.ipv4 == row.ipv4,
                Device.last_seen >= now - timedelta(minutes=5),
                Device.agent_paired.is_(False),
                Device.browser_token_hash.is_(None),
                Device.agent_revoked_at.is_(None),
                or_(
                    Device.owner_user_id.is_(None),
                    Device.owner_user_id == pairing.created_by_user_id,
                ),
            )
            .order_by(Device.last_seen.desc())
            .first()
        )
    if existing and (existing.agent_paired or existing.browser_token_hash):
        raise HTTPException(status_code=409, detail="This device is already paired.")
    device = existing
    if device is None:
        device = Device(
            logical_key=logical_key,
            name=row.hostname if is_network_only else (pairing.device_label or row.hostname),
            hostname=row.hostname,
            category=row.category,
            discovery_method="browser_pairing" if is_network_only else "agent_paired",
            data_source="browser_reported" if is_network_only else "agent_reported",
            identification_confidence=0.2 if is_network_only else 0.99,
            is_new=False,
        )
        db.add(device)
        db.flush()
    elif device.owner_user_id not in (None, pairing.created_by_user_id):
        raise HTTPException(status_code=409, detail="This device belongs to another account.")

    device.owner_user_id = pairing.created_by_user_id
    device.pairing_mode = "network_only" if is_network_only else "agent"
    device.browser_token_hash = (
        hash_opaque_token(
            derive_browser_device_token(
                request.app.state.settings.secret_key,
                device.id,
            )
        )
        if is_network_only
        else None
    )
    device.agent_id = None if is_network_only else row.agent_id
    device.agent_public_key = None if is_network_only else row.agent_public_key
    device.agent_token_hash = None
    device.agent_paired = not is_network_only
    device.agent_paused = False
    device.agent_paired_at = now
    device.agent_revoked_at = None
    device.agent_last_sync = None
    device.agent_version = None if is_network_only else row.agent_version
    device.agent_consent_app_enabled = row.consent_app_tracking
    device.agent_consent_web_enabled = row.consent_web_tracking
    device.agent_consent_software_enabled = row.consent_software_inventory
    device.monitoring_app_enabled = body.allow_app_tracking
    device.monitoring_web_enabled = body.allow_web_tracking
    device.software_inventory_enabled = body.allow_software_inventory
    device.hostname = row.hostname or device.hostname
    if not device.custom_name:
        device.name = row.hostname or device.name
    device.ipv4 = row.ipv4
    device.mac_address = row.mac_address or device.mac_address
    device.os_name = row.os_name or device.os_name
    device.os_version = row.os_version or device.os_version
    device.category = row.category or device.category
    device.data_source = "browser_reported" if is_network_only else "agent_reported"
    device.status = "online" if is_network_only else "unknown"
    if is_network_only:
        device.last_seen = now

    row.status = "approved"
    row.device_id = device.id
    row.decided_by_user_id = auth["user"].id
    row.decided_at = now
    pairing.used_by_device_id = device.id
    db.add(
        EventLog(
            event_type="network_device_registered" if is_network_only else "agent_paired",
            severity="info",
            device_id=device.id,
            title=(
                f"Network-only device approved: {device.custom_name or device.name}"
                if is_network_only
                else f"Agent approved: {device.custom_name or device.name}"
            ),
            message=(
                "A local administrator approved a browser registration without an endpoint agent."
                if is_network_only
                else "A local administrator approved the endpoint agent with restricted permissions."
            ),
        )
    )
    db.commit()
    _record_admin_action(
        request,
        db,
        auth,
        "network_device_pairing_approved" if is_network_only else "agent_pairing_approved",
        target_type="device",
        target_id=str(device.id),
        details={
            "agent_id": None if is_network_only else row.agent_id,
            "pairing_mode": row.pairing_mode,
            "permissions": {
                "apps": device.monitoring_app_enabled,
                "web": device.monitoring_web_enabled,
                "software": device.software_inventory_enabled,
            },
        },
    )
    request.app.state.ws_hub.emit_threadsafe(
        "device_pairing_approved" if is_network_only else "agent_pairing_approved",
        {"device_id": device.id, "pairing_mode": device.pairing_mode},
    )
    return {
        "status": "approved",
        "device_id": device.id,
        "pairing_mode": device.pairing_mode,
    }


@router.post("/api/pairing/requests/{request_id}/reject")
def reject_pairing_request(
    request_id: int,
    request: Request,
    auth: Dict[str, Any] = Depends(_admin_auth),
    db: Session = Depends(get_db_from_request),
):
    assert_pairing_network(request)
    row = db.query(PairingRequest).filter(PairingRequest.id == request_id).first()
    if not row or row.status != "pending":
        raise HTTPException(status_code=404, detail="Pending pairing request not found.")
    now = datetime.now(timezone.utc)
    claimed = (
        db.query(PairingRequest)
        .filter(
            PairingRequest.id == request_id,
            PairingRequest.status == "pending",
            PairingRequest.expires_at > now,
        )
        .update(
            {
                PairingRequest.status: "rejected",
                PairingRequest.decided_by_user_id: auth["user"].id,
                PairingRequest.decided_at: now,
            },
            synchronize_session=False,
        )
    )
    if claimed != 1:
        db.rollback()
        raise HTTPException(status_code=409, detail="Pairing request was already decided or expired.")
    db.commit()
    _record_admin_action(
        request,
        db,
        auth,
        "network_device_pairing_rejected"
        if row.pairing_mode == "network_only"
        else "agent_pairing_rejected",
        target_type="pairing_request",
        target_id=str(row.id),
        details={"agent_id": row.agent_id},
    )
    return {"status": "rejected"}


@router.patch("/api/pairing/devices/{device_id}")
def update_paired_device(
    device_id: int,
    body: PairingDevicePatch,
    request: Request,
    auth: Dict[str, Any] = Depends(_admin_auth),
    db: Session = Depends(get_db_from_request),
):
    assert_pairing_network(request)
    device = (
        db.query(Device)
        .filter(
            Device.id == device_id,
            (
                Device.agent_paired.is_(True)
                | (
                    (Device.pairing_mode == "network_only")
                    & Device.agent_revoked_at.is_(None)
                )
            ),
        )
        .first()
    )
    if not device:
        raise HTTPException(status_code=404, detail="Paired device not found.")
    requested = body.model_dump(exclude_none=True)
    if not device.agent_paired and body.agent_paused is not None:
        raise HTTPException(status_code=400, detail="Network-only devices do not run an agent.")
    for field, consent_field in (
        ("monitoring_app_enabled", "agent_consent_app_enabled"),
        ("monitoring_web_enabled", "agent_consent_web_enabled"),
        ("software_inventory_enabled", "agent_consent_software_enabled"),
    ):
        if requested.get(field) is True and not getattr(device, consent_field):
            raise HTTPException(status_code=400, detail="Permissions cannot exceed device consent.")
    if body.custom_name is not None:
        device.custom_name = body.custom_name.strip() or None
    if body.agent_paused is not None:
        device.agent_paused = body.agent_paused
    for field in ("monitoring_app_enabled", "monitoring_web_enabled", "software_inventory_enabled"):
        value = getattr(body, field)
        if value is not None:
            setattr(device, field, value)
    db.commit()
    _record_admin_action(
        request,
        db,
        auth,
        "paired_device_updated",
        target_type="device",
        target_id=str(device_id),
        details=requested,
    )
    return {"status": "updated"}


@router.post("/api/pairing/devices/{device_id}/revoke")
def revoke_paired_device(
    device_id: int,
    request: Request,
    auth: Dict[str, Any] = Depends(_admin_auth),
    db: Session = Depends(get_db_from_request),
):
    assert_pairing_network(request)
    device = (
        db.query(Device)
        .filter(
            Device.id == device_id,
            (
                Device.agent_paired.is_(True)
                | (
                    (Device.pairing_mode == "network_only")
                    & Device.agent_revoked_at.is_(None)
                )
            ),
        )
        .first()
    )
    if not device:
        raise HTTPException(status_code=404, detail="Paired device not found.")
    device.agent_paired = False
    device.agent_paused = True
    device.agent_public_key = None
    device.agent_token_hash = None
    device.browser_token_hash = None
    device.monitoring_app_enabled = False
    device.monitoring_web_enabled = False
    device.software_inventory_enabled = False
    device.agent_revoked_at = datetime.now(timezone.utc)
    db.add(
        EventLog(
            event_type=(
                "network_device_revoked"
                if device.pairing_mode == "network_only"
                else "agent_revoked"
            ),
            severity="warning",
            device_id=device.id,
            title=(
                f"Network-only device revoked: {device.custom_name or device.name}"
                if device.pairing_mode == "network_only"
                else f"Agent revoked: {device.custom_name or device.name}"
            ),
            message="A local administrator revoked this device's pairing credentials.",
        )
    )
    db.commit()
    _record_admin_action(
        request,
        db,
        auth,
        "network_device_revoked"
        if device.pairing_mode == "network_only"
        else "agent_revoked",
        target_type="device",
        target_id=str(device_id),
    )
    request.app.state.ws_hub.emit_threadsafe(
        "device_revoked" if device.pairing_mode == "network_only" else "agent_revoked",
        {
            "device_id": device.id,
            "agent_id": device.agent_id,
            "pairing_mode": device.pairing_mode,
        },
    )
    return {"status": "revoked", "device_id": device_id}


@router.post(
    "/api/pairing/browser-requests",
    status_code=status.HTTP_202_ACCEPTED,
)
def request_browser_pairing(
    body: BrowserPairRequest,
    request: Request,
    db: Session = Depends(get_db_from_request),
):
    assert_pairing_network(request)
    address = client_ip(request)
    _rate_limit(f"browser-pair-request:{address}", attempts=8, window_seconds=60)
    now = datetime.now(timezone.utc)
    pairing = (
        db.query(PairingToken)
        .filter(PairingToken.token_hash == hash_opaque_token(body.pairing_code))
        .first()
    )
    if not pairing:
        raise HTTPException(status_code=401, detail="Invalid or expired pairing code.")
    expiry = pairing.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry <= now:
        raise HTTPException(status_code=401, detail="Pairing code expired.")
    if pairing.created_by_user_id is None:
        raise HTTPException(status_code=401, detail="Pairing code is unavailable.")

    browser_id = f"browser:{body.browser_id}"
    if pairing.used_at is not None:
        existing = (
            db.query(PairingRequest)
            .filter(
                PairingRequest.pairing_token_id == pairing.id,
                PairingRequest.agent_id == browser_id,
                PairingRequest.pairing_mode == "network_only",
            )
            .first()
        )
        if not existing or existing.status not in {"pending", "approved"}:
            raise HTTPException(status_code=401, detail="Invalid or already-used pairing code.")
        if existing.status == "pending":
            request_expiry = existing.expires_at
            if request_expiry.tzinfo is None:
                request_expiry = request_expiry.replace(tzinfo=timezone.utc)
            if request_expiry <= now:
                existing.status = "expired"
                db.commit()
                raise HTTPException(status_code=410, detail="Pairing request expired.")
        poll_token = derive_pairing_poll_token(
            request.app.state.settings.secret_key,
            existing.id,
            browser_id,
        )
        return {
            "request_id": existing.id,
            "poll_token": poll_token,
            "expires_at": existing.expires_at.isoformat(),
            "status": existing.status,
            "pairing_mode": "network_only",
        }

    pending = (
        db.query(PairingRequest)
        .filter(
            PairingRequest.agent_id == browser_id,
            PairingRequest.status == "pending",
            PairingRequest.expires_at > now,
        )
        .first()
    )
    if pending:
        raise HTTPException(status_code=409, detail="This browser already has a pending pairing request.")

    consumed = (
        db.query(PairingToken)
        .filter(
            PairingToken.id == pairing.id,
            PairingToken.used_at.is_(None),
            PairingToken.expires_at > now,
        )
        .update({PairingToken.used_at: now}, synchronize_session=False)
    )
    if consumed != 1:
        db.rollback()
        raise HTTPException(status_code=401, detail="Pairing code is invalid or already used.")

    pairing_request = PairingRequest(
        pairing_token_id=pairing.id,
        poll_token_hash="",
        agent_id=browser_id,
        agent_public_key="",
        hostname=body.device_name,
        ipv4=address.compressed if address.version == 4 else None,
        os_name=body.os_name,
        os_version=body.os_version,
        category=body.category,
        agent_version="",
        consent_app_tracking=False,
        consent_web_tracking=False,
        consent_software_inventory=False,
        pairing_mode="network_only",
        status="pending",
        expires_at=min(expiry, now + timedelta(minutes=10)),
    )
    db.add(pairing_request)
    db.flush()
    poll_token = derive_pairing_poll_token(
        request.app.state.settings.secret_key,
        pairing_request.id,
        browser_id,
    )
    pairing_request.poll_token_hash = hash_opaque_token(poll_token)
    db.add(
        EventLog(
            event_type="network_device_pairing_requested",
            severity="info",
            title=f"Network-only pairing requested: {body.device_name}",
            message="A browser requested network-only registration and awaits administrator approval.",
        )
    )
    db.commit()
    record_audit_event(
        db,
        actor=f"browser:{body.browser_id}",
        action="network_device_pairing_requested",
        target_type="pairing_request",
        target_id=str(pairing_request.id),
        ip_address=address.compressed,
        details={
            "device_name": body.device_name,
            "category": body.category,
            "reported_os": body.os_name,
        },
    )
    return {
        "request_id": pairing_request.id,
        "poll_token": poll_token,
        "expires_at": pairing_request.expires_at.isoformat(),
        "status": "pending",
        "pairing_mode": "network_only",
    }


@router.post(
    "/api/pairing/browser-requests/{request_id}/poll",
)
def poll_browser_pairing(
    request_id: int,
    body: BrowserPairPollRequest,
    request: Request,
    db: Session = Depends(get_db_from_request),
):
    assert_pairing_network(request)
    address = client_ip(request)
    _rate_limit(f"browser-pair-poll:{address}", attempts=45, window_seconds=60)
    row = (
        db.query(PairingRequest)
        .filter(
            PairingRequest.id == request_id,
            PairingRequest.pairing_mode == "network_only",
            PairingRequest.poll_token_hash == hash_opaque_token(body.poll_token),
        )
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Pairing request not found.")
    now = datetime.now(timezone.utc)
    expiry = row.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if row.status == "pending" and expiry <= now:
        row.status = "expired"
        db.commit()

    result: Dict[str, Any] = {
        "request_id": row.id,
        "status": row.status,
        "pairing_mode": "network_only",
    }
    if row.status == "approved":
        device = db.query(Device).filter(Device.id == row.device_id).first()
        if (
            not device
            or device.pairing_mode != "network_only"
            or device.agent_revoked_at is not None
            or not device.browser_token_hash
        ):
            result["status"] = "revoked"
        else:
            raw_token = derive_browser_device_token(
                request.app.state.settings.secret_key,
                device.id,
            )
            if not hmac.compare_digest(
                device.browser_token_hash,
                hash_opaque_token(raw_token),
            ):
                result["status"] = "revoked"
            else:
                result.update(
                    {
                        "device_id": device.id,
                        "network_credential": raw_token,
                        "capabilities": {
                            "network_presence": True,
                            "hardware_inventory": False,
                            "application_activity": False,
                            "browser_activity": False,
                            "software_inventory": False,
                        },
                    }
                )
    return result


def _browser_device_auth(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db_from_request),
) -> Device:
    if not credentials or not credentials.credentials.startswith("nmd_"):
        raise HTTPException(status_code=401, detail="Network-only device credential required.")
    device = (
        db.query(Device)
        .filter(
            Device.pairing_mode == "network_only",
            Device.browser_token_hash == hash_opaque_token(credentials.credentials),
            Device.agent_revoked_at.is_(None),
        )
        .first()
    )
    if not device:
        raise HTTPException(status_code=401, detail="Device credential is invalid or revoked.")
    return device


@router.get("/api/pairing/browser-device")
def get_browser_device(
    request: Request,
    device: Device = Depends(_browser_device_auth),
):
    assert_pairing_network(request)
    return {
        "device_id": device.id,
        "name": device.custom_name or device.name,
        "category": device.custom_category or device.category,
        "os_name": device.os_name,
        "os_version": device.os_version,
        "ipv4": device.ipv4,
        "network_status": device.status,
        "pairing_mode": "network_only",
        "capabilities": {
            "network_presence": True,
            "hardware_inventory": False,
            "application_activity": False,
            "browser_activity": False,
            "software_inventory": False,
        },
    }


@router.post(
    "/api/pairing/requests",
    response_model=None,
    status_code=status.HTTP_202_ACCEPTED,
)
async def request_agent_pairing(
    body: AgentPairRequest,
    request: Request,
    db: Session = Depends(get_db_from_request),
):
    assert_pairing_network(request)
    address = request.client.host if request.client else "unknown"
    _rate_limit(f"pair-request:{address}", attempts=5, window_seconds=60)
    try:
        agent_key_bytes = decode_key(body.agent_public_key)
        if len(agent_key_bytes) != 32:
            raise ValueError("Invalid Ed25519 public key.")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid agent public key.") from exc

    expected_server_key = server_public_key(request.app.state.settings.secret_key)
    if not hmac.compare_digest(body.server_public_key, expected_server_key):
        raise HTTPException(
            status_code=400,
            detail="The QR/server fingerprint does not match this Netmon server.",
        )

    timestamp = request.headers.get("x-netmon-agent-timestamp", "")
    nonce = request.headers.get("x-netmon-agent-nonce", "")
    signature = request.headers.get("x-netmon-agent-signature", "")
    try:
        timestamp_value = int(timestamp)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Missing or invalid agent signature timestamp.") from exc
    if abs(int(time.time()) - timestamp_value) > 60:
        raise HTTPException(status_code=401, detail="Agent signature timestamp expired.")
    if not (16 <= len(nonce) <= 64) or not nonce.replace("-", "").replace("_", "").isalnum():
        raise HTTPException(status_code=401, detail="Missing or invalid agent request nonce.")
    body_bytes = await request.body()
    if not verify_agent_request(
        body.agent_public_key,
        signature,
        request.method,
        request.url.path,
        timestamp,
        nonce,
        body_bytes,
    ):
        raise HTTPException(status_code=401, detail="Agent pairing request signature is invalid.")

    now = datetime.now(timezone.utc)
    token_hash = hash_opaque_token(body.pairing_token)
    pairing = db.query(PairingToken).filter(PairingToken.token_hash == token_hash).first()
    if not pairing:
        raise HTTPException(status_code=401, detail="Invalid or already-used pairing code.")
    expiry = pairing.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry <= now:
        raise HTTPException(status_code=401, detail="Pairing code expired.")
    if pairing.created_by_user_id is None:
        raise HTTPException(status_code=401, detail="Pairing code is not linked to an account.")

    public_key = server_public_key(request.app.state.settings.secret_key)
    if pairing.used_at is not None:
        existing_request = (
            db.query(PairingRequest)
            .filter(
                PairingRequest.pairing_token_id == pairing.id,
                PairingRequest.agent_id == body.agent_id,
                PairingRequest.agent_public_key == body.agent_public_key,
            )
            .first()
        )
        if not existing_request or existing_request.status not in {"pending", "approved"}:
            raise HTTPException(status_code=401, detail="Invalid or already-used pairing code.")
        request_expiry = existing_request.expires_at
        if request_expiry.tzinfo is None:
            request_expiry = request_expiry.replace(tzinfo=timezone.utc)
        if existing_request.status == "pending" and request_expiry <= now:
            existing_request.status = "expired"
            db.commit()
            raise HTTPException(status_code=401, detail="Pairing request expired.")
        poll_token = derive_pairing_poll_token(
            request.app.state.settings.secret_key,
            existing_request.id,
            existing_request.agent_public_key,
        )
        response_data = {
            "request_id": existing_request.id,
            "poll_token": poll_token,
            "expires_at": (
                now + timedelta(minutes=5)
                if existing_request.status == "approved"
                else existing_request.expires_at
            ).isoformat(),
            "server_public_key": public_key,
            "request_nonce": nonce,
        }
        return {
            **response_data,
            "signature": sign_server_payload(
                request.app.state.settings.secret_key,
                response_data,
            ),
        }

    existing_device = db.query(Device).filter(Device.agent_id == body.agent_id).first()
    if existing_device and existing_device.agent_paired:
        raise HTTPException(status_code=409, detail="This agent is already paired.")
    pending = (
        db.query(PairingRequest)
        .filter(
            PairingRequest.agent_id == body.agent_id,
            PairingRequest.status == "pending",
            PairingRequest.expires_at > now,
        )
        .first()
    )
    if pending:
        raise HTTPException(status_code=409, detail="This agent already has a pending pairing request.")

    consumed = (
        db.query(PairingToken)
        .filter(
            PairingToken.id == pairing.id,
            PairingToken.used_at.is_(None),
            PairingToken.expires_at > now,
        )
        .update({PairingToken.used_at: now}, synchronize_session=False)
    )
    if consumed != 1:
        db.rollback()
        raise HTTPException(status_code=401, detail="Pairing code is invalid or already used.")

    request_expiry = min(expiry, now + timedelta(minutes=10))
    pairing_request = PairingRequest(
        pairing_token_id=pairing.id,
        poll_token_hash="",
        agent_id=body.agent_id,
        agent_public_key=body.agent_public_key,
        hostname=body.hostname.strip(),
        mac_address=body.mac_address,
        ipv4=body.ipv4,
        os_name=body.os_name,
        os_version=body.os_version,
        category=body.category,
        agent_version=body.agent_version,
        consent_app_tracking=body.consent_app_tracking,
        consent_web_tracking=body.consent_web_tracking,
        consent_software_inventory=body.consent_software_inventory,
        status="pending",
        expires_at=request_expiry,
    )
    db.add(pairing_request)
    db.flush()
    poll_token = derive_pairing_poll_token(
        request.app.state.settings.secret_key,
        pairing_request.id,
        pairing_request.agent_public_key,
    )
    pairing_request.poll_token_hash = hash_opaque_token(poll_token)
    db.add(
        EventLog(
            event_type="agent_pairing_requested",
            severity="info",
            title=f"Agent pairing requested: {body.hostname.strip()}",
            message="A device requested pairing and is awaiting local administrator approval.",
        )
    )
    db.commit()
    pairing_request_id = pairing_request.id
    record_audit_event(
        db,
        actor=f"agent:{body.agent_id}",
        action="agent_pairing_requested",
        target_type="pairing_request",
        target_id=str(pairing_request_id),
        ip_address=address,
        details={"hostname": body.hostname.strip(), "category": body.category},
    )
    response_data = {
        "request_id": pairing_request_id,
        "poll_token": poll_token,
        "expires_at": request_expiry.isoformat(),
        "server_public_key": public_key,
        "request_nonce": nonce,
    }
    signed_data = {
        **response_data,
        "signature": sign_server_payload(
            request.app.state.settings.secret_key,
            response_data,
        ),
    }
    return signed_data


@router.post(
    "/api/pairing/requests/{request_id}/poll",
    response_model=None,
)
def poll_agent_pairing(
    request_id: int,
    body: AgentPairPollRequest,
    request: Request,
    db: Session = Depends(get_db_from_request),
):
    assert_pairing_network(request)
    address = request.client.host if request.client else "unknown"
    _rate_limit(f"pair-poll:{address}", attempts=30, window_seconds=60)
    row = (
        db.query(PairingRequest)
        .filter(
            PairingRequest.id == request_id,
            PairingRequest.poll_token_hash == hash_opaque_token(body.poll_token),
        )
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Pairing request not found.")
    now = datetime.now(timezone.utc)
    expiry = row.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if row.status == "pending" and expiry <= now:
        row.status = "expired"
        db.commit()
    public_key = server_public_key(request.app.state.settings.secret_key)
    response_data: Dict[str, Any] = {
        "request_id": row.id,
        "status": row.status,
        "expires_at": row.expires_at.isoformat(),
        "server_public_key": public_key,
        "request_nonce": body.request_nonce,
    }
    if row.status == "approved":
        device = db.query(Device).filter(Device.id == row.device_id).first()
        response_data.update(
            {
                "device_id": row.device_id,
                "agent_id": row.agent_id,
                "agent_public_key": row.agent_public_key,
                "allow_app_tracking": bool(device and device.monitoring_app_enabled),
                "allow_web_tracking": bool(device and device.monitoring_web_enabled),
                "allow_software_inventory": bool(device and device.software_inventory_enabled),
            }
        )
    signed_data = {
        **response_data,
        "signature": sign_server_payload(
            request.app.state.settings.secret_key,
            response_data,
        ),
    }
    return signed_data
