"""Authorized endpoint agent pairing, configuration, and telemetry ingestion routes."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from backend.discovery.mac_vendor import normalize_mac
from backend.models.orm import Device, EventLog, PairingToken
from backend.models.schemas import AgentPairRequest, AgentPairResponse, AgentTelemetryPayload
from backend.security.auth import (
    authenticate_agent,
    generate_opaque_token,
    get_db_from_request,
    hash_opaque_token,
    record_audit_event,
)
from backend.services.agent_ingest import ingest_agent_telemetry

router = APIRouter(prefix="/api/agents", tags=["agents"])


@router.post("/pair", response_model=AgentPairResponse)
def pair_agent(
    body: AgentPairRequest,
    request: Request,
    db: Session = Depends(get_db_from_request),
):
    token_hash = hash_opaque_token(body.pairing_token.strip())
    pairing = (
        db.query(PairingToken)
        .filter(PairingToken.token_hash == token_hash, PairingToken.used_at.is_(None))
        .first()
    )
    if not pairing:
        raise HTTPException(status_code=401, detail="Invalid or already-used pairing token")

    now = datetime.now(timezone.utc)
    exp = pairing.expires_at if pairing.expires_at.tzinfo else pairing.expires_at.replace(tzinfo=timezone.utc)
    if exp < now:
        raise HTTPException(status_code=401, detail="Pairing token expired")

    norm_mac = normalize_mac(body.mac_address)
    device = db.query(Device).filter(Device.agent_id == body.agent_id).first()
    if device is None and norm_mac:
        device = db.query(Device).filter(Device.mac_address == norm_mac).first()
    if device is None and body.ipv4:
        device = db.query(Device).filter(Device.ipv4 == body.ipv4).first()
    if pairing.created_by_user_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Pairing token is not linked to an account",
        )
    if device and (
        device.owner_user_id not in (None, pairing.created_by_user_id)
        or (device.agent_paired and device.owner_user_id != pairing.created_by_user_id)
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Device is already paired to another account",
        )

    agent_token = generate_opaque_token("nma")
    if device is None:
        logical_key = f"agent:{body.agent_id}"
        device = Device(
            logical_key=logical_key,
            name=pairing.device_label or body.hostname,
            hostname=body.hostname,
            ipv4=body.ipv4,
            mac_address=norm_mac,
            category=body.category,
            os_name=body.os_name,
            os_version=body.os_version,
            os_confidence=1.0 if body.os_name else 0.0,
            discovery_method="agent_paired",
            identification_confidence=0.99,
            data_source="agent_reported",
            status="online",
            is_new=False,
        )
        db.add(device)
        db.flush()

    device.agent_paired = True
    device.owner_user_id = pairing.created_by_user_id
    device.agent_id = body.agent_id
    device.agent_token_hash = hash_opaque_token(agent_token)
    device.agent_version = body.agent_version
    device.agent_last_sync = now
    device.agent_paused = False
    device.monitoring_app_enabled = body.consent_app_tracking
    device.monitoring_web_enabled = body.consent_web_tracking
    device.software_inventory_enabled = body.consent_software_inventory
    device.data_source = "agent_reported"
    device.identification_confidence = 0.99
    if body.hostname:
        device.hostname = body.hostname
    if body.os_name:
        device.os_name = body.os_name
        device.os_version = body.os_version
        device.os_confidence = 1.0

    pairing.used_at = now
    pairing.used_by_device_id = device.id

    db.add(
        EventLog(
            event_type="agent_paired",
            severity="info",
            device_id=device.id,
            title=f"Authorized agent paired: {device.custom_name or device.name}",
            message=f"Agent {body.agent_id} ({body.os_name or 'OS'}) paired with explicit consent settings.",
        )
    )
    db.commit()
    record_audit_event(
        db,
        actor=f"agent:{body.agent_id}",
        action="agent_paired",
        target_type="device",
        target_id=str(device.id),
        ip_address=request.client.host if request.client else "",
    )

    return AgentPairResponse(
        device_id=device.id,
        agent_id=body.agent_id,
        agent_token=agent_token,
        monitoring_app_enabled=device.monitoring_app_enabled,
        monitoring_web_enabled=device.monitoring_web_enabled,
        software_inventory_enabled=device.software_inventory_enabled,
    )


@router.post("/{agent_id}/telemetry")
def post_agent_telemetry(
    agent_id: str,
    payload: AgentTelemetryPayload,
    request: Request,
    device: Device = Depends(authenticate_agent),
    db: Session = Depends(get_db_from_request),
):
    res = ingest_agent_telemetry(db, device, payload)
    request.app.state.ws_hub.emit_threadsafe(
        "agent_telemetry",
        {
            "device_id": device.id,
            "agent_id": agent_id,
            "synced_at": res["synced_at"],
            "_owner_user_id": device.owner_user_id,
        },
    )
    return res


@router.get("/{agent_id}/config")
def get_agent_config(
    agent_id: str,
    device: Device = Depends(authenticate_agent),
):
    return {
        "device_id": device.id,
        "agent_id": agent_id,
        "agent_paused": device.agent_paused,
        "monitoring_app_enabled": device.monitoring_app_enabled,
        "monitoring_web_enabled": device.monitoring_web_enabled,
        "software_inventory_enabled": device.software_inventory_enabled,
    }
