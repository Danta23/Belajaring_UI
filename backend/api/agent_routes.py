"""Authorized endpoint agent pairing, configuration, and telemetry ingestion routes."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from backend.models.orm import Device, PairingToken
from backend.models.schemas import AgentTelemetryPayload
from backend.security.auth import (
    authenticate_agent,
    get_db_from_request,
    hash_opaque_token,
)
from backend.security.pairing_crypto import sign_server_payload
from backend.services.agent_ingest import ingest_agent_telemetry

router = APIRouter(prefix="/api/agents", tags=["agents"])


@router.post("/pair", include_in_schema=False)
def pair_agent(
    body: dict,
    db: Session = Depends(get_db_from_request),
):
    raw_token = body.get("pairing_token", "")
    if not isinstance(raw_token, str) or not raw_token:
        raise HTTPException(status_code=401, detail="Invalid or expired pairing code.")
    pairing = db.query(PairingToken).filter(
        PairingToken.token_hash == hash_opaque_token(raw_token),
        PairingToken.used_at.is_(None),
    ).first()
    if not pairing:
        raise HTTPException(status_code=401, detail="Invalid or expired pairing code.")
    expiry = pairing.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry <= datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Pairing code expired.")
    raise HTTPException(
        status_code=status.HTTP_410_GONE,
        detail="Immediate pairing is disabled. Use the approved pairing request flow.",
    )


@router.post("/{agent_id}/telemetry")
def post_agent_telemetry(
    agent_id: str,
    payload: AgentTelemetryPayload,
    request: Request,
    device: Device = Depends(authenticate_agent),
    db: Session = Depends(get_db_from_request),
):
    db.refresh(device)
    if not device.agent_paired or device.agent_public_key is None:
        raise HTTPException(status_code=401, detail="Agent pairing has been revoked.")
    if device.agent_paused:
        raise HTTPException(status_code=403, detail="This agent is paused by an administrator.")
    res = ingest_agent_telemetry(db, device, payload)
    request.app.state.ws_hub.emit_threadsafe(
        "agent_telemetry",
        {
            "device_id": device.id,
            "device_name": device.custom_name or device.name,
            "agent_id": agent_id,
            "synced_at": res["synced_at"],
            "active_application": (
                payload.active_application.model_dump(mode="json")
                if (
                    device.monitoring_app_enabled
                    and not payload.agent_paused
                    and not device.agent_paused
                    and payload.active_application
                )
                else None
            ),
            "active_websites": (
                [
                    website.model_dump(mode="json")
                    for website in payload.active_websites
                ]
                if (
                    device.monitoring_web_enabled
                    and not payload.agent_paused
                    and not device.agent_paused
                )
                else []
            ),
            "_owner_user_id": device.owner_user_id,
        },
    )
    response_payload = {
        "payload": res,
        "request_nonce": request.state.agent_nonce,
    }
    return {
        **response_payload,
        "signature": sign_server_payload(
            request.app.state.settings.secret_key,
            response_payload,
        ),
    }


@router.get("/{agent_id}/config")
def get_agent_config(
    agent_id: str,
    request: Request,
    device: Device = Depends(authenticate_agent),
    db: Session = Depends(get_db_from_request),
):
    db.refresh(device)
    if not device.agent_paired or device.agent_public_key is None:
        raise HTTPException(status_code=401, detail="Agent pairing has been revoked.")
    response_payload = {
        "payload": {
            "device_id": device.id,
            "agent_id": agent_id,
            "agent_paused": device.agent_paused,
            "monitoring_app_enabled": device.monitoring_app_enabled,
            "monitoring_web_enabled": device.monitoring_web_enabled,
            "software_inventory_enabled": device.software_inventory_enabled,
        },
        "request_nonce": request.state.agent_nonce,
    }
    return {
        **response_payload,
        "signature": sign_server_payload(
            request.app.state.settings.secret_key,
            response_payload,
        ),
    }
