from __future__ import annotations

import base64
import json
import secrets
import time

import pytest

from backend.main import _validate_listener_host
from backend.models.orm import Device, PairingPortalGrant, PairingRequest, PairingToken, User
from backend.security.auth import hash_opaque_token
from backend.security.pairing_crypto import (
    generate_agent_keypair,
    server_public_key,
    sign_agent_request,
    verify_server_payload,
)


def _signed_pair_request(payload, private_key):
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    timestamp = str(int(time.time()))
    nonce = secrets.token_urlsafe(24)
    signature = sign_agent_request(
        private_key,
        "POST",
        "/api/pairing/requests",
        timestamp,
        nonce,
        body,
    )
    return body, {
        "Content-Type": "application/json",
        "X-Netmon-Agent-Timestamp": timestamp,
        "X-Netmon-Agent-Nonce": nonce,
        "X-Netmon-Agent-Signature": signature,
    }


def test_portal_grant_is_one_time_and_pairing_session_is_scoped(
    temp_backend,
    auth_headers,
):
    app, client, _settings = temp_backend
    portal_page = client.get("/")
    assert portal_page.status_code == 200
    assert "Device Pairing" in portal_page.text
    assert portal_page.headers["cache-control"] == "no-store"
    assert client.post(
        "/api/pairing/codes",
        headers=auth_headers,
        json={"device_label": "Direct token", "ttl_minutes": 5},
    ).status_code == 401
    grant_response = client.post("/api/pairing/portal-grants", headers=auth_headers)
    assert grant_response.status_code == 201
    grant = grant_response.json()["grant"]
    with app.state.db_manager.SessionLocal() as db:
        stored = db.query(PairingPortalGrant).one()
        assert stored.token_hash == hash_opaque_token(grant)
        assert stored.token_hash != grant

    exchange = client.post("/api/pairing/portal-session", json={"grant": grant})
    assert exchange.status_code == 201
    session_token = exchange.json()["session_token"]
    portal_headers = {"Authorization": f"Bearer {session_token}"}
    assert client.post("/api/pairing/portal-session", json={"grant": grant}).status_code == 401
    assert client.post("/api/pairing/portal-grants", headers=portal_headers).status_code == 403
    assert client.get("/api/pairing/settings", headers=portal_headers).status_code == 200
    assert client.post(
        "/api/pairing/codes",
        headers=portal_headers,
        json={"device_label": "Allowed Device", "ttl_minutes": 1},
    ).status_code == 201
    assert client.post(
        "/api/pairing/portal-session/logout",
        headers=portal_headers,
        json={},
    ).status_code == 200
    assert client.get("/api/pairing/settings", headers=portal_headers).status_code == 401


def test_native_listener_rejects_wildcard_and_public_addresses(monkeypatch):
    monkeypatch.delenv("NETMON_CONTAINER_MODE", raising=False)
    _validate_listener_host("127.0.0.1")
    _validate_listener_host("192.168.1.20")
    with pytest.raises(ValueError, match="specific private LAN"):
        _validate_listener_host("0.0.0.0")
    with pytest.raises(ValueError, match="specific private LAN"):
        _validate_listener_host("8.8.8.8")


def test_pairing_public_url_uses_server_port_when_omitted(temp_backend, auth_headers):
    _app, client, settings = temp_backend
    settings.pairing_public_url = "http://192.168.1.10"
    grant = client.post("/api/pairing/portal-grants", headers=auth_headers).json()["grant"]
    session_token = client.post(
        "/api/pairing/portal-session",
        json={"grant": grant},
    ).json()["session_token"]
    headers = {"Authorization": f"Bearer {session_token}"}

    response = client.post(
        "/api/pairing/codes",
        headers=headers,
        json={"device_label": "Phone", "ttl_minutes": 5},
    )
    assert response.status_code == 201
    assert response.json()["server_url"] == "http://192.168.1.10:8745"
    assert response.json()["browser_join_url"].startswith(
        "http://192.168.1.10:8745/join#code="
    )


def test_device_pairing_requires_approval_and_uses_signed_device_identity(
    temp_backend,
    auth_headers,
):
    app, client, _settings = temp_backend
    grant = client.post("/api/pairing/portal-grants", headers=auth_headers).json()["grant"]
    session_token = client.post(
        "/api/pairing/portal-session",
        json={"grant": grant},
    ).json()["session_token"]
    portal_headers = {"Authorization": f"Bearer {session_token}"}

    code_response = client.post(
        "/api/pairing/codes",
        headers=portal_headers,
        json={
            "device_label": "Test Endpoint",
            "ttl_minutes": 5,
        },
    )
    assert code_response.status_code == 201
    code_data = code_response.json()
    qr_bytes = base64.b64decode(code_data["qr_png_data_uri"].split(",", 1)[1])
    assert qr_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    private_key, public_key = generate_agent_keypair()
    server_key = code_data["server_public_key"]
    payload = {
        "pairing_token": code_data["pairing_token"],
        "agent_id": "test-agent-01",
        "agent_public_key": public_key,
        "server_public_key": server_key,
        "hostname": "test-host",
        "mac_address": "AA:BB:CC:DD:EE:01",
        "ipv4": "192.168.1.40",
        "os_name": "Test OS",
        "os_version": "1.0",
        "category": "desktop",
        "agent_version": "1.0.0",
        "consent_app_tracking": True,
        "consent_web_tracking": False,
        "consent_software_inventory": False,
    }
    request_body, request_headers = _signed_pair_request(payload, private_key)
    tampered_payload = dict(payload)
    tampered_payload["hostname"] = "modified-hostname"
    tampered_body = json.dumps(
        tampered_payload, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    tampered = client.post(
        "/api/pairing/requests",
        content=tampered_body,
        headers=request_headers,
    )
    assert tampered.status_code == 401
    submitted = client.post(
        "/api/pairing/requests",
        content=request_body,
        headers=request_headers,
    )
    assert submitted.status_code == 202
    submitted_data = submitted.json()
    signature = submitted_data.pop("signature")
    assert verify_server_payload(server_key, submitted_data, signature)

    with app.state.db_manager.SessionLocal() as db:
        assert db.query(Device).filter(Device.agent_id == "test-agent-01").count() == 0
        pairing = db.query(PairingToken).one()
        assert pairing.used_at is not None
        assert db.query(PairingRequest).one().status == "pending"

    # A retry after a lost HTTP response recovers the same pending request.
    retry_body, retry_headers = _signed_pair_request(payload, private_key)
    retried = client.post(
        "/api/pairing/requests",
        content=retry_body,
        headers=retry_headers,
    )
    assert retried.status_code == 202
    assert retried.json()["request_id"] == submitted_data["request_id"]
    assert retried.json()["poll_token"] == submitted_data["poll_token"]

    request_id = submitted_data["request_id"]
    overconsent = client.post(
        f"/api/pairing/requests/{request_id}/approve",
        headers=portal_headers,
        json={
            "allow_app_tracking": True,
            "allow_web_tracking": True,
            "allow_software_inventory": False,
        },
    )
    assert overconsent.status_code == 400
    approved = client.post(
        f"/api/pairing/requests/{request_id}/approve",
        headers=portal_headers,
        json={
            "allow_app_tracking": True,
            "allow_web_tracking": False,
            "allow_software_inventory": False,
        },
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"

    polled = client.post(
        f"/api/pairing/requests/{request_id}/poll",
        json={
            "poll_token": submitted_data["poll_token"],
            "request_nonce": secrets.token_urlsafe(24),
        },
    )
    assert polled.status_code == 200
    status_data = polled.json()
    status_signature = status_data.pop("signature")
    assert verify_server_payload(server_key, status_data, status_signature)
    assert status_data["status"] == "approved"
    assert status_data["agent_public_key"] == public_key
    assert status_data["allow_app_tracking"] is True
    assert status_data["allow_web_tracking"] is False
    denied_permission = client.patch(
        f"/api/pairing/devices/{status_data['device_id']}",
        headers=portal_headers,
        json={"monitoring_web_enabled": True},
    )
    assert denied_permission.status_code == 400
    revoked = client.post(
        f"/api/pairing/devices/{status_data['device_id']}/revoke",
        headers=portal_headers,
    )
    assert revoked.status_code == 200
    with app.state.db_manager.SessionLocal() as db:
        device = db.query(Device).filter(Device.id == status_data["device_id"]).one()
        assert not device.agent_paired
        assert device.agent_public_key is None


def test_signed_agent_requests_reject_replayed_nonces_and_revoked_devices(
    temp_backend,
    auth_headers,
):
    app, client, _settings = temp_backend
    private_key, public_key = generate_agent_keypair()
    with app.state.db_manager.SessionLocal() as db:
        owner = db.query(User).filter(User.username == "admin").one()
        device = Device(
            logical_key="agent:signed-test-agent",
            name="Signed Test Agent",
            agent_id="signed-test-agent",
            agent_paired=True,
            agent_public_key=public_key,
            owner_user_id=owner.id,
        )
        db.add(device)
        db.commit()
        device_id = device.id

    path = "/api/agents/signed-test-agent/config"
    timestamp = str(int(time.time()))
    nonce = secrets.token_urlsafe(24)
    signature = sign_agent_request(private_key, "GET", path, timestamp, nonce, b"")
    headers = {
        "X-Netmon-Agent-Timestamp": timestamp,
        "X-Netmon-Agent-Nonce": nonce,
        "X-Netmon-Agent-Signature": signature,
    }
    response = client.get(path, headers=headers)
    assert response.status_code == 200
    signed_response = response.json()
    response_signature = signed_response.pop("signature")
    assert verify_server_payload(
        server_public_key(app.state.settings.secret_key),
        signed_response,
        response_signature,
    )
    assert signed_response["request_nonce"] == nonce
    assert client.get(path, headers=headers).status_code == 401

    with app.state.db_manager.SessionLocal() as db:
        device = db.query(Device).filter(Device.id == device_id).one()
        device.agent_paired = False
        db.commit()
    new_nonce = secrets.token_urlsafe(24)
    headers["X-Netmon-Agent-Nonce"] = new_nonce
    headers["X-Netmon-Agent-Signature"] = sign_agent_request(
        private_key, "GET", path, timestamp, new_nonce, b""
    )
    assert client.get(path, headers=headers).status_code == 401


def test_browser_pairing_registers_network_only_device_and_revokes_credential(
    temp_backend,
    auth_headers,
):
    app, client, _settings = temp_backend
    grant = client.post("/api/pairing/portal-grants", headers=auth_headers).json()["grant"]
    session_token = client.post(
        "/api/pairing/portal-session",
        json={"grant": grant},
    ).json()["session_token"]
    portal_headers = {"Authorization": f"Bearer {session_token}"}
    code = client.post(
        "/api/pairing/codes",
        headers=portal_headers,
        json={"device_label": "Browser test", "ttl_minutes": 5},
    ).json()
    assert code["browser_join_url"].startswith(code["server_url"] + "/join#code=")
    assert base64.b64decode(
        code["browser_qr_png_data_uri"].split(",", 1)[1]
    ).startswith(b"\x89PNG\r\n\x1a\n")

    join_page = client.get("/join")
    assert join_page.status_code == 200
    assert "autocomplete=\"one-time-code\"" in join_page.text
    assert "Request administrator approval" in join_page.text
    assert "getUserMedia" not in join_page.text

    request_response = client.post(
        "/api/pairing/browser-requests",
        json={
            "pairing_code": code["pairing_token"],
            "browser_id": "browser-test-device-01",
            "device_name": "Test iPad",
            "category": "tablet",
            "os_name": "iPad / iOS",
        },
    )
    assert request_response.status_code == 202
    pairing = request_response.json()
    assert pairing["pairing_mode"] == "network_only"
    retried = client.post(
        "/api/pairing/browser-requests",
        json={
            "pairing_code": code["pairing_token"],
            "browser_id": "browser-test-device-01",
            "device_name": "Test iPad",
            "category": "tablet",
            "os_name": "iPad / iOS",
        },
    )
    assert retried.status_code == 202
    assert retried.json()["request_id"] == pairing["request_id"]
    assert retried.json()["poll_token"] == pairing["poll_token"]
    with app.state.db_manager.SessionLocal() as db:
        assert db.query(Device).filter(Device.pairing_mode == "network_only").count() == 0
        pending = db.query(PairingRequest).one()
        assert pending.status == "pending"
        assert pending.agent_public_key == ""
        assert not pending.consent_app_tracking
        assert not pending.consent_web_tracking
        discovered = Device(
            logical_key="ip:127.0.0.1",
            name="Android",
            ipv4=pending.ipv4,
            mac_address="42:11:22:33:44:55",
            manufacturer="Private / Randomized MAC",
        )
        db.add(discovered)
        db.commit()
        discovered_id = discovered.id

    approved = client.post(
        f"/api/pairing/requests/{pairing['request_id']}/approve",
        headers=portal_headers,
        json={},
    )
    assert approved.status_code == 200
    assert approved.json()["pairing_mode"] == "network_only"

    poll_response = client.post(
        f"/api/pairing/browser-requests/{pairing['request_id']}/poll",
        json={"poll_token": pairing["poll_token"]},
    )
    assert poll_response.status_code == 200
    result = poll_response.json()
    assert result["status"] == "approved"
    assert result["device_id"] == discovered_id
    assert result["network_credential"].startswith("nmd_")
    assert result["capabilities"] == {
        "network_presence": True,
        "hardware_inventory": False,
        "application_activity": False,
        "browser_activity": False,
        "software_inventory": False,
    }
    with app.state.db_manager.SessionLocal() as db:
        registered_device = db.query(Device).filter(Device.id == result["device_id"]).one()
        assert registered_device.browser_token_hash == hash_opaque_token(
            result["network_credential"]
        )
        assert registered_device.browser_token_hash != result["network_credential"]
        assert registered_device.status == "online"
        assert registered_device.last_seen is not None
        assert registered_device.mac_address == "42:11:22:33:44:55"
        assert registered_device.manufacturer == "Private / Randomized MAC"

    browser_headers = {"Authorization": f"Bearer {result['network_credential']}"}
    device_info = client.get("/api/pairing/browser-device", headers=browser_headers)
    assert device_info.status_code == 200
    assert device_info.json()["name"] == "Test iPad"
    assert device_info.json()["pairing_mode"] == "network_only"
    listed = client.get("/api/pairing/devices", headers=portal_headers).json()
    registered = next(item for item in listed if item["id"] == result["device_id"])
    assert registered["status"] == "network-only"
    assert registered["capabilities"]["hardware_inventory"] is False

    assert client.patch(
        f"/api/pairing/devices/{result['device_id']}",
        headers=portal_headers,
        json={"agent_paused": True},
    ).status_code == 400
    revoked = client.post(
        f"/api/pairing/devices/{result['device_id']}/revoke",
        headers=portal_headers,
    )
    assert revoked.status_code == 200
    assert client.get("/api/pairing/browser-device", headers=browser_headers).status_code == 401
    with app.state.db_manager.SessionLocal() as db:
        registered_device = db.query(Device).filter(Device.id == result["device_id"]).one()
        assert registered_device.browser_token_hash is None
    assert client.post(
        f"/api/pairing/browser-requests/{pairing['request_id']}/poll",
        json={"poll_token": pairing["poll_token"]},
    ).json()["status"] == "revoked"
