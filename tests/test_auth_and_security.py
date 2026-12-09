"""Tests for authentication, RBAC, API tokens, pairing tokens, and audit logging."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import pytest

from backend.config import BackendSettings, _parse_github_admin_ids
from backend.models.orm import (
    ApplicationSession,
    AuditLog,
    Device,
    DnsStat,
    EventLog,
    GitHubOAuthFlow,
    PairingToken,
    TrafficFlow,
    User,
    WebsiteVisit,
)
from backend.security.auth import hash_opaque_token, hash_password, verify_password
from backend.main import create_app
from backend.websocket.hub import WebSocketHub


def test_scrypt_password_hashing_and_verification():
    hashed = hash_password("MySecureLANPass#2026")
    assert hashed.startswith("scrypt$16384$8$1$")
    assert verify_password("MySecureLANPass#2026", hashed) is True
    assert verify_password("wrong-password", hashed) is False


def test_github_admin_ids_require_positive_numeric_ids():
    assert _parse_github_admin_ids(" 12345,67890,12345 ") == ["12345", "67890"]
    assert _parse_github_admin_ids("") == []
    with pytest.raises(ValueError, match="positive numeric GitHub IDs"):
        _parse_github_admin_ids("admin")


def test_github_admin_allowlist_is_applied_when_backend_restarts(tmp_path):
    settings = BackendSettings(
        data_dir=tmp_path,
        database_url=f"sqlite:///{tmp_path / 'netmon_test.db'}",
        secret_key="test-secret-key-at-least-32-bytes-long-0123456789",
        admin_username="admin",
        admin_password="StrongAdminPassword!123",
        github_admin_ids=[],
        enable_background_workers=False,
        mqtt_enabled=False,
    )
    first_app = create_app(settings)
    with first_app.state.db_manager.SessionLocal() as db:
        db.add(
            User(
                username="github-member",
                password_hash="disabled",
                auth_provider="github",
                provider_subject="12345",
                role="user",
            )
        )
        db.commit()
    first_app.state.db_manager.dispose()

    settings.github_admin_ids = ["12345"]
    restarted_app = create_app(settings)
    with restarted_app.state.db_manager.SessionLocal() as db:
        user = db.query(User).filter(User.provider_subject == "12345").one()
        assert user.role == "admin"
        assert (
            db.query(AuditLog)
            .filter(AuditLog.action == "github_role_changed")
            .count()
            == 1
        )
    restarted_app.state.db_manager.dispose()


def test_login_logout_and_session_revocation(temp_backend):
    _app, client, cfg = temp_backend

    bad = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    assert bad.status_code == 401

    login = client.post(
        "/api/auth/login",
        json={"username": cfg.admin_username, "password": cfg.admin_password},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    hdrs = {"Authorization": f"Bearer {token}"}

    me = client.get("/api/auth/me", headers=hdrs)
    assert me.status_code == 200
    assert me.json()["username"] == "admin"

    out = client.post("/api/auth/logout", headers=hdrs)
    assert out.status_code == 200

    # Revoked session must be rejected
    after = client.get("/api/auth/me", headers=hdrs)
    assert after.status_code == 401


def test_api_token_scope_and_revocation(temp_backend, auth_headers):
    _app, client, _cfg = temp_backend

    created = client.post(
        "/api/auth/tokens",
        headers=auth_headers,
        json={"name": "ro-observer", "scope": "read_only"},
    )
    assert created.status_code == 200
    tok_data = created.json()
    ro_hdrs = {"Authorization": f"Bearer {tok_data['token']}"}

    # Read endpoint succeeds
    assert client.get("/api/devices", headers=ro_hdrs).status_code == 200
    # Write endpoint denied for read_only token
    denied = client.post(
        "/api/devices",
        headers=ro_hdrs,
        json={"name": "Blocked Device"},
    )
    assert denied.status_code == 403

    # Revoke token
    rev = client.delete(f"/api/auth/tokens/{tok_data['id']}", headers=auth_headers)
    assert rev.status_code == 200
    assert client.get("/api/devices", headers=ro_hdrs).status_code == 401


def test_change_password_and_audit_logs(temp_backend, auth_headers):
    _app, client, cfg = temp_backend
    res = client.post(
        "/api/auth/change-password",
        headers=auth_headers,
        json={"current_password": cfg.admin_password, "new_password": "NewStrongPassword!999"},
    )
    assert res.status_code == 200

    login2 = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "NewStrongPassword!999"},
    )
    assert login2.status_code == 200

    audits = client.get("/api/audit-logs", headers=auth_headers)
    assert audits.status_code == 200
    actions = {item["action"] for item in audits.json()["items"]}
    assert "password_changed" in actions
    assert "login_succeeded" in actions


def test_expired_pairing_token_rejected(temp_backend):
    app, client, _cfg = temp_backend
    raw = "nmp_expired_test_token_123456"
    with app.state.db_manager.SessionLocal() as db:
        db.add(
            PairingToken(
                token_hash=hash_opaque_token(raw),
                device_label="Expired",
                expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
            )
        )
        db.commit()

    resp = client.post(
        "/api/agents/pair",
        json={"pairing_token": raw, "agent_id": "test-host-1", "hostname": "host1"},
    )
    assert resp.status_code == 401


def _register_verified_user(client, app, username, email):
    with app.state.db_manager.SessionLocal() as db:
        db.add(
            User(
                username=username,
                email=email,
                email_verified=True,
                password_hash=hash_password("ValidPassword123!"),
                auth_provider="local",
                role="user",
                is_active=True,
            )
        )
        db.commit()
    login = client.post(
        "/api/auth/login",
        json={"username": username, "password": "ValidPassword123!"},
    )
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_email_registration_is_replaced_by_github(temp_backend):
    _app, client, _cfg = temp_backend
    response = client.post(
        "/api/auth/register",
        json={
            "username": "pending-user",
            "email": "pending@example.test",
            "password": "ValidPassword123!",
        },
    )
    assert response.status_code == 410
    assert "Continue with GitHub" in response.json()["detail"]


def test_github_oauth_requires_server_configuration(temp_backend):
    _app, client, _cfg = temp_backend
    response = client.post("/api/auth/github/start")
    assert response.status_code == 503


def test_github_oauth_sign_in_creates_and_reuses_account(temp_backend, monkeypatch):
    app, client, _cfg = temp_backend
    app.state.settings.github_oauth_client_id = "test-client-id"
    app.state.settings.github_oauth_client_secret = "test-client-secret"

    class FakeResponse:
        def __init__(self, payload):
            self.payload = payload

        def raise_for_status(self):
            return None

        def json(self):
            return self.payload

    class FakeGitHubClient:
        def __init__(self, timeout):
            assert timeout == 10.0

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def post(self, url, data, headers):
            assert url == "https://github.com/login/oauth/access_token"
            assert data["client_secret"] == "test-client-secret"
            assert headers["Accept"] == "application/json"
            return FakeResponse({"access_token": "temporary-github-token"})

        def get(self, url, headers):
            assert url == "https://api.github.com/user"
            assert headers["Authorization"] == "Bearer temporary-github-token"
            return FakeResponse({"id": 12345, "login": "NetmonMember"})

    monkeypatch.setattr(
        "backend.api.auth_routes.httpx.Client",
        FakeGitHubClient,
    )
    started = client.post("/api/auth/github/start")
    assert started.status_code == 200
    flow_data = started.json()
    query = parse_qs(urlsplit(flow_data["authorization_url"]).query)
    assert query["client_id"] == ["test-client-id"]
    assert query["scope"] == ["read:user"]
    state = query["state"][0]

    with app.state.db_manager.SessionLocal() as db:
        flow = db.query(GitHubOAuthFlow).one()
        assert flow.state_hash != state
        assert flow.poll_token_hash != flow_data["poll_token"]

    callback = client.get(
        "/api/auth/github/callback",
        params={"code": "one-time-code", "state": state},
    )
    assert callback.status_code == 200
    assert "sign-in complete" in callback.text

    completed = client.post(
        "/api/auth/github/poll",
        json={"poll_token": flow_data["poll_token"]},
    )
    assert completed.status_code == 200
    assert completed.json()["status"] == "complete"
    assert completed.json()["username"] == "github-netmonmember"
    headers = {"Authorization": f"Bearer {completed.json()['access_token']}"}
    profile = client.get("/api/auth/me", headers=headers)
    assert profile.status_code == 200
    assert profile.json()["auth_provider"] == "github"
    assert profile.json()["role"] == "user"

    scope_update = {
        "traffic_enabled": False,
        "interface_name": "",
        "capture_filter": "",
        "authorized_subnets": [],
    }
    assert client.put(
        "/api/traffic/scope",
        headers=headers,
        json=scope_update,
    ).status_code == 403

    assert client.post(
        "/api/auth/github/poll",
        json={"poll_token": flow_data["poll_token"]},
    ).status_code == 401
    assert client.post(
        "/api/auth/login",
        json={"username": "github-netmonmember", "password": "not-a-password"},
    ).status_code == 401

    app.state.settings.github_admin_ids = ["12345"]
    second_flow = client.post("/api/auth/github/start").json()
    second_state = parse_qs(urlsplit(second_flow["authorization_url"]).query)["state"][0]
    assert client.get(
        "/api/auth/github/callback",
        params={"code": "second-one-time-code", "state": second_state},
    ).status_code == 200
    second_login = client.post(
        "/api/auth/github/poll",
        json={"poll_token": second_flow["poll_token"]},
    )
    assert second_login.status_code == 200
    assert second_login.json()["username"] == "github-netmonmember"
    second_headers = {
        "Authorization": f"Bearer {second_login.json()['access_token']}"
    }
    promoted_profile = client.get("/api/auth/me", headers=second_headers)
    assert promoted_profile.status_code == 200
    assert promoted_profile.json()["role"] == "admin"
    assert client.put(
        "/api/traffic/scope",
        headers=second_headers,
        json=scope_update,
    ).status_code == 200
    with app.state.db_manager.SessionLocal() as db:
        assert db.query(User).filter(User.auth_provider == "github").count() == 1
        assert (
            db.query(User)
            .filter(User.auth_provider == "github")
            .one()
            .role
            == "admin"
        )


def test_member_device_and_activity_data_is_private(temp_backend):
    app, client, _cfg = temp_backend
    owner_headers = _register_verified_user(
        client, app, "owner-one", "owner1@example.test"
    )
    other_headers = _register_verified_user(
        client, app, "owner-two", "owner2@example.test"
    )

    with app.state.db_manager.SessionLocal() as db:
        owner_one = db.query(User).filter(User.username == "owner-one").one()
        owner_two = db.query(User).filter(User.username == "owner-two").one()
        own_device = Device(
            logical_key="test:owner-one",
            name="Owner One Laptop",
            mac_address="AA:BB:CC:DD:EE:01",
            agent_paired=True,
            agent_id="test-owner-one",
            owner_user_id=owner_one.id,
        )
        other_device = Device(
            logical_key="test:owner-two",
            name="Owner Two Laptop",
            mac_address="AA:BB:CC:DD:EE:02",
            agent_paired=True,
            agent_id="test-owner-two",
            owner_user_id=owner_two.id,
        )
        network_device = Device(
            logical_key="test:unpaired-network-device",
            name="Unpaired Network Device",
        )
        db.add_all([own_device, other_device, network_device])
        db.flush()
        now = datetime.now(timezone.utc)
        db.add_all(
            [
                ApplicationSession(
                    device_id=own_device.id,
                    app_name="Private Own App",
                    start_time=now,
                    end_time=now,
                ),
                ApplicationSession(
                    device_id=other_device.id,
                    app_name="Private Other App",
                    start_time=now,
                    end_time=now,
                ),
                WebsiteVisit(
                    device_id=own_device.id,
                    domain="own.example.test",
                    start_time=now,
                    end_time=now,
                ),
                WebsiteVisit(
                    device_id=other_device.id,
                    domain="other.example.test",
                    start_time=now,
                    end_time=now,
                ),
                DnsStat(
                    device_id=own_device.id,
                    src_ip="192.168.1.20",
                    domain="own.example.test",
                    timestamp=now,
                ),
                DnsStat(
                    device_id=other_device.id,
                    src_ip="192.168.1.21",
                    domain="other.example.test",
                    timestamp=now,
                ),
                EventLog(
                    device_id=own_device.id,
                    event_type="test",
                    title="Own event",
                    message="Private own event",
                ),
                EventLog(
                    device_id=other_device.id,
                    event_type="test",
                    title="Other event",
                    message="Private other event",
                ),
                TrafficFlow(
                    src_ip="192.168.1.20",
                    dst_ip="8.8.8.8",
                    src_device_id=own_device.id,
                    protocol="TCP",
                    bytes_count=10,
                ),
                TrafficFlow(
                    src_ip="192.168.1.21",
                    dst_ip="1.1.1.1",
                    src_device_id=other_device.id,
                    protocol="TCP",
                    bytes_count=20,
                ),
            ]
        )
        db.commit()
        own_device_id = own_device.id
        other_device_id = other_device.id
        network_device_id = network_device.id

    visible = client.get("/api/devices", headers=owner_headers).json()["items"]
    visible_ids = {row["id"] for row in visible}
    assert own_device_id in visible_ids
    assert other_device_id not in visible_ids
    assert network_device_id not in visible_ids
    assert client.get(
        f"/api/devices/{other_device_id}", headers=owner_headers
    ).status_code == 404

    apps = client.get("/api/analytics/applications", headers=owner_headers).json()
    assert [row["app_name"] for row in apps["rankings"]] == ["Private Own App"]
    search = client.get(
        "/api/search?q=Private%20Other%20App", headers=owner_headers
    ).json()
    assert search["applications"] == []
    websites = client.get("/api/analytics/websites", headers=owner_headers).json()
    assert [row["domain"] for row in websites["rankings"]] == ["own.example.test"]
    assert [row["domain"] for row in websites["dns_estimates"]] == ["own.example.test"]
    timeline = client.get(
        f"/api/devices/{own_device_id}/timeline", headers=owner_headers
    ).json()
    assert not any("Private Other App" in row["title"] for row in timeline["items"])

    events = client.get("/api/events", headers=owner_headers).json()["items"]
    assert [row["title"] for row in events] == ["Own event"]
    traffic = client.get("/api/traffic/live", headers=owner_headers).json()
    assert len(traffic["flows"]) == 1
    assert traffic["flows"][0]["src_ip"] == "192.168.1.20"
    scan = client.post(
        "/api/discovery/scan",
        headers=owner_headers,
        json={"subnets": ["192.168.1.0/24"]},
    )
    assert scan.status_code == 403

    token = client.post(
        "/api/pairing/codes",
        headers=other_headers,
        json={"device_label": "Another Laptop", "ttl_minutes": 5},
    )
    assert token.status_code == 401


class _FakeWebSocket:
    def __init__(self):
        self.messages = []

    async def send_text(self, message):
        self.messages.append(json.loads(message))


def test_websocket_events_are_private_to_device_owner():
    hub = WebSocketHub()
    admin = _FakeWebSocket()
    owner = _FakeWebSocket()
    other = _FakeWebSocket()
    hub._connections = {admin: (1, True), owner: (2, False), other: (3, False)}

    asyncio.run(
        hub.broadcast(
            "agent_telemetry",
            {
                "device_id": 25,
                "_owner_user_id": 2,
                "synced_at": "now",
                "active_application": {"app_name": "Editor"},
                "active_websites": [{"domain": "example.test"}],
            },
        )
    )
    assert len(admin.messages) == 1
    assert len(owner.messages) == 1
    assert other.messages == []
    assert "_owner_user_id" not in owner.messages[0]["data"]
    assert owner.messages[0]["data"]["active_application"]["app_name"] == "Editor"
    assert owner.messages[0]["data"]["active_websites"][0]["domain"] == "example.test"

    asyncio.run(hub.broadcast("discovery_completed", {"discovered_total": 3}))
    assert len(admin.messages) == 2
    assert len(owner.messages) == 1
    assert other.messages == []
