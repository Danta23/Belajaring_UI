from __future__ import annotations

import json

from backend.models.orm import AuditLog


def test_discovery_endpoint_rejects_out_of_scope_targets(temp_backend, auth_headers):
    app, client, settings = temp_backend
    settings.authorized_subnets = ["192.168.10.0/24"]
    calls = []

    def fake_scan(db, **kwargs):
        calls.append(kwargs)
        return {
            "subnets": kwargs["authorized_subnets"],
            "discovered_total": 0,
            "created": 0,
            "updated": 0,
            "events": [],
        }

    app.state.discovery_engine.run_scan = fake_scan

    denied = client.post(
        "/api/discovery/scan",
        headers=auth_headers,
        json={"subnets": ["192.168.11.0/24"], "methods": ["nmap"]},
    )
    assert denied.status_code == 403
    assert calls == []

    allowed = client.post(
        "/api/discovery/scan",
        headers=auth_headers,
        json={"subnets": ["192.168.10.0/24"], "methods": ["nmap"]},
    )
    assert allowed.status_code == 200
    assert calls[0]["authorized_subnets"] == ["192.168.10.0/24"]
    assert calls[0]["methods"] == ["nmap"]


def test_capture_cancellation_is_audited_without_capture_data(
    temp_backend,
    auth_headers,
):
    app, client, settings = temp_backend
    settings.authorized_subnets = ["192.168.10.0/24"]
    scope = client.put(
        "/api/traffic/scope",
        headers=auth_headers,
        json={
            "traffic_enabled": True,
            "interface_name": "en0",
            "capture_filter": "",
            "authorized_subnets": ["192.168.10.0/24"],
        },
    )
    assert scope.status_code == 200

    app.state.tshark_service.capture_once = lambda *_args, **_kwargs: {
        "status": "authorization_cancelled",
        "flows_recorded": 0,
        "dns_recorded": 0,
    }
    response = client.post(
        "/api/traffic/capture-once?duration_seconds=4",
        headers=auth_headers,
    )
    assert response.status_code == 200
    assert response.json()["status"] == "authorization_cancelled"

    with app.state.db_manager.SessionLocal() as db:
        audit_details = [
            json.loads(row.details_json)
            for row in db.query(AuditLog)
            .filter(AuditLog.action == "traffic_capture_once")
            .all()
        ]
    assert audit_details == [
        {
            "interface": "en0",
            "duration_seconds": 4,
            "status": "authorization_cancelled",
            "flows_recorded": 0,
            "dns_recorded": 0,
        }
    ]
