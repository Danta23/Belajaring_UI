"""Tests for TShark opt-in scope, latency parsing, and speedtest integration."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import patch

from backend.models.orm import Device, DeviceInterfaceMetric
from backend.discovery.engine import DiscoveredHost
from backend.traffic.latency_service import parse_ping_output, sample_devices_latency
from backend.traffic.speedtest_service import run_speedtest
from backend.traffic.tshark_service import TSharkService, parse_tshark_fields_output


def test_tshark_disabled_by_default_and_scope_update(temp_backend, auth_headers):
    app, client, cfg = temp_backend

    scope = client.get("/api/traffic/scope", headers=auth_headers)
    assert scope.status_code == 200
    assert scope.json()["traffic_enabled"] is False
    assert scope.json()["tshark_metadata_only"] is True

    # Must not capture while disabled
    with app.state.db_manager.SessionLocal() as db:
        res = TSharkService().capture_once(db)
        assert res["status"] == "disabled"

    # Explicit opt-in update persists
    cfg.authorized_subnets = ["10.23.0.0/24"]
    upd = client.put(
        "/api/traffic/scope",
        headers=auth_headers,
        json={
            "traffic_enabled": True,
            "interface_name": "eth0",
            "capture_filter": "not port 22",
            "authorized_subnets": ["10.23.0.0/24"],
        },
    )
    assert upd.status_code == 200
    updated_scope = client.get("/api/traffic/scope", headers=auth_headers).json()
    assert updated_scope["traffic_enabled"] is True
    assert updated_scope["authorized_subnets"] == ["10.23.0.0/24"]

    tsv = (
        "1700000000.1\t10.23.0.10\t\t10.23.0.1\t\tDNS\t\t51234\t\t53\t74\tlan.test\t1\n"
    )
    with patch(
        "backend.traffic.tshark_service.capture_metadata",
        return_value=tsv,
    ) as capture:
        with app.state.db_manager.SessionLocal() as db:
            result = TSharkService().capture_once(
                db,
                duration_seconds=4,
                authorized_subnets=cfg.authorized_subnets,
            )
    assert result["status"] == "ok"
    assert capture.call_args.args == (
        "eth0",
        4,
        "(net 10.23.0.0/24) and (not port 22)",
    )

    blank_filter_scope = client.put(
        "/api/traffic/scope",
        headers=auth_headers,
        json={
            "traffic_enabled": True,
            "interface_name": "eth0",
            "capture_filter": "",
            "authorized_subnets": ["10.23.0.0/24"],
        },
    )
    assert blank_filter_scope.status_code == 200
    with patch(
        "backend.traffic.tshark_service.capture_metadata",
        return_value=tsv,
    ) as capture:
        with app.state.db_manager.SessionLocal() as db:
            result = TSharkService().capture_once(
                db,
                duration_seconds=4,
                authorized_subnets=cfg.authorized_subnets,
            )
    assert result["status"] == "ok"
    assert capture.call_args.args == ("eth0", 4, "(net 10.23.0.0/24)")

    rejected_scope = client.put(
        "/api/traffic/scope",
        headers=auth_headers,
        json={
            "traffic_enabled": True,
            "interface_name": "eth0",
            "capture_filter": "",
            "authorized_subnets": ["192.168.1.0/24"],
        },
    )
    assert rejected_scope.status_code == 403


def test_automatic_tshark_capture_runs_only_when_enabled(temp_backend, auth_headers):
    app, client, cfg = temp_backend
    cfg.authorized_subnets = ["10.23.0.0/24"]
    scheduler = app.state.scheduler

    scope_payload = {
        "traffic_enabled": False,
        "interface_name": "eth0",
        "capture_filter": "",
        "authorized_subnets": ["10.23.0.0/24"],
    }
    assert client.put(
        "/api/traffic/scope", headers=auth_headers, json=scope_payload
    ).status_code == 200

    with patch.object(
        app.state.tshark_service,
        "capture_once",
        return_value={"status": "ok", "flows_recorded": 1, "dns_recorded": 1},
    ) as capture:
        scheduler._step_traffic_capture()
        assert scheduler._traffic_capture_thread is not None
        scheduler._traffic_capture_thread.join(timeout=2)
        assert not scheduler._traffic_capture_thread.is_alive()
        capture.assert_not_called()

        scope_payload["traffic_enabled"] = True
        assert client.put(
            "/api/traffic/scope", headers=auth_headers, json=scope_payload
        ).status_code == 200
        scheduler._step_traffic_capture()
        assert scheduler._traffic_capture_thread is not None
        scheduler._traffic_capture_thread.join(timeout=2)
        assert not scheduler._traffic_capture_thread.is_alive()

    capture.assert_called_once()
    assert capture.call_args.kwargs["duration_seconds"] == 4
    assert capture.call_args.kwargs["authorized_subnets"] == ["10.23.0.0/24"]
    assert scheduler.status_info["last_traffic_capture"]["status"] == "ok"


def test_parse_tshark_metadata_only_fields():
    tsv = (
        "1700000000.1\t10.23.0.10\t\t10.23.0.1\t\tDNS\t\t51234\t\t53\t74\tgithub.com\t1\n"
        "1700000000.2\t10.23.0.10\t\t10.23.0.1\t\tDNS\t\t51234\t\t53\t82\tgithub.com\t1\n"
        "1700000001.0\t10.23.0.10\t\t93.184.216.34\t\tTLSv1.3\t54000\t\t443\t\t1400\t\t\n"
    )
    flows, dns_rows = parse_tshark_fields_output(tsv, "en0")
    assert len(flows) == 2
    dns_flow = next(f for f in flows if f["protocol"] == "DNS")
    assert dns_flow["bytes_count"] == 156
    assert dns_flow["packets_count"] == 2
    assert len(dns_rows) == 1
    assert dns_rows[0]["domain"] == "github.com"
    assert dns_rows[0]["query_count"] == 2


def test_parse_ping_output_calculates_rtt_jitter_and_loss():
    raw = """
    PING 10.23.0.1 (10.23.0.1): 56 data bytes
    64 bytes from 10.23.0.1: icmp_seq=0 ttl=64 time=2.10 ms
    64 bytes from 10.23.0.1: icmp_seq=1 ttl=64 time=3.50 ms
    64 bytes from 10.23.0.1: icmp_seq=2 ttl=64 time=2.50 ms
    3 packets transmitted, 3 packets received, 0.0% packet loss
    """
    parsed = parse_ping_output(raw)
    assert parsed["rtt_ms"] == 2.7
    assert parsed["min_ms"] == 2.1
    assert parsed["max_ms"] == 3.5
    assert parsed["jitter_ms"] == 1.2
    assert parsed["packet_loss_pct"] == 0.0


def test_latency_sampling_recovers_unknown_network_only_device(temp_backend):
    app, _client, _cfg = temp_backend
    with app.state.db_manager.SessionLocal() as db:
        device = Device(
            logical_key="network-pair:galaxy-tab",
            name="Galaxy Tab S10 FE",
            ipv4="192.168.1.25",
            pairing_mode="network_only",
            status="unknown",
        )
        db.add(device)
        db.commit()
        device_id = device.id

        with patch(
            "backend.traffic.latency_service.measure_host_latency",
            return_value={
                "rtt_ms": 4.2,
                "min_ms": 4.2,
                "max_ms": 4.2,
                "jitter_ms": 0.0,
                "packet_loss_pct": 0.0,
                "tool": "icmp_ping",
            },
        ) as probe, patch(
            "backend.traffic.latency_service.discover_arp_cache",
            return_value=[
                DiscoveredHost(
                    ipv4="192.168.1.25",
                    mac_address="42:11:22:33:44:55",
                    methods={"arp"},
                )
            ],
        ):
            samples = sample_devices_latency(db)

        probe.assert_called_once_with("192.168.1.25", count=2)
        assert samples[0]["rtt_ms"] == 4.2
        db.refresh(device)
        assert device.status == "online"
        assert device.latency_ms == 4.2
        assert device.last_seen is not None
        assert device.mac_address == "42:11:22:33:44:55"
        assert device.mac_randomized is True
        assert device.manufacturer == "Private / Randomized MAC"


def test_speedtest_run_persistence(temp_backend, auth_headers):
    app, client, _cfg = temp_backend
    fake_json = json.dumps(
        {
            "download": 245_000_000.0,
            "upload": 52_500_000.0,
            "ping": 11.4,
            "server": {"sponsor": "Local Fiber", "name": "Jakarta", "country": "ID"},
            "client": {"isp": "Authorized ISP", "ip": "203.0.113.10"},
        }
    )

    class _Proc:
        returncode = 0
        stdout = fake_json
        stderr = ""

    with patch("backend.traffic.speedtest_service.shutil.which", return_value="/usr/bin/speedtest-cli"), patch(
        "backend.traffic.speedtest_service.subprocess.run", return_value=_Proc()
    ):
        with app.state.db_manager.SessionLocal() as db:
            res = run_speedtest(db)
            assert res["download_mbps"] == 245.0
            assert res["upload_mbps"] == 52.5
            assert res["is_error"] is False

    hist = client.get("/api/speedtest", headers=auth_headers)
    assert hist.status_code == 200
    assert len(hist.json()["items"]) == 1


def test_live_traffic_reports_recent_device_bandwidth_with_sample_time(temp_backend, auth_headers):
    app, client, _cfg = temp_backend
    with app.state.db_manager.SessionLocal() as db:
        device = Device(logical_key="agent:bandwidth-test", name="Test Device")
        db.add(device)
        db.flush()
        db.add(
            DeviceInterfaceMetric(
                device_id=device.id,
                timestamp=datetime.now(timezone.utc),
                rx_bytes_per_sec=2048,
                tx_bytes_per_sec=512,
                source="agent_reported",
            )
        )
        device_id = device.id
        db.commit()

    response = client.get("/api/traffic/live?minutes=1", headers=auth_headers)
    assert response.status_code == 200
    bandwidth = next(
        row for row in response.json()["per_device_bandwidth"] if row["device_id"] == device_id
    )
    assert bandwidth["rx_bytes_per_sec"] == 2048
    assert bandwidth["tx_bytes_per_sec"] == 512
    assert bandwidth["timestamp"]
