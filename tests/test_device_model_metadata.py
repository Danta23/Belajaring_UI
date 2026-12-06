"""Tests for reported operating-system and physical-model information."""

from sqlalchemy import create_engine, inspect, text

from agents.common import hardware
from backend.database.migrations import (
    _migration_0003_device_model_fields,
    _migration_0004_kernel_name,
    _migration_0005_accounts_and_device_ownership,
)
from backend.models.orm import Device
from backend.models.schemas import AgentHardwarePayload, AgentTelemetryPayload
from backend.services.agent_ingest import ingest_agent_telemetry


def test_macos_os_version_is_user_facing_release(monkeypatch):
    monkeypatch.setattr(hardware.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(
        hardware.platform,
        "mac_ver",
        lambda: ("27.3", ("", "", ""), "arm64"),
    )
    hardware.detect_os_details.cache_clear()
    try:
        assert hardware.detect_os_details("macOS") == ("macOS", "27.3")
    finally:
        hardware.detect_os_details.cache_clear()


def test_macos_model_parser_uses_name_and_identifier_only():
    parsed = hardware._parse_system_profiler_hardware(
        "Hardware Overview:\n"
        "  Model Name: MacBook Air\n"
        "  Model Identifier: Mac16,13\n"
        "  Serial Number (system): SHOULD_NOT_BE_CAPTURED\n"
    )

    assert parsed == {
        "system_manufacturer": "Apple Inc.",
        "system_model": "MacBook Air",
        "model_identifier": "Mac16,13",
    }


def test_kernel_details_match_uname_names(monkeypatch):
    monkeypatch.setattr(hardware.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(hardware.platform, "release", lambda: "27.3.0")
    assert hardware._detect_kernel_details() == ("Darwin", "27.3.0")

    monkeypatch.setattr(hardware.platform, "system", lambda: "Linux")
    monkeypatch.setattr(hardware.platform, "release", lambda: "6.12.8")
    assert hardware._detect_kernel_details() == ("Linux", "6.12.8")

    monkeypatch.setattr(hardware.platform, "system", lambda: "Windows")
    monkeypatch.setattr(hardware.platform, "version", lambda: "10.0.26100")
    monkeypatch.setattr(hardware.platform, "release", lambda: "11")
    assert hardware._detect_kernel_details() == ("Windows NT", "10.0.26100")


def test_agent_os_and_model_reach_device_api(temp_backend, auth_headers):
    app, client, _cfg = temp_backend
    with app.state.db_manager.SessionLocal() as db:
        device = Device(logical_key="agent:mac-test", name="Test MacBook")
        db.add(device)
        db.flush()
        ingest_agent_telemetry(
            db,
            device,
            AgentTelemetryPayload(
                os_name="macOS",
                os_version="27.3",
                hardware=AgentHardwarePayload(
                    system_manufacturer="Apple Inc.",
                    system_model="MacBook Air",
                    model_identifier="Mac16,13",
                    kernel_name="Darwin",
                    kernel_version="27.3.0",
                ),
            ),
        )
        device_id = device.id

    inventory = client.get("/api/devices", headers=auth_headers)
    assert inventory.status_code == 200
    item = next(row for row in inventory.json()["items"] if row["id"] == device_id)
    assert item["device_model"] == "MacBook Air"
    assert item["kernel_name"] == "Darwin"
    assert item["kernel_version"] == "27.3.0"

    detail = client.get(f"/api/devices/{device_id}", headers=auth_headers)
    assert detail.status_code == 200
    assert detail.json()["device"]["os_name"] == "macOS"
    assert detail.json()["device"]["os_version"] == "27.3"
    assert detail.json()["specification"]["model_identifier"] == "Mac16,13"
    assert detail.json()["specification"]["kernel_name"] == "Darwin"


def test_model_migration_adds_fields_to_existing_table(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}")
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE device_specifications "
                "(id INTEGER PRIMARY KEY, device_id INTEGER)"
            )
        )

    _migration_0003_device_model_fields(engine)
    _migration_0004_kernel_name(engine)

    column_names = {
        column["name"]
        for column in inspect(engine).get_columns("device_specifications")
    }
    assert {
        "system_manufacturer",
        "system_model",
        "model_identifier",
        "kernel_name",
    } <= column_names
    engine.dispose()


def test_accounts_migration_adds_columns_and_claims_legacy_paired_devices(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'legacy_accounts.db'}")
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE users ("
                "id INTEGER PRIMARY KEY, username VARCHAR(64) NOT NULL, "
                "password_hash VARCHAR(256) NOT NULL, role VARCHAR(32) NOT NULL, "
                "is_active BOOLEAN NOT NULL, created_at DATETIME, last_login_at DATETIME)"
            )
        )
        conn.execute(
            text(
                "CREATE TABLE devices ("
                "id INTEGER PRIMARY KEY, agent_paired BOOLEAN NOT NULL)"
            )
        )
        conn.execute(
            text(
                "CREATE TABLE pairing_tokens ("
                "id INTEGER PRIMARY KEY, created_by_user_id INTEGER, "
                "used_by_device_id INTEGER, used_at DATETIME)"
            )
        )
        conn.execute(
            text(
                "INSERT INTO users (id, username, password_hash, role, is_active) "
                "VALUES (7, 'legacy-owner', 'hash', 'admin', TRUE)"
            )
        )
        conn.execute(text("INSERT INTO devices (id, agent_paired) VALUES (9, TRUE)"))
        conn.execute(
            text(
                "INSERT INTO pairing_tokens "
                "(id, created_by_user_id, used_by_device_id, used_at) "
                "VALUES (11, 7, 9, '2026-01-01T00:00:00+00:00')"
            )
        )

    _migration_0005_accounts_and_device_ownership(engine)
    _migration_0005_accounts_and_device_ownership(engine)

    user_columns = {column["name"] for column in inspect(engine).get_columns("users")}
    device_columns = {column["name"] for column in inspect(engine).get_columns("devices")}
    with engine.connect() as conn:
        owner_id = conn.execute(
            text("SELECT owner_user_id FROM devices WHERE id = 9")
        ).scalar_one()
        verified_default = conn.execute(
            text("SELECT email_verified FROM users WHERE id = 7")
        ).scalar_one()
        verification_table_exists = inspect(engine).has_table("email_verification_tokens")
    assert {"email", "email_verified"} <= user_columns
    assert "owner_user_id" in device_columns
    assert owner_id == 7
    assert bool(verified_default)
    assert verification_table_exists
    engine.dispose()
