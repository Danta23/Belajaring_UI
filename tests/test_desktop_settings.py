from __future__ import annotations

import json

from desktop.settings.store import DesktopSettings


def test_default_server_url_uses_server_url_environment_variable(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("NETMON_SERVER_URL", "https://netmon.example:9443/")

    settings = DesktopSettings.load(tmp_path / "settings.json")

    assert settings.server_url == "https://netmon.example:9443"


def test_default_server_url_uses_loopback_when_backend_binds_to_lan(
    monkeypatch, tmp_path
):
    monkeypatch.delenv("NETMON_SERVER_URL", raising=False)
    monkeypatch.setenv("NETMON_HOST", "192.168.100.151")
    monkeypatch.setenv("NETMON_PORT", "8745")

    settings = DesktopSettings.load(tmp_path / "settings.json")

    assert settings.server_url == "http://127.0.0.1:8745"


def test_saved_loopback_default_migrates_to_client_url(monkeypatch, tmp_path):
    monkeypatch.delenv("NETMON_SERVER_URL", raising=False)
    monkeypatch.delenv("NETMON_PORT", raising=False)
    monkeypatch.setenv("NETMON_HOST", "192.168.100.151")
    settings_path = tmp_path / "settings.json"
    settings_path.write_text(
        json.dumps({"server_url": "http://127.0.0.1:8745"}),
        encoding="utf-8",
    )

    settings = DesktopSettings.load(settings_path)

    assert settings.server_url == "http://127.0.0.1:8745"


def test_saved_lan_bind_url_migrates_to_loopback(monkeypatch, tmp_path):
    monkeypatch.delenv("NETMON_SERVER_URL", raising=False)
    monkeypatch.setenv("NETMON_HOST", "192.168.100.151")
    monkeypatch.setenv("NETMON_PORT", "8745")
    settings_path = tmp_path / "settings.json"
    settings_path.write_text(
        json.dumps({"server_url": "http://192.168.100.151:8745"}),
        encoding="utf-8",
    )

    settings = DesktopSettings.load(settings_path)

    assert settings.server_url == "http://127.0.0.1:8745"


def test_custom_saved_server_url_is_preserved(monkeypatch, tmp_path):
    monkeypatch.setenv("NETMON_HOST", "192.168.100.151")
    settings_path = tmp_path / "settings.json"
    settings_path.write_text(
        json.dumps({"server_url": "https://netmon.example:9443"}),
        encoding="utf-8",
    )

    settings = DesktopSettings.load(settings_path)

    assert settings.server_url == "https://netmon.example:9443"


def test_wildcard_bind_uses_loopback_for_desktop_client(monkeypatch, tmp_path):
    monkeypatch.delenv("NETMON_SERVER_URL", raising=False)
    monkeypatch.delenv("NETMON_PORT", raising=False)
    monkeypatch.setenv("NETMON_HOST", "0.0.0.0")

    settings = DesktopSettings.load(tmp_path / "settings.json")

    assert settings.server_url == "http://127.0.0.1:8745"


def test_legacy_device_column_defaults_migrate_to_compact_layout(tmp_path):
    settings_path = tmp_path / "settings.json"
    settings_path.write_text(
        json.dumps(
            {
                "visible_device_columns": [
                    "display_name",
                    "status",
                    "ipv4",
                    "mac_address",
                    "manufacturer",
                    "display_category",
                    "os_name",
                    "latency_ms",
                    "agent_paired",
                ]
            }
        ),
        encoding="utf-8",
    )

    settings = DesktopSettings.load(settings_path)

    assert settings.visible_device_columns == [
        "display_name",
        "status",
        "ipv4",
        "os_name",
        "display_category",
        "latency_ms",
        "agent_paired",
        "mac_address",
        "manufacturer",
    ]


def test_all_device_columns_migrate_to_compact_layout(tmp_path):
    settings_path = tmp_path / "settings.json"
    settings_path.write_text(
        json.dumps(
            {
                "visible_device_columns": [
                    "display_name",
                    "status",
                    "ipv4",
                    "device_model",
                    "os_name",
                    "live_bandwidth",
                    "display_category",
                    "latency_ms",
                    "agent_paired",
                    "data_source",
                    "last_seen",
                    "mac_address",
                    "manufacturer",
                ]
            }
        ),
        encoding="utf-8",
    )

    settings = DesktopSettings.load(settings_path)

    assert settings.visible_device_columns == [
        "display_name",
        "status",
        "ipv4",
        "os_name",
        "display_category",
        "latency_ms",
        "agent_paired",
        "mac_address",
        "manufacturer",
    ]
