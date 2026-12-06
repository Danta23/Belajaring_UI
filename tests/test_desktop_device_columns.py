"""Tests for desktop device inventory controls."""

from PyQt5 import QtCore, QtWidgets

from desktop.client import NetmonApiClient
from desktop.settings import DesktopSettings
from desktop.themes.engine import build_palette
from desktop.views.devices import DEVICE_COLUMNS, DevicesView
from desktop.windows.main_window import _should_refresh_view


def test_choose_columns_opens_menu_at_cursor(qapp, monkeypatch):
    positions = []
    monkeypatch.setattr(
        QtWidgets.QMenu,
        "exec_",
        lambda _menu, position: positions.append(position),
    )
    view = DevicesView(
        NetmonApiClient(),
        build_palette(DesktopSettings(theme_mode="dark")),
    )

    view._choose_columns()

    assert len(positions) == 1
    assert isinstance(positions[0], QtCore.QPoint)
    view.close()


def test_device_table_honors_saved_visible_columns(qapp, monkeypatch):
    settings = DesktopSettings(
        visible_device_columns=["display_name", "ipv4"]
    )
    monkeypatch.setattr(settings, "save", lambda: None)
    view = DevicesView(
        NetmonApiClient(),
        build_palette(DesktopSettings(theme_mode="dark")),
        settings=settings,
    )

    assert not view.tbl.isColumnHidden(0)
    assert not view.tbl.isColumnHidden(2)
    assert view.tbl.isColumnHidden(1)

    view._set_column_visible(1, "status", True)

    assert settings.visible_device_columns == ["display_name", "status", "ipv4"]
    view.close()


def test_compact_inventory_columns_fit_desktop_viewport(qapp):
    view = DevicesView(
        NetmonApiClient(),
        build_palette(DesktopSettings(theme_mode="dark")),
        settings=DesktopSettings(),
    )
    view.resize(1000, 720)
    view.show()
    qapp.processEvents()

    assert view.tbl.horizontalScrollBar().maximum() == 0
    assert not view.tbl.isColumnHidden(
        next(index for index, (key, _) in enumerate(DEVICE_COLUMNS) if key == "mac_address")
    )
    assert not view.tbl.isColumnHidden(
        next(index for index, (key, _) in enumerate(DEVICE_COLUMNS) if key == "manufacturer")
    )
    view.close()


def test_inventory_refresh_does_not_queue_overlapping_requests(qapp, monkeypatch):
    calls = []
    monkeypatch.setattr(
        "desktop.views.devices.run_async",
        lambda _load, **kwargs: calls.append(kwargs),
    )
    view = DevicesView(
        NetmonApiClient(),
        build_palette(DesktopSettings(theme_mode="dark")),
    )

    view.refresh()
    view.refresh()
    assert len(calls) == 1

    calls[0]["on_error"]("test failure")
    view.refresh()
    assert len(calls) == 2
    view.close()


def test_inventory_shows_explicit_missing_mac_and_manufacturer(qapp):
    view = DevicesView(
        NetmonApiClient(),
        build_palette(DesktopSettings(theme_mode="dark")),
        settings=DesktopSettings(
            visible_device_columns=["mac_address", "manufacturer"]
        ),
    )
    view._apply_devices(
        (
            {
                "total": 1,
                "items": [
                    {
                        "id": 1,
                        "mac_address": None,
                        "manufacturer": None,
                    }
                ],
            },
            {"per_device_bandwidth": []},
        )
    )

    mac_column = next(
        index for index, (key, _) in enumerate(DEVICE_COLUMNS) if key == "mac_address"
    )
    manufacturer_column = next(
        index for index, (key, _) in enumerate(DEVICE_COLUMNS) if key == "manufacturer"
    )
    assert view.tbl.item(0, mac_column).text() == "Not discovered"
    assert view.tbl.item(0, manufacturer_column).text() == "Unknown"
    view.close()


def test_inventory_formats_reported_and_inferred_os_versions():
    assert DevicesView._format_os_version(
        "macOS",
        {"os_version": "27.3", "data_source": "agent_reported"},
    ) == "macOS 27.3"
    assert DevicesView._format_os_version(
        "Darwin",
        {"os_version": None, "data_source": "network_inferred"},
    ) == "Darwin (inferred)"


def test_inventory_formats_agent_reported_kernel_with_os():
    assert DevicesView._format_os_kernel(
        "macOS",
        {
            "os_version": "27.3",
            "data_source": "agent_reported",
            "kernel_name": "Darwin",
            "kernel_version": "27.3.0",
        },
    ) == "macOS 27.3 | Darwin 27.3.0"


def test_inventory_formats_recent_agent_bandwidth_and_missing_data():
    assert DevicesView._format_live_bandwidth(
        {
            "live_bandwidth": {
                "source": "agent_reported",
                "rx_bytes_per_sec": 2048,
                "tx_bytes_per_sec": 512,
                "timestamp": "2026-12-06T06:33:21+00:00",
            }
        }
    ) == "RX 2.0 KB/s / TX 0.5 KB/s (06:33:21 UTC)"
    assert DevicesView._format_live_bandwidth({"live_bandwidth": None}) == "No fresh agent data"


def test_inventory_merges_real_bandwidth_for_paired_device(qapp):
    view = DevicesView(
        NetmonApiClient(),
        build_palette(DesktopSettings(theme_mode="dark")),
    )
    view._apply_devices(
        (
            {
                "total": 1,
                "items": [
                    {
                        "id": 7,
                        "display_name": "Test Mac",
                        "status": "online",
                        "ipv4": "192.0.2.10",
                        "os_name": "macOS",
                        "os_version": "27.3",
                        "kernel_name": "Darwin",
                        "kernel_version": "27.3.0",
                        "data_source": "agent_reported",
                        "agent_paired": True,
                        "agent_paused": False,
                        "latency_ms": None,
                    }
                ],
            },
            {
                "per_device_bandwidth": [
                    {
                        "device_id": 7,
                        "rx_bytes_per_sec": 2048,
                        "tx_bytes_per_sec": 512,
                        "source": "agent_reported",
                        "timestamp": "2026-12-06T06:33:21+00:00",
                    }
                ]
            },
        )
    )

    bandwidth_column = next(
        index for index, (key, _label) in enumerate(DEVICE_COLUMNS) if key == "live_bandwidth"
    )
    assert view.tbl.item(0, bandwidth_column).text().startswith("RX 2.0 KB/s / TX 0.5 KB/s")
    assert view.tbl.item(0, DEVICE_COLUMNS.index(("os_name", "OS / Kernel"))).text() == (
        "macOS 27.3 | Darwin 27.3.0"
    )
    view.close()


def test_agent_telemetry_refreshes_opt_in_activity_views():
    assert _should_refresh_view("agent_telemetry", "app_analytics")
    assert _should_refresh_view("agent_telemetry", "web_analytics")
    assert _should_refresh_view("agent_telemetry", "timeline")
    assert not _should_refresh_view("discovery_completed", "web_analytics")
