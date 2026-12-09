"""Tests for desktop analytics visualization."""

from desktop.client import NetmonApiClient
from desktop.settings import DesktopSettings
from desktop.themes.engine import build_palette
from desktop.views.analytics import ApplicationAnalyticsView, WebsiteAnalyticsView
from desktop.windows.main_window import _should_refresh_view


def test_website_analytics_charts_dns_estimates_separately_from_browser_data(qapp):
    view = WebsiteAnalyticsView(
        NetmonApiClient(),
        build_palette(DesktopSettings(theme_mode="dark")),
    )

    view._apply_data(
        {
            "rankings": [],
            "by_browser": [],
            "by_category": [],
            "dns_estimates": [
                {
                    "domain": "example.test",
                    "query_count": 3,
                    "source": "tshark_dns",
                    "confidence": "low",
                }
            ],
        }
    )

    assert view.chart_bar._items == []
    assert view.chart_dns._items == [
        ("example.test", 3.0, "3 DNS queries (estimate)")
    ]
    view.close()


def test_traffic_capture_refreshes_website_analytics():
    assert _should_refresh_view("traffic_capture_completed", "web_analytics")


def test_live_activity_rows_update_and_clear_per_device(qapp):
    palette = build_palette(DesktopSettings(theme_mode="dark"))
    app_view = ApplicationAnalyticsView(NetmonApiClient(), palette)
    web_view = WebsiteAnalyticsView(NetmonApiClient(), palette)
    event = {
        "device_id": 11,
        "device_name": "Laptop",
        "synced_at": "2026-12-09T10:00:05Z",
        "active_application": {
            "app_name": "Editor",
            "start_time": "2026-12-09T10:00:00Z",
            "duration_seconds": 5,
        },
        "active_websites": [
            {
                "domain": "example.test",
                "browser": "chromium",
                "start_time": "2026-12-09T10:00:00Z",
                "duration_seconds": 5,
            }
        ],
    }

    app_view.apply_live_activity(event)
    web_view.apply_live_activity(event)
    event["active_application"]["duration_seconds"] = 10
    event["active_websites"][0]["duration_seconds"] = 10
    app_view.apply_live_activity(event)
    web_view.apply_live_activity(event)
    assert len(app_view.tbl_live._rows_data) == 1
    assert app_view.tbl_live._rows_data[0]["duration_seconds"] >= 10
    assert len(web_view.tbl_live._rows_data) == 1
    assert web_view.tbl_live._rows_data[0]["domain"] == "example.test"

    event["active_application"] = None
    event["active_websites"] = []
    app_view.apply_live_activity(event)
    web_view.apply_live_activity(event)
    assert app_view.tbl_live.rowCount() == 0
    assert web_view.tbl_live.rowCount() == 0
    app_view.close()
    web_view.close()


def test_live_activity_duration_advances_between_agent_syncs(qapp, monkeypatch):
    palette = build_palette(DesktopSettings(theme_mode="dark"))
    view = ApplicationAnalyticsView(NetmonApiClient(), palette)
    now = [100.0]
    monkeypatch.setattr("desktop.views.analytics.time.monotonic", lambda: now[0])
    view.apply_live_activity(
        {
            "device_id": 11,
            "active_application": {
                "app_name": "Editor",
                "duration_seconds": 5,
            },
        }
    )

    now[0] = 103.0
    view._refresh_live_activity()

    assert view.tbl_live._rows_data[0]["duration_seconds"] == 8.0
    assert view._live_refresh_timer.interval() == 1000
    view.close()
