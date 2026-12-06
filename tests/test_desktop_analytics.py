"""Tests for desktop analytics visualization."""

from desktop.client import NetmonApiClient
from desktop.settings import DesktopSettings
from desktop.themes.engine import build_palette
from desktop.views.analytics import WebsiteAnalyticsView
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
