"""Desktop navigation views registry."""

from desktop.views.analytics import (
    ActivityTimelineView,
    ApplicationAnalyticsView,
    WebsiteAnalyticsView,
)
from desktop.views.devices import DevicesView
from desktop.views.discovery import DiscoveryView
from desktop.views.network_tools import (
    EventsView,
    ServerMonitoringView,
    SpeedtestView,
    TopologyView,
)
from desktop.views.overview import OverviewView
from desktop.views.settings_view import SettingsView
from desktop.views.traffic import TrafficView

__all__ = [
    "ActivityTimelineView",
    "ApplicationAnalyticsView",
    "DevicesView",
    "DiscoveryView",
    "EventsView",
    "OverviewView",
    "ServerMonitoringView",
    "SettingsView",
    "SpeedtestView",
    "TopologyView",
    "TrafficView",
    "WebsiteAnalyticsView",
]
