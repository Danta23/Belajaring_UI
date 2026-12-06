"""FastAPI router registry."""

from backend.api import (
    agent_routes,
    analytics_routes,
    auth_routes,
    device_routes,
    network_routes,
    system_routes,
)

__all__ = [
    "agent_routes",
    "analytics_routes",
    "auth_routes",
    "device_routes",
    "network_routes",
    "system_routes",
]
