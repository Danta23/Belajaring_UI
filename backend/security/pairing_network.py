"""Private-LAN scope checks for device pairing and agent traffic."""

from __future__ import annotations

import ipaddress

from fastapi import HTTPException, Request

from backend.discovery.engine import detect_network_context


def client_ip(request: Request) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    host = request.client.host if request.client else ""
    try:
        return ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError as exc:
        raise HTTPException(
            status_code=403,
            detail="This operation is available only from an authorized private LAN.",
        ) from exc


def assert_pairing_network(request: Request) -> None:
    address = client_ip(request)
    if address.is_loopback:
        return
    if not address.is_private or address.is_link_local:
        raise HTTPException(
            status_code=403,
            detail="This operation is available only from a private LAN.",
        )

    settings = request.app.state.settings
    allowed = list(settings.pairing_allowed_subnets)
    if not allowed:
        allowed = detect_network_context().get("subnets", [])
    for raw in allowed:
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        if address.version == network.version and address in network:
            return
    raise HTTPException(
        status_code=403,
        detail="This client is outside the configured pairing LAN scope.",
    )
