"""Validation for explicit, private-LAN discovery and capture scopes."""

from __future__ import annotations

import ipaddress
from typing import Iterable, List

from fastapi import HTTPException


_MAX_TARGET_ADDRESSES = 4096
_MAX_SUBNET_COUNT = 32
_MAX_SUBNET_TEXT_LENGTH = 64


def validate_private_lan_subnets(
    requested: Iterable[str],
    configured: Iterable[str],
    detected: Iterable[str],
) -> List[str]:
    configured_networks = []
    for raw in configured:
        try:
            configured_networks.append(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            continue
    allowed_networks = configured_networks or []
    if not allowed_networks:
        for raw in detected:
            try:
                allowed_networks.append(ipaddress.ip_network(raw, strict=False))
            except ValueError:
                continue

    raw_targets = list(requested)
    if len(raw_targets) > _MAX_SUBNET_COUNT:
        raise HTTPException(
            status_code=400,
            detail=f"At most {_MAX_SUBNET_COUNT} subnets may be requested.",
        )
    if not raw_targets:
        raw_targets = [str(network) for network in allowed_networks]
    if not raw_targets or not allowed_networks:
        raise HTTPException(
            status_code=400,
            detail="No authorized private LAN subnet is configured or detected.",
        )

    targets = []
    for raw in raw_targets:
        if not isinstance(raw, str) or len(raw) > _MAX_SUBNET_TEXT_LENGTH:
            raise HTTPException(status_code=400, detail="Invalid subnet in requested scope.")
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid subnet in requested scope: {raw}",
            ) from exc
        if not network.is_private or network.num_addresses > _MAX_TARGET_ADDRESSES:
            raise HTTPException(
                status_code=400,
                detail="Only private LAN subnets with at most 4096 addresses are allowed.",
            )
        if not any(
            network.version == allowed.version and network.subnet_of(allowed)
            for allowed in allowed_networks
        ):
            raise HTTPException(
                status_code=403,
                detail=f"Requested subnet {network} is outside the authorized LAN scope.",
            )
        targets.append(str(network))
    return sorted(set(targets))
