"""FastAPI application factory, WebSocket endpoint, and server entrypoint."""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import inspect
import logging
import os
import socket
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

import uvicorn
from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect

from backend.api import (
    agent_routes,
    analytics_routes,
    auth_routes,
    device_routes,
    network_routes,
    pairing_routes,
    system_routes,
)
from backend.config import BackendSettings, load_settings
from backend.database import DatabaseManager, run_migrations
from backend.discovery.engine import DiscoveryEngine
from backend.integrations.host_metrics import HostMetricsCollector
from backend.integrations.mqtt_bridge import MqttTelemetryBridge
from backend.security.auth import (
    authenticate_bearer_token,
    ensure_default_admin,
    sync_github_admin_roles,
)
from backend.services.agent_ingest import ingest_agent_telemetry
from backend.services.scheduler import MonitoringScheduler
from backend.traffic.tshark_service import TSharkService
from backend.websocket.hub import WebSocketHub

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("netmon.backend")


def _validate_listener_host(host: str) -> None:
    if host in {"0.0.0.0", "::"}:
        if os.getenv("NETMON_CONTAINER_MODE", "").strip().lower() == "true":
            return
        raise ValueError(
            "Bind Netmon_Server to loopback or a specific private LAN address, not a wildcard."
        )
    if host.lower() == "localhost":
        return
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(
            "NETMON_HOST must be loopback or a specific private LAN IP address."
        ) from exc
    if not address.is_loopback and (
        not address.is_private or address.is_link_local or address.is_unspecified
    ):
        raise ValueError(
            "NETMON_HOST must be loopback or a specific private LAN IP address."
        )


def _listener_addresses(host: str) -> list[str]:
    if host.lower() == "localhost":
        return ["127.0.0.1"]
    if host == "127.0.0.1":
        return [host]
    return ["127.0.0.1", host]


def _create_listener_sockets(host: str, port: int) -> list[socket.socket]:
    listeners: list[socket.socket] = []
    try:
        for address in _listener_addresses(host):
            family = (
                socket.AF_INET6
                if ipaddress.ip_address(address).version == 6
                else socket.AF_INET
            )
            listener = socket.socket(family, socket.SOCK_STREAM)
            listeners.append(listener)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((address, port))
            listener.listen(2048)
            listener.setblocking(False)
    except OSError:
        for listener in listeners:
            listener.close()
        raise
    return listeners


def _create_listener_sockets_with_fallback(host: str, port: int) -> list[socket.socket]:
    """Keep the local desktop usable when a configured LAN IP is temporarily absent."""
    try:
        return _create_listener_sockets(host, port)
    except OSError as exc:
        if exc.errno != errno.EADDRNOTAVAIL or host in {
            "127.0.0.1",
            "localhost",
        }:
            raise
        logger.warning(
            "Cannot bind configured NETMON_HOST %s:%s (%s); starting on loopback only. "
            "Restore the LAN address and restart to allow other devices to connect.",
            host,
            port,
            exc,
        )
        return _create_listener_sockets("127.0.0.1", port)


def create_app(settings: Optional[BackendSettings] = None) -> FastAPI:
    """Create and configure the Netmon_UI FastAPI application."""
    cfg = settings or load_settings()
    db_manager = DatabaseManager(cfg.database_url)
    run_migrations(db_manager.engine)

    with db_manager.SessionLocal() as db:
        ensure_default_admin(db, cfg.admin_username, cfg.admin_password)
        sync_github_admin_roles(db, cfg.github_admin_ids)

    ws_hub = WebSocketHub()
    discovery_engine = DiscoveryEngine()
    host_metrics = HostMetricsCollector(glances_url=cfg.glances_url)
    tshark_service = TSharkService()
    scheduler = MonitoringScheduler(
        settings=cfg,
        db_manager=db_manager,
        ws_hub=ws_hub,
        discovery_engine=discovery_engine,
        host_metrics=host_metrics,
    )
    scheduler.set_tshark_service(tshark_service)
    mqtt_bridge = MqttTelemetryBridge(
        settings=cfg,
        db_manager=db_manager,
        ingest_fn=ingest_agent_telemetry,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        ws_hub.attach_loop(asyncio.get_running_loop())
        if cfg.enable_background_workers:
            scheduler.start()
        mqtt_bridge.start()
        logger.info("Netmon_UI backend application started")
        try:
            yield
        finally:
            mqtt_bridge.stop()
            scheduler.stop()
            db_manager.dispose()
            logger.info("Netmon_UI backend shut down cleanly")

    fastapi_options: dict[str, object] = {}
    if "telemetry" in inspect.signature(FastAPI).parameters:
        fastapi_options["telemetry"] = {
            "tracing": False,
            "metrics": False,
            "logs": False,
            "operation_spans": False,
        }

    app = FastAPI(
        title="Netmon_UI API",
        version=cfg.version,
        description="Self-hosted authorized local network monitoring & device intelligence backend",
        lifespan=lifespan,
        **fastapi_options,
    )
    app.state.settings = cfg
    app.state.db_manager = db_manager
    app.state.ws_hub = ws_hub
    app.state.discovery_engine = discovery_engine
    app.state.host_metrics = host_metrics
    app.state.tshark_service = tshark_service
    app.state.scheduler = scheduler
    app.state.mqtt_bridge = mqtt_bridge

    app.include_router(auth_routes.router)
    app.include_router(device_routes.router)
    app.include_router(network_routes.router)
    app.include_router(analytics_routes.router)
    app.include_router(agent_routes.router)
    app.include_router(pairing_routes.router)
    app.include_router(system_routes.router)

    @app.websocket("/ws/events")
    async def websocket_events(websocket: WebSocket, token: Optional[str] = Query(default=None)):
        raw_token = token
        if not raw_token:
            auth_header = websocket.headers.get("authorization", "")
            if auth_header.lower().startswith("bearer "):
                raw_token = auth_header[7:].strip()
        if not raw_token:
            await websocket.close(code=4401)
            return

        with db_manager.SessionLocal() as db:
            try:
                auth = authenticate_bearer_token(raw_token, db, cfg.secret_key)
            except Exception:
                await websocket.close(code=4401)
                return

        await ws_hub.connect(
            websocket,
            user_id=auth["user"].id,
            is_admin=auth["user"].role == "admin",
        )
        try:
            while True:
                msg = await websocket.receive_text()
                if msg == "ping":
                    await websocket.send_text('{"type":"pong"}')
        except WebSocketDisconnect:
            await ws_hub.disconnect(websocket)
        except Exception:
            await ws_hub.disconnect(websocket)

    return app


def main() -> None:
    cfg = load_settings()
    _validate_listener_host(cfg.host)
    app = create_app(cfg)
    ssl_kwargs = {}
    if cfg.tls_cert and cfg.tls_key and Path(cfg.tls_cert).exists() and Path(cfg.tls_key).exists():
        ssl_kwargs["ssl_certfile"] = cfg.tls_cert
        ssl_kwargs["ssl_keyfile"] = cfg.tls_key

    config = uvicorn.Config(
        app,
        host=cfg.host,
        port=cfg.port,
        log_level="info",
        **ssl_kwargs,
    )
    listeners = _create_listener_sockets_with_fallback(cfg.host, cfg.port)
    bound_addresses = ", ".join(str(listener.getsockname()[0]) for listener in listeners)
    logger.info("Netmon_UI backend listening on %s:%s", bound_addresses, cfg.port)
    try:
        uvicorn.Server(config).run(sockets=listeners)
    finally:
        for listener in listeners:
            listener.close()


if __name__ == "__main__":
    main()
