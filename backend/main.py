"""FastAPI application factory, WebSocket endpoint, and server entrypoint."""

from __future__ import annotations

import asyncio
import inspect
import logging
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
        logger.info("Netmon_UI backend started on %s:%s", cfg.host, cfg.port)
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
    app = create_app(cfg)
    ssl_kwargs = {}
    if cfg.tls_cert and cfg.tls_key and Path(cfg.tls_cert).exists() and Path(cfg.tls_key).exists():
        ssl_kwargs["ssl_certfile"] = cfg.tls_cert
        ssl_kwargs["ssl_keyfile"] = cfg.tls_key

    uvicorn.run(
        app,
        host=cfg.host,
        port=cfg.port,
        log_level="info",
        **ssl_kwargs,
    )


if __name__ == "__main__":
    main()
