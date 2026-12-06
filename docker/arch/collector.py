"""Dedicated least-privilege network discovery and TShark metadata collector."""

from __future__ import annotations

import logging
import signal
import threading
import time

from backend.config import load_settings
from backend.database import DatabaseManager, run_migrations
from backend.discovery.engine import DiscoveryEngine, detect_network_context
from backend.traffic.latency_service import sample_devices_latency
from backend.traffic.tshark_service import TSharkService

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [netmon.collector] %(message)s",
)
logger = logging.getLogger("netmon.collector")


def main() -> int:
    cfg = load_settings()
    db_mgr = DatabaseManager(cfg.database_url)
    run_migrations(db_mgr.engine)

    discovery = DiscoveryEngine()
    tshark = TSharkService()
    stop_ev = threading.Event()

    def _handle_sig(_sig, _frame) -> None:
        logger.info("Received shutdown signal; stopping collector...")
        stop_ev.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    last_disc = 0.0
    last_lat = 0.0
    last_traf = 0.0

    logger.info("Arch network collector started (subnets=%s)", cfg.authorized_subnets or "auto")
    try:
        while not stop_ev.is_set():
            now = time.monotonic()
            if now - last_disc >= cfg.discovery_interval_seconds:
                last_disc = now
                try:
                    with db_mgr.SessionLocal() as db:
                        res = discovery.run_scan(
                            db,
                            authorized_subnets=cfg.authorized_subnets,
                            enable_os_detection=cfg.nmap_enable_os_detection,
                        )
                        logger.info("Discovery scan: %s hosts", res.get("discovered_total", 0))
                except Exception as exc:
                    logger.warning("Discovery cycle failed: %s", exc)

            if now - last_lat >= cfg.latency_interval_seconds:
                last_lat = now
                try:
                    ctx = detect_network_context()
                    with db_mgr.SessionLocal() as db:
                        sample_devices_latency(db, gateway_ip=ctx.get("gateway_ip"))
                except Exception as exc:
                    logger.warning("Latency cycle failed: %s", exc)

            if now - last_traf >= 12.0:
                last_traf = now
                try:
                    with db_mgr.SessionLocal() as db:
                        tshark.capture_once(db, duration_seconds=4)
                except Exception as exc:
                    logger.warning("TShark cycle failed: %s", exc)

            stop_ev.wait(timeout=1.0)
    finally:
        db_mgr.dispose()
        logger.info("Arch network collector stopped cleanly")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
