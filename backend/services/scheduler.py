"""Resilient background monitoring scheduler."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Dict, Optional

from backend.config import BackendSettings
from backend.database.engine import DatabaseManager
from backend.discovery.engine import DiscoveryEngine, detect_network_context
from backend.integrations.host_metrics import HostMetricsCollector
from backend.services.retention_service import enforce_retention
from backend.traffic.latency_service import sample_devices_latency
from backend.traffic.tshark_service import TSharkService, get_or_create_scope
from backend.websocket.hub import WebSocketHub

logger = logging.getLogger("netmon.scheduler")
_TRAFFIC_CAPTURE_INTERVAL_SECONDS = 60


class MonitoringScheduler:
    """Runs periodic discovery, latency, server metrics, and opted-in traffic samples."""

    def __init__(
        self,
        settings: BackendSettings,
        db_manager: DatabaseManager,
        ws_hub: WebSocketHub,
        discovery_engine: DiscoveryEngine,
        host_metrics: HostMetricsCollector,
    ) -> None:
        self.settings = settings
        self.db_manager = db_manager
        self.ws_hub = ws_hub
        self.discovery_engine = discovery_engine
        self.host_metrics = host_metrics
        self.tshark_service = TSharkService()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._traffic_capture_lock = threading.Lock()
        self._traffic_capture_thread: Optional[threading.Thread] = None
        self.status_info: Dict[str, Any] = {
            "running": False,
            "last_discovery": None,
            "last_latency": None,
            "last_server_metrics": None,
            "last_traffic_capture": None,
            "last_error": None,
        }

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="netmon-scheduler",
            daemon=True,
        )
        self._thread.start()
        self.status_info["running"] = True

    def stop(self, timeout: float = 4.0) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        if self._traffic_capture_thread and self._traffic_capture_thread.is_alive():
            self._traffic_capture_thread.join(timeout=timeout)
        self.status_info["running"] = False

    def set_tshark_service(self, service: TSharkService) -> None:
        self.tshark_service = service

    def _run_loop(self) -> None:
        last_discovery = 0.0
        last_latency = 0.0
        last_metrics = 0.0
        last_traffic_capture = 0.0
        last_retention = 0.0

        while not self._stop_event.is_set():
            now = time.monotonic()

            if now - last_metrics >= self.settings.server_metric_interval_seconds:
                last_metrics = now
                self._safe_step("server_metrics", self._step_server_metrics)

            if now - last_discovery >= self.settings.discovery_interval_seconds:
                last_discovery = now
                self._safe_step("discovery", self._step_discovery)

            if now - last_latency >= self.settings.latency_interval_seconds:
                last_latency = now
                self._safe_step("latency", self._step_latency)

            if now - last_traffic_capture >= _TRAFFIC_CAPTURE_INTERVAL_SECONDS:
                last_traffic_capture = now
                self._safe_step("traffic_capture", self._step_traffic_capture)

            if now - last_retention >= 3600.0:
                last_retention = now
                self._safe_step("retention", self._step_retention)

            self._stop_event.wait(timeout=1.0)

    def _safe_step(self, name: str, fn) -> None:
        try:
            fn()
        except Exception as exc:
            logger.exception("Scheduler task %s failed: %s", name, exc)
            self.status_info["last_error"] = f"{name}: {exc}"

    def _step_server_metrics(self) -> None:
        db = self.db_manager.SessionLocal()
        try:
            snap = self.host_metrics.collect_and_store(db)
            self.status_info["last_server_metrics"] = snap.get("collected_at")
            self.ws_hub.emit_threadsafe("server_metrics", snap)
        finally:
            db.close()

    def _step_discovery(self) -> None:
        db = self.db_manager.SessionLocal()
        try:
            res = self.discovery_engine.run_scan(
                db,
                authorized_subnets=self.settings.authorized_subnets,
                methods=["arp"],
                enable_os_detection=self.settings.nmap_enable_os_detection,
                offline_grace_seconds=max(180, self.settings.discovery_interval_seconds * 3),
            )
            self.status_info["last_discovery"] = res
            self.ws_hub.emit_threadsafe("discovery_completed", res)
            for evt in res.get("events", []):
                self.ws_hub.emit_threadsafe("event_logged", evt)
        finally:
            db.close()

    def _step_latency(self) -> None:
        ctx = detect_network_context()
        db = self.db_manager.SessionLocal()
        try:
            samples = sample_devices_latency(db, gateway_ip=ctx.get("gateway_ip"))
            self.status_info["last_latency"] = len(samples)
            self.ws_hub.emit_threadsafe("latency_update", {"samples": samples})
        finally:
            db.close()

    def _step_traffic_capture(self) -> None:
        if not self._traffic_capture_lock.acquire(blocking=False):
            return
        self._traffic_capture_thread = threading.Thread(
            target=self._run_traffic_capture,
            name="netmon-traffic-capture",
            daemon=True,
        )
        try:
            self._traffic_capture_thread.start()
        except Exception:
            self._traffic_capture_lock.release()
            raise

    def _run_traffic_capture(self) -> None:
        db = None
        try:
            db = self.db_manager.SessionLocal()
            scope = get_or_create_scope(db, self.settings.authorized_subnets)
            if not scope.traffic_enabled:
                return
            result = self.tshark_service.capture_once(
                db,
                duration_seconds=4,
                authorized_subnets=self.settings.authorized_subnets,
            )
            self.status_info["last_traffic_capture"] = {
                "captured_at": time.time(),
                **result,
            }
            self.ws_hub.emit_threadsafe("traffic_capture_completed", result)
        except Exception as exc:
            logger.exception("Scheduled traffic capture failed: %s", exc)
            self.status_info["last_error"] = f"traffic_capture: {exc}"
            self.status_info["last_traffic_capture"] = {
                "captured_at": time.time(),
                "status": "error",
                "error": str(exc),
            }
        finally:
            try:
                if db is not None:
                    db.close()
            finally:
                self._traffic_capture_lock.release()

    def _step_retention(self) -> None:
        db = self.db_manager.SessionLocal()
        try:
            enforce_retention(
                db,
                data_retention_days=self.settings.data_retention_days,
                audit_retention_days=self.settings.audit_retention_days,
            )
        finally:
            db.close()
