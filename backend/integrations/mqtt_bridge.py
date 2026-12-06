"""Optional MQTT subscriber bridge for authorized endpoint agent telemetry."""

from __future__ import annotations

import hmac
import json
import logging
from typing import Callable, Optional

import paho.mqtt.client as mqtt

from backend.config import BackendSettings
from backend.database.engine import DatabaseManager
from backend.models.orm import Device
from backend.models.schemas import AgentTelemetryPayload
from backend.security.auth import hash_opaque_token

logger = logging.getLogger("netmon.mqtt")


class MqttTelemetryBridge:
    """Subscribes to netmon/agents/+/telemetry when explicitly enabled."""

    def __init__(
        self,
        settings: BackendSettings,
        db_manager: DatabaseManager,
        ingest_fn: Callable,
    ) -> None:
        self.settings = settings
        self.db_manager = db_manager
        self.ingest_fn = ingest_fn
        self._client: Optional[mqtt.Client] = None
        self.connected: bool = False

    def start(self) -> None:
        if not self.settings.mqtt_enabled:
            return
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="netmon-backend")
        if self.settings.mqtt_tls:
            client.tls_set()
        client.on_connect = self._on_connect
        client.on_message = self._on_message
        try:
            client.connect(self.settings.mqtt_broker, self.settings.mqtt_port, keepalive=60)
            client.loop_start()
            self._client = client
        except Exception as exc:
            logger.warning("MQTT connection deferred/unavailable: %s", exc)

    def stop(self) -> None:
        if self._client:
            try:
                self._client.loop_stop()
                self._client.disconnect()
            except Exception:
                pass
            self.connected = False

    def _on_connect(self, client, _userdata, _flags, reason_code, _properties=None) -> None:
        self.connected = reason_code == 0
        if self.connected:
            client.subscribe("netmon/agents/+/telemetry", qos=1)

    def _on_message(self, _client, _userdata, msg: mqtt.MQTTMessage) -> None:
        parts = msg.topic.split("/")
        if len(parts) != 4:
            return
        agent_id = parts[2]
        try:
            raw = json.loads(msg.payload.decode("utf-8"))
            token = raw.pop("agent_token", "")
            payload = AgentTelemetryPayload(**raw)
        except Exception as exc:
            logger.debug("Invalid MQTT payload on %s: %s", msg.topic, exc)
            return

        db = self.db_manager.SessionLocal()
        try:
            device = (
                db.query(Device)
                .filter(Device.agent_id == agent_id, Device.agent_paired.is_(True))
                .first()
            )
            if not device or not device.agent_token_hash:
                return
            if not hmac.compare_digest(hash_opaque_token(token), device.agent_token_hash):
                return
            self.ingest_fn(db, device, payload)
        finally:
            db.close()
