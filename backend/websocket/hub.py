"""Thread-safe WebSocket connection manager and event hub."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import WebSocket


class WebSocketHub:
    """Broadcasts real-time monitoring events to authenticated WebSocket clients."""

    def __init__(self) -> None:
        self._connections: Dict[WebSocket, tuple[int, bool]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._lock = asyncio.Lock()

    def attach_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, websocket: WebSocket, user_id: int, is_admin: bool) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections[websocket] = (user_id, is_admin)

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self._connections.pop(websocket, None)

    @property
    def client_count(self) -> int:
        return len(self._connections)

    async def broadcast(self, event_type: str, payload: Dict[str, Any]) -> None:
        async with self._lock:
            targets = list(self._connections.items())
        stale: list[WebSocket] = []
        for ws, (user_id, is_admin) in targets:
            is_private_agent_event = event_type == "agent_telemetry"
            if not is_admin and (
                not is_private_agent_event
                or payload.get("_owner_user_id") != user_id
            ):
                continue
            event_data = {
                key: value for key, value in payload.items() if key != "_owner_user_id"
            }
            message = json.dumps(
                {
                    "type": event_type,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "data": event_data,
                },
                default=str,
            )
            try:
                await ws.send_text(message)
            except Exception:
                stale.append(ws)
        if stale:
            async with self._lock:
                for ws in stale:
                    self._connections.pop(ws, None)

    def emit_threadsafe(self, event_type: str, payload: Dict[str, Any]) -> None:
        """Schedule a broadcast safely from a synchronous background worker thread."""
        if self._loop is None or self._loop.is_closed():
            return
        try:
            asyncio.run_coroutine_threadsafe(
                self.broadcast(event_type, payload),
                self._loop,
            )
        except RuntimeError:
            pass
