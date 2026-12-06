"""Background Qt worker pool and WebSocket listener (never blocks GUI thread)."""

from __future__ import annotations

import json
import ssl
from typing import Any, Callable, Optional

from PyQt5 import QtCore
from websockets.sync.client import connect as ws_connect


class WorkerSignals(QtCore.QObject):
    finished = QtCore.pyqtSignal(object)
    error = QtCore.pyqtSignal(str)


class AsyncTaskRunnable(QtCore.QRunnable):
    """Executes a callable in QThreadPool and delivers results on the Qt main thread."""

    def __init__(self, fn: Callable[[], Any]) -> None:
        super().__init__()
        self.fn = fn
        self.signals = WorkerSignals()
        self.setAutoDelete(True)

    def run(self) -> None:
        try:
            result = self.fn()
            try:
                self.signals.finished.emit(result)
            except RuntimeError:
                pass
        except Exception as exc:
            try:
                self.signals.error.emit(str(exc))
            except RuntimeError:
                pass


def run_async(
    fn: Callable[[], Any],
    on_success: Optional[Callable[[Any], None]] = None,
    on_error: Optional[Callable[[str], None]] = None,
) -> AsyncTaskRunnable:
    """Schedule fn on QThreadPool without blocking the GUI thread."""
    task = AsyncTaskRunnable(fn)
    if on_success:
        task.signals.finished.connect(on_success)
    if on_error:
        task.signals.error.connect(on_error)
    QtCore.QThreadPool.globalInstance().start(task)
    return task


class RealtimeWebSocketWorker(QtCore.QThread):
    """Maintains an authenticated WebSocket stream with automatic backoff."""

    event_received = QtCore.pyqtSignal(dict)
    state_changed = QtCore.pyqtSignal(bool, str)

    def __init__(self, url_provider: Callable[[], str], verify_tls: bool = True) -> None:
        super().__init__()
        self._url_provider = url_provider
        self._verify_tls = verify_tls
        self._running = True

    def stop(self) -> None:
        self._running = False
        self.requestInterruption()
        self.wait(1500)

    def run(self) -> None:
        while self._running and not self.isInterruptionRequested():
            url = self._url_provider()
            if "token=" not in url or url.endswith("token="):
                self.state_changed.emit(False, "Unauthenticated")
                self.msleep(1500)
                continue

            ssl_ctx = None
            if url.startswith("wss://") and not self._verify_tls:
                ssl_ctx = ssl._create_unverified_context()

            try:
                with ws_connect(url, ssl_context=ssl_ctx, open_timeout=5, close_timeout=2) as ws:
                    self.state_changed.emit(True, "Live WebSocket Connected")
                    while self._running and not self.isInterruptionRequested():
                        try:
                            raw = ws.recv(timeout=2.0)
                            if raw:
                                data = json.loads(raw)
                                self.event_received.emit(data)
                        except TimeoutError:
                            ws.send("ping")
            except Exception as exc:
                self.state_changed.emit(False, f"Reconnecting ({type(exc).__name__})")
                self.msleep(3000)
