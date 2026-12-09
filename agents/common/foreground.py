"""Transparent, opt-in foreground application session tracker."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple


@dataclass
class ActiveSession:
    app_name: str
    executable_id: str
    start_time: datetime
    segment_start_time: datetime
    last_seen: datetime


ForegroundDetector = Callable[[], Optional[Tuple[str, str]]]
IdleDetector = Callable[[], float]


class ForegroundSessionTracker:
    """
    Tracks genuine foreground application focus sessions only.
    Never logs keystrokes, screenshots, or window document contents.
    """

    def __init__(
        self,
        foreground_fn: ForegroundDetector,
        idle_fn: Optional[IdleDetector] = None,
        idle_threshold_seconds: float = 180.0,
    ) -> None:
        self.foreground_fn = foreground_fn
        self.idle_fn = idle_fn
        self.idle_threshold_seconds = idle_threshold_seconds
        self._current: Optional[ActiveSession] = None
        self._completed: List[Dict[str, Any]] = []

    def poll(self, now: Optional[datetime] = None, paused: bool = False) -> None:
        ts = now or datetime.now(timezone.utc)
        if paused:
            self._close_current(ts)
            return

        if self.idle_fn is not None:
            try:
                idle_secs = self.idle_fn()
                if idle_secs >= self.idle_threshold_seconds:
                    self._close_current(ts)
                    return
            except Exception:
                pass

        detected = self.foreground_fn()
        if not detected:
            self._close_current(ts)
            return

        app_name, exe_id = detected
        app_name = app_name.strip()[:255]
        exe_id = exe_id.strip()[:255]
        if not app_name:
            self._close_current(ts)
            return

        if self._current is None:
            self._current = ActiveSession(
                app_name=app_name,
                executable_id=exe_id,
                start_time=ts,
                segment_start_time=ts,
                last_seen=ts,
            )
            return

        if self._current.app_name == app_name and self._current.executable_id == exe_id:
            self._current.last_seen = ts
            return

        self._close_current(ts)
        self._current = ActiveSession(
            app_name=app_name,
            executable_id=exe_id,
            start_time=ts,
            segment_start_time=ts,
            last_seen=ts,
        )

    def _close_current(self, end_ts: datetime) -> None:
        if self._current is None:
            return
        dur = max(
            0.0,
            (end_ts - self._current.segment_start_time).total_seconds(),
        )
        if dur >= 1.0:
            self._completed.append(
                {
                    "app_name": self._current.app_name,
                    "executable_id": self._current.executable_id,
                    "start_time": self._current.segment_start_time.isoformat(),
                    "end_time": end_ts.isoformat(),
                    "duration_seconds": round(dur, 2),
                    "is_foreground": True,
                }
            )
        self._current = None

    def flush(self, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
        """Close/split active session up to now and return completed slices."""
        ts = now or datetime.now(timezone.utc)
        if self._current is not None:
            current = self._current
            duration = max(
                0.0,
                (ts - current.segment_start_time).total_seconds(),
            )
            if duration >= 1.0:
                self._completed.append(
                    {
                        "app_name": current.app_name,
                        "executable_id": current.executable_id,
                        "start_time": current.segment_start_time.isoformat(),
                        "end_time": ts.isoformat(),
                        "duration_seconds": round(duration, 2),
                        "is_foreground": True,
                    }
                )
            current.segment_start_time = ts
            current.last_seen = ts
        out = list(self._completed)
        self._completed.clear()
        return out

    def current_snapshot(
        self, now: Optional[datetime] = None
    ) -> Optional[Dict[str, Any]]:
        """Return the consent-gated foreground app without closing its history segment."""
        if self._current is None:
            return None
        ts = now or datetime.now(timezone.utc)
        duration = max(0.0, (ts - self._current.start_time).total_seconds())
        return {
            "app_name": self._current.app_name,
            "start_time": self._current.start_time.isoformat(),
            "duration_seconds": round(duration, 1),
            "is_foreground": True,
        }
