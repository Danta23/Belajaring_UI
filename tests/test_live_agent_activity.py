"""Tests for live consented agent and browser activity snapshots."""

from datetime import datetime, timedelta, timezone

from agents.common.browser_receiver import BrowserVisitBuffer
from agents.common.foreground import ForegroundSessionTracker
from backend.models.schemas import ActiveApplicationIn, ActiveWebsiteIn


def test_foreground_tracker_keeps_live_session_start_across_history_flushes():
    start = datetime(2026, 12, 9, 10, 0, tzinfo=timezone.utc)
    tracker = ForegroundSessionTracker(lambda: ("Editor", "editor"))

    tracker.poll(now=start)
    snapshot = tracker.current_snapshot(now=start + timedelta(seconds=7))
    assert snapshot == {
        "app_name": "Editor",
        "start_time": start.isoformat(),
        "duration_seconds": 7.0,
        "is_foreground": True,
    }

    history = tracker.flush(now=start + timedelta(seconds=10))
    assert history[0]["duration_seconds"] == 10.0
    refreshed = tracker.current_snapshot(now=start + timedelta(seconds=12))
    assert refreshed is not None
    assert refreshed["start_time"] == start.isoformat()
    assert refreshed["duration_seconds"] == 12.0


def test_browser_active_snapshot_is_domain_only_and_clears_on_pause():
    buffer = BrowserVisitBuffer()
    buffer.enabled = True
    start = datetime.now(timezone.utc) - timedelta(seconds=5)

    assert buffer.set_active(
        {
            "active": True,
            "domain": "https://example.test/private/path?secret=1",
            "browser": "chromium",
            "start_time": start.isoformat(),
        }
    )
    snapshot = buffer.active_snapshot()

    assert snapshot is not None
    assert snapshot["domain"] == "example.test"
    assert "private" not in str(snapshot)
    assert snapshot["duration_seconds"] >= 5
    assert buffer.set_active({"active": False})
    assert buffer.active_snapshot() is None


def test_live_activity_payloads_validate_with_agent_telemetry_types():
    active_app = ActiveApplicationIn(
        app_name="Editor",
        start_time="2026-12-09T10:00:00Z",
        duration_seconds=10,
    )
    active_website = ActiveWebsiteIn(
        domain="example.test",
        browser="chromium",
        start_time="2026-12-09T10:00:00Z",
        duration_seconds=10,
    )

    assert active_app.app_name == "Editor"
    assert active_website.domain == "example.test"
