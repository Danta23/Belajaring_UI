"""5, 6, 7: Application Analytics, Website Analytics, and Activity Timeline views."""

from __future__ import annotations

from datetime import datetime
import time
from typing import Any, Dict, List, Optional

from PyQt5 import QtCore, QtWidgets

from desktop.client import NetmonApiClient, run_async
from desktop.components import (
    BarChartWidget,
    DonutChartWidget,
    GlassCard,
    HeatmapWidget,
    LineChartWidget,
    SortableTable,
    StatCard,
)
from desktop.themes.engine import ThemePalette
from desktop.views.base import BaseView


def _fmt_dur(seconds: float) -> str:
    mins = int(round((seconds or 0.0) / 60.0))
    hrs, rem = divmod(mins, 60)
    return f"{hrs}h {rem}m" if hrs else f"{rem}m"


def _fmt_active_dur(seconds: float) -> str:
    seconds = max(0, int(seconds))
    mins, secs = divmod(seconds, 60)
    return f"{mins}m {secs}s" if mins else f"{secs}s"


def _short_timestamp(value: Any) -> str:
    return str(value or "").replace("T", " ")[:19]


def _activity_pairing_guidance(
    devices: List[Dict[str, Any]], consent_field: str, activity_name: str
) -> str:
    paired = [device for device in devices if device.get("agent_paired")]
    if not paired:
        return (
            f"No {activity_name} data source is paired. Open Devices, choose "
            "Pair Endpoint Agent, and opt in to this activity."
        )
    if not any(device.get(consent_field) for device in paired):
        return (
            f"Paired agents are present, but {activity_name} tracking is not enabled. "
            "Enable its consent in the device settings."
        )
    return ""


class ApplicationAnalyticsView(BaseView):
    """5. Foreground Application Usage Statistics & Rankings."""

    def __init__(self, api: NetmonApiClient, palette: ThemePalette, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(api, palette, parent)
        hdr = QtWidgets.QHBoxLayout()
        t = QtWidgets.QLabel("Application Usage Analytics")
        t.setObjectName("SectionTitle")
        hdr.addWidget(t, 1)
        btn_csv = QtWidgets.QPushButton("Export CSV")
        btn_csv.clicked.connect(lambda: self._export("csv"))
        btn_json = QtWidgets.QPushButton("Export JSON")
        btn_json.clicked.connect(lambda: self._export("json"))
        hdr.addWidget(btn_csv)
        hdr.addWidget(btn_json)
        self.page_layout.addLayout(hdr)

        self.lbl_consent = QtWidgets.QLabel(
            "Foreground app names come from paired agents with application monitoring explicitly enabled; "
            "Wireshark cannot identify which app is in the foreground. This view refreshes when those agents sync."
        )
        self.lbl_consent.setObjectName("MutedText")
        self.lbl_consent.setWordWrap(True)
        self.page_layout.addWidget(self.lbl_consent)

        filt = GlassCard()
        f_row = QtWidgets.QHBoxLayout()
        self.cmb_device = QtWidgets.QComboBox()
        self.cmb_device.addItem("All Authorized Devices", None)
        self.cmb_period = QtWidgets.QComboBox()
        self.cmb_period.addItems(["day", "week", "month"])
        self.cmb_period.setCurrentText("week")
        self.ed_app = QtWidgets.QLineEdit()
        self.ed_app.setPlaceholderText("Filter application name...")
        btn_go = QtWidgets.QPushButton("Apply Filters")
        btn_go.setObjectName("PrimaryButton")
        btn_go.clicked.connect(self.refresh)
        f_row.addWidget(self.cmb_device)
        f_row.addWidget(self.cmb_period)
        f_row.addWidget(self.ed_app, 1)
        f_row.addWidget(btn_go)
        filt.body_layout().addLayout(f_row)
        self.page_layout.addWidget(filt)

        live_card = GlassCard(
            "Live Foreground Applications (Consent-Enabled Endpoint Agents)"
        )
        self.lbl_live_status = QtWidgets.QLabel(
            "Waiting for an authorized agent sync. App monitoring must be enabled for the paired device."
        )
        self.lbl_live_status.setObjectName("MutedText")
        live_card.body_layout().addWidget(self.lbl_live_status)
        self.tbl_live = SortableTable(
            [
                ("device_name", "Device"),
                ("app_name", "Foreground App"),
                ("start_time", "Started"),
                ("duration_seconds", "Active For"),
                ("last_sync", "Last Agent Sync"),
            ]
        )
        self.tbl_live.setMinimumHeight(130)
        live_card.body_layout().addWidget(self.tbl_live)
        self.page_layout.addWidget(live_card)
        self.lbl_empty_data = QtWidgets.QLabel()
        self.lbl_empty_data.setObjectName("MutedText")
        self.lbl_empty_data.setWordWrap(True)
        self.lbl_empty_data.hide()
        self.page_layout.addWidget(self.lbl_empty_data)
        self._live_by_device: Dict[int, Dict[str, Any]] = {}
        self._analytics_request_in_flight = False
        self._analytics_refresh_pending = False
        self._devices_loaded = False
        self._activity_devices: List[Dict[str, Any]] = []
        self._history_has_data = False
        self._refresh_timer = QtCore.QTimer(self)
        self._refresh_timer.setSingleShot(True)
        self._refresh_timer.setInterval(250)
        self._refresh_timer.timeout.connect(self._run_refresh)
        self._live_refresh_timer = QtCore.QTimer(self)
        self._live_refresh_timer.setInterval(1000)
        self._live_refresh_timer.timeout.connect(self._refresh_live_activity)
        self._live_refresh_timer.start()

        kpis = QtWidgets.QHBoxLayout()
        self.kpi_total = StatCard("Total Foreground Usage", "0m")
        self.kpi_avg = StatCard("Average Daily Usage", "0m")
        self.kpi_top = StatCard("Most-Used Application", "--")
        for c in (self.kpi_total, self.kpi_avg, self.kpi_top):
            kpis.addWidget(c)
        self.page_layout.addLayout(kpis)

        charts = QtWidgets.QHBoxLayout()
        c_bar = GlassCard("Most-Used Applications")
        self.chart_bar = BarChartWidget()
        self.chart_bar.set_palette(palette)
        c_bar.body_layout().addWidget(self.chart_bar)

        c_line = GlassCard("Daily Foreground Usage Trend (Minutes)")
        self.chart_line = LineChartWidget()
        self.chart_line.set_palette(palette)
        c_line.body_layout().addWidget(self.chart_line)
        charts.addWidget(c_bar, 1)
        charts.addWidget(c_line, 1)
        self.page_layout.addLayout(charts)

        self.tbl_rankings = SortableTable(
            [
                ("app_name", "Application"),
                ("daily_seconds", "Daily Usage"),
                ("weekly_seconds", "Weekly Usage"),
                ("monthly_seconds", "Monthly Usage"),
                ("session_count", "Sessions"),
            ]
        )
        self.tbl_rankings.setMinimumHeight(210)
        self.tbl_sessions = SortableTable(
            [
                ("device_name", "Device"),
                ("app_name", "Application"),
                ("start_time", "Start"),
                ("duration_seconds", "Duration"),
                ("source", "Source"),
            ]
        )
        self.tbl_sessions.setMinimumHeight(190)
        card_r = GlassCard("Application Rankings (Most & Least Used)")
        card_r.body_layout().addWidget(self.tbl_rankings)
        card_s = GlassCard("Individual Foreground Session History")
        card_s.body_layout().addWidget(self.tbl_sessions)
        self.page_layout.addWidget(card_r)
        self.page_layout.addWidget(card_s)

    def on_theme_changed(self, palette: ThemePalette) -> None:
        self.chart_bar.set_palette(palette)
        self.chart_line.set_palette(palette)

    def refresh(self) -> None:
        self._refresh_timer.start()

    def _run_refresh(self) -> None:
        if self._analytics_request_in_flight:
            self._analytics_refresh_pending = True
            return
        self._analytics_request_in_flight = True
        if not self._devices_loaded:
            run_async(
                lambda: self.api.list_devices(page_size=200),
                on_success=self._populate_devices,
                on_error=lambda err: self.status_message.emit(
                    f"Device list refresh failed: {err}"
                ),
            )
        params = {
            "device_id": self.cmb_device.currentData(),
            "period": self.cmb_period.currentText(),
            "app": self.ed_app.text().strip() or None,
        }
        run_async(
            lambda: self.api.get_application_analytics(**params),
            on_success=self._apply_data,
            on_error=self._on_analytics_error,
        )

    def _populate_devices(self, res: Dict[str, Any]) -> None:
        self._devices_loaded = True
        self._activity_devices = res.get("items", [])
        cur = self.cmb_device.currentData()
        self.cmb_device.blockSignals(True)
        self.cmb_device.clear()
        self.cmb_device.addItem("All Authorized Devices", None)
        for d in res.get("items", []):
            self.cmb_device.addItem(f"{d['display_name']} ({d.get('ipv4') or d['id']})", d["id"])
        idx = self.cmb_device.findData(cur)
        if idx >= 0:
            self.cmb_device.setCurrentIndex(idx)
        self.cmb_device.blockSignals(False)
        self._update_empty_data_message()
        self._render_live_activity()

    def apply_live_activity(self, data: Dict[str, Any]) -> None:
        device_id = data.get("device_id")
        if not isinstance(device_id, int):
            return
        active = data.get("active_application")
        if isinstance(active, dict) and active.get("app_name"):
            self._live_by_device[device_id] = {
                "device_name": data.get("device_name") or f"Device #{device_id}",
                "app_name": active["app_name"],
                "start_time": _short_timestamp(active.get("start_time")),
                "duration_seconds": float(active.get("duration_seconds") or 0),
                "last_sync": _short_timestamp(data.get("synced_at")),
                "_received_at": time.monotonic(),
            }
        else:
            self._live_by_device.pop(device_id, None)
        self._render_live_activity()

    def _expire_live_activity(self) -> None:
        now = time.monotonic()
        expired = [
            device_id
            for device_id, row in self._live_by_device.items()
            if now - row["_received_at"] > 90
        ]
        for device_id in expired:
            self._live_by_device.pop(device_id, None)
        if expired:
            self._render_live_activity()

    def _refresh_live_activity(self) -> None:
        self._expire_live_activity()
        if self._live_by_device:
            self._render_live_activity()

    def _render_live_activity(self) -> None:
        now = time.monotonic()
        rows = []
        for row in self._live_by_device.values():
            visible = {key: value for key, value in row.items() if not key.startswith("_")}
            visible["duration_seconds"] = max(
                0.0,
                float(row["duration_seconds"])
                + now
                - row["_received_at"],
            )
            rows.append(visible)
        rows.sort(key=lambda row: row["device_name"].lower())
        self.tbl_live.set_rows(
            rows,
            formatters={
                "duration_seconds": lambda value, _row: _fmt_active_dur(
                    float(value or 0)
                )
            },
        )
        self.lbl_live_status.setText(
            f"Live agent updates · {len(rows)} active device(s)"
            if rows
            else self._source_guidance()
        )

    def _source_guidance(self) -> str:
        if not self._devices_loaded:
            return "Checking paired agents and application consent…"
        return _activity_pairing_guidance(
            self._activity_devices, "monitoring_app_enabled", "application"
        ) or "No current foreground app. Check that a consent-enabled agent is online and syncing."

    def _update_empty_data_message(self) -> None:
        if self._history_has_data:
            self.lbl_empty_data.hide()
            return
        if not self._devices_loaded:
            message = "No application sessions in this period yet. Checking paired agents and consent…"
        else:
            message = _activity_pairing_guidance(
                self._activity_devices, "monitoring_app_enabled", "application"
            ) or "No application history in this period yet. Keep the consent-enabled agent online; sessions are added as it syncs."
        self.lbl_empty_data.setText(message)
        self.lbl_empty_data.show()

    def _on_analytics_error(self, error: str) -> None:
        self.status_message.emit(f"Application analytics refresh failed: {error}")
        self._finish_analytics_refresh()

    def _finish_analytics_refresh(self) -> None:
        self._analytics_request_in_flight = False
        if self._analytics_refresh_pending:
            self._analytics_refresh_pending = False
            self._refresh_timer.start()

    def _apply_data(self, data: Dict[str, Any]) -> None:
        rankings = data.get("rankings", [])
        self._history_has_data = bool(rankings or data.get("sessions"))
        self._update_empty_data_message()
        self.kpi_total.set_value(_fmt_dur(data.get("total_foreground_seconds", 0.0)), f"Period: {data.get('period')}")
        self.kpi_avg.set_value(_fmt_dur(data.get("average_daily_seconds", 0.0)), "Daily average")
        if rankings:
            self.kpi_top.set_value(rankings[0]["app_name"], _fmt_dur(rankings[0]["total_seconds"]))
        else:
            self.kpi_top.set_value("--", "No foreground sessions recorded")

        self.chart_bar.set_items([(r["app_name"], r["total_seconds"], _fmt_dur(r["total_seconds"])) for r in rankings])
        trend = data.get("daily_trend", [])
        self.chart_line.set_data(
            [t["date"] for t in trend],
            [("Minutes", [round(t["seconds"] / 60.0, 1) for t in trend], self._palette.accent)],
            unit="m",
        )
        fmt_dur = lambda v, _r: _fmt_dur(float(v or 0))
        self.tbl_rankings.set_rows(
            rankings,
            formatters={"daily_seconds": fmt_dur, "weekly_seconds": fmt_dur, "monthly_seconds": fmt_dur},
        )
        self.tbl_sessions.set_rows(
            data.get("sessions", []),
            formatters={"duration_seconds": fmt_dur, "start_time": lambda v, _r: str(v)[:19].replace("T", " ")},
        )
        self._finish_analytics_refresh()

    def _export(self, fmt: str) -> None:
        path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Export Application Stats", f"netmon_apps.{fmt}", f"*.{fmt}")
        if not path:
            return
        run_async(
            lambda: self.api.export_dataset("applications", fmt=fmt, device_id=self.cmb_device.currentData(), period=self.cmb_period.currentText()),
            on_success=lambda text: (open(path, "w", encoding="utf-8").write(text), self.status_message.emit(f"Exported to {path}")),
        )


class WebsiteAnalyticsView(BaseView):
    """6. Website Domain Analytics (domain-only extension stats vs DNS estimates)."""

    def __init__(self, api: NetmonApiClient, palette: ThemePalette, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(api, palette, parent)
        hdr = QtWidgets.QHBoxLayout()
        t = QtWidgets.QLabel("Website Domain Analytics")
        t.setObjectName("SectionTitle")
        hdr.addWidget(t, 1)
        btn_csv = QtWidgets.QPushButton("Export CSV")
        btn_csv.clicked.connect(lambda: self._export("csv"))
        btn_json = QtWidgets.QPushButton("Export JSON")
        btn_json.clicked.connect(lambda: self._export("json"))
        hdr.addWidget(btn_csv)
        hdr.addWidget(btn_json)
        self.page_layout.addLayout(hdr)

        self.lbl_privacy = QtWidgets.QLabel(
            "Domain-only browser activity comes from consent-enabled agents/extensions and refreshes on sync. "
            "TShark DNS estimates appear below when scoped metadata capture is enabled; encrypted DNS/VPNs "
            "may hide them. Netmon_UI never collects URL paths, query terms, cookies, or page contents."
        )
        self.lbl_privacy.setObjectName("MutedText")
        self.lbl_privacy.setWordWrap(True)
        self.page_layout.addWidget(self.lbl_privacy)

        live_card = GlassCard(
            "Live Website Activity (Domain-Only, Consent-Enabled Browser Extension)"
        )
        self.lbl_live_status = QtWidgets.QLabel(
            "Waiting for an authorized browser activity update. Only the active domain is shown."
        )
        self.lbl_live_status.setObjectName("MutedText")
        live_card.body_layout().addWidget(self.lbl_live_status)
        self.tbl_live = SortableTable(
            [
                ("device_name", "Device"),
                ("domain", "Active Domain"),
                ("browser", "Browser"),
                ("start_time", "Started"),
                ("duration_seconds", "Active For"),
                ("last_sync", "Last Agent Sync"),
            ]
        )
        self.tbl_live.setMinimumHeight(130)
        live_card.body_layout().addWidget(self.tbl_live)
        self.page_layout.addWidget(live_card)
        self.lbl_empty_data = QtWidgets.QLabel()
        self.lbl_empty_data.setObjectName("MutedText")
        self.lbl_empty_data.setWordWrap(True)
        self.lbl_empty_data.hide()
        self.page_layout.addWidget(self.lbl_empty_data)
        self._live_by_device: Dict[int, Dict[str, Any]] = {}
        self._devices_loaded = False
        self._activity_devices: List[Dict[str, Any]] = []
        self._history_has_data = False
        self._analytics_request_in_flight = False
        self._analytics_refresh_pending = False
        self._refresh_timer = QtCore.QTimer(self)
        self._refresh_timer.setSingleShot(True)
        self._refresh_timer.setInterval(250)
        self._refresh_timer.timeout.connect(self._run_refresh)
        self._live_refresh_timer = QtCore.QTimer(self)
        self._live_refresh_timer.setInterval(1000)
        self._live_refresh_timer.timeout.connect(self._refresh_live_activity)
        self._live_refresh_timer.start()

        filt = GlassCard()
        f_row = QtWidgets.QHBoxLayout()
        self.cmb_period = QtWidgets.QComboBox()
        self.cmb_period.addItems(["day", "week", "month"])
        self.cmb_period.setCurrentText("week")
        self.ed_domain = QtWidgets.QLineEdit()
        self.ed_domain.setPlaceholderText("Filter domain...")
        self.ed_browser = QtWidgets.QLineEdit()
        self.ed_browser.setPlaceholderText("Browser (chromium, firefox...)")
        self.ed_category = QtWidgets.QLineEdit()
        self.ed_category.setPlaceholderText("Category...")
        btn_go = QtWidgets.QPushButton("Apply Filters")
        btn_go.setObjectName("PrimaryButton")
        btn_go.clicked.connect(self.refresh)
        f_row.addWidget(self.cmb_period)
        f_row.addWidget(self.ed_domain, 1)
        f_row.addWidget(self.ed_browser)
        f_row.addWidget(self.ed_category)
        f_row.addWidget(btn_go)
        filt.body_layout().addLayout(f_row)
        self.page_layout.addWidget(filt)

        charts = QtWidgets.QHBoxLayout()
        c_bar = GlassCard("Top Website Domains (Active Duration)")
        self.chart_bar = BarChartWidget()
        self.chart_bar.set_palette(palette)
        c_bar.body_layout().addWidget(self.chart_bar)

        c_browser = GlassCard("Usage by Browser")
        self.chart_browser = DonutChartWidget("Browsers")
        self.chart_browser.set_palette(palette)
        c_browser.body_layout().addWidget(self.chart_browser)

        c_cat = GlassCard("Website Categories")
        self.chart_cat = DonutChartWidget("Categories")
        self.chart_cat.set_palette(palette)
        c_cat.body_layout().addWidget(self.chart_cat)

        charts.addWidget(c_bar, 2)
        charts.addWidget(c_browser, 1)
        charts.addWidget(c_cat, 1)
        self.page_layout.addLayout(charts)

        self.tbl_domains = SortableTable(
            [
                ("domain", "Domain"),
                ("category", "Category"),
                ("visits", "Visits"),
                ("active_duration_seconds", "Active Duration"),
                ("daily_seconds", "Daily"),
                ("weekly_seconds", "Weekly"),
                ("browsers", "Browsers"),
            ]
        )
        self.tbl_domains.setMinimumHeight(210)
        self.tbl_dns = SortableTable(
            [("domain", "DNS Queried Domain"), ("query_count", "Queries"), ("source", "Provenance"), ("confidence", "Confidence")]
        )
        self.tbl_dns.setMinimumHeight(160)

        c_d = GlassCard("Authorized Browser Domain Rankings")
        c_d.body_layout().addWidget(self.tbl_domains)
        c_dns = GlassCard(
            "DNS Query Volume Estimates (Distinct from Browser Extension Telemetry)"
        )
        self.chart_dns = BarChartWidget()
        self.chart_dns.set_palette(palette)
        c_dns.body_layout().addWidget(self.chart_dns)
        c_dns.body_layout().addWidget(self.tbl_dns)
        self.page_layout.addWidget(c_d)
        self.page_layout.addWidget(c_dns)

    def on_theme_changed(self, palette: ThemePalette) -> None:
        self.chart_bar.set_palette(palette)
        self.chart_browser.set_palette(palette)
        self.chart_cat.set_palette(palette)
        self.chart_dns.set_palette(palette)

    def refresh(self) -> None:
        self._refresh_timer.start()

    def _run_refresh(self) -> None:
        if self._analytics_request_in_flight:
            self._analytics_refresh_pending = True
            return
        self._analytics_request_in_flight = True
        if not self._devices_loaded:
            run_async(
                lambda: self.api.list_devices(page_size=200),
                on_success=self._populate_activity_devices,
                on_error=lambda _err: None,
            )
        params = {
            "period": self.cmb_period.currentText(),
            "domain": self.ed_domain.text().strip() or None,
            "browser": self.ed_browser.text().strip() or None,
            "category": self.ed_category.text().strip() or None,
        }
        run_async(
            lambda: self.api.get_website_analytics(**params),
            on_success=self._apply_data,
            on_error=self._on_analytics_error,
        )

    def _populate_activity_devices(self, res: Dict[str, Any]) -> None:
        self._activity_devices = res.get("items", [])
        self._devices_loaded = True
        self._update_empty_data_message()
        self._render_live_activity()

    def apply_live_activity(self, data: Dict[str, Any]) -> None:
        device_id = data.get("device_id")
        if not isinstance(device_id, int):
            return
        active_websites = data.get("active_websites")
        if not isinstance(active_websites, list):
            return
        self._live_by_device.pop(device_id, None)
        if active_websites:
            active = active_websites[0]
            if not isinstance(active, dict) or not active.get("domain"):
                return
            self._live_by_device[device_id] = {
                "device_name": data.get("device_name") or f"Device #{device_id}",
                "domain": active["domain"],
                "browser": active.get("browser") or "unknown",
                "start_time": _short_timestamp(active.get("start_time")),
                "duration_seconds": float(active.get("duration_seconds") or 0),
                "last_sync": _short_timestamp(data.get("synced_at")),
                "_received_at": time.monotonic(),
            }
        self._render_live_activity()

    def _expire_live_activity(self) -> None:
        now = time.monotonic()
        expired = [
            device_id
            for device_id, row in self._live_by_device.items()
            if now - row["_received_at"] > 90
        ]
        for device_id in expired:
            self._live_by_device.pop(device_id, None)
        if expired:
            self._render_live_activity()

    def _refresh_live_activity(self) -> None:
        self._expire_live_activity()
        if self._live_by_device:
            self._render_live_activity()

    def _render_live_activity(self) -> None:
        now = time.monotonic()
        rows = []
        for row in self._live_by_device.values():
            visible = {key: value for key, value in row.items() if not key.startswith("_")}
            visible["duration_seconds"] = max(
                0.0,
                float(row["duration_seconds"])
                + now
                - row["_received_at"],
            )
            rows.append(visible)
        rows.sort(key=lambda row: row["device_name"].lower())
        self.tbl_live.set_rows(
            rows,
            formatters={
                "duration_seconds": lambda value, _row: _fmt_active_dur(
                    float(value or 0)
                )
            },
        )
        self.lbl_live_status.setText(
            f"Live browser updates · {len(rows)} active device(s)"
            if rows
            else self._source_guidance()
        )

    def _source_guidance(self) -> str:
        if not self._devices_loaded:
            return "Checking paired agents and website-tracking consent…"
        return _activity_pairing_guidance(
            self._activity_devices, "monitoring_web_enabled", "website"
        ) or "No current website activity. Check that the browser extension and consent-enabled agent are online and syncing."

    def _update_empty_data_message(self) -> None:
        if self._history_has_data:
            self.lbl_empty_data.hide()
            return
        if not self._devices_loaded:
            message = "No browser visits in this period yet. Checking paired agents and consent…"
        else:
            message = _activity_pairing_guidance(
                self._activity_devices, "monitoring_web_enabled", "website"
            ) or "No browser visit history in this period yet. Confirm the supported browser extension is enabled. DNS estimates below are separate from confirmed visits."
        self.lbl_empty_data.setText(message)
        self.lbl_empty_data.show()

    def _on_analytics_error(self, error: str) -> None:
        self.status_message.emit(f"Website analytics refresh failed: {error}")
        self._finish_analytics_refresh()

    def _finish_analytics_refresh(self) -> None:
        self._analytics_request_in_flight = False
        if self._analytics_refresh_pending:
            self._analytics_refresh_pending = False
            self._refresh_timer.start()

    def _apply_data(self, data: Dict[str, Any]) -> None:
        if data.get("privacy_notice"):
            self.lbl_privacy.setText(data["privacy_notice"])
        rankings = data.get("rankings", [])
        self._history_has_data = bool(rankings)
        self._update_empty_data_message()
        self.chart_bar.set_items(
            [(r["domain"], r["active_duration_seconds"], f"{r['visits']}v / {_fmt_dur(r['active_duration_seconds'])}") for r in rankings]
        )
        by_b = data.get("by_browser", [])
        self.chart_browser.set_slices(
            [(b["browser"], b["active_duration_seconds"]) for b in by_b],
            str(len(by_b)),
            "Browsers",
        )
        by_c = data.get("by_category", [])
        self.chart_cat.set_slices(
            [(c["category"], c["active_duration_seconds"]) for c in by_c],
            str(data.get("total_visits", 0)),
            "Visits",
        )
        fmt_d = lambda v, _r: _fmt_dur(float(v or 0))
        self.tbl_domains.set_rows(
            rankings,
            formatters={
                "active_duration_seconds": fmt_d,
                "daily_seconds": fmt_d,
                "weekly_seconds": fmt_d,
                "browsers": lambda v, _r: ", ".join(v or []),
            },
        )
        dns_estimates = data.get("dns_estimates", [])
        self.chart_dns.set_items(
            [
                (
                    item["domain"],
                    float(item["query_count"]),
                    f"{item['query_count']} DNS queries (estimate)",
                )
                for item in dns_estimates
            ]
        )
        self.tbl_dns.set_rows(dns_estimates)
        self._finish_analytics_refresh()

    def _export(self, fmt: str) -> None:
        path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Export Website Stats", f"netmon_websites.{fmt}", f"*.{fmt}")
        if not path:
            return
        run_async(
            lambda: self.api.export_dataset("websites", fmt=fmt, period=self.cmb_period.currentText()),
            on_success=lambda text: (open(path, "w", encoding="utf-8").write(text), self.status_message.emit(f"Exported to {path}")),
        )


class ActivityTimelineView(BaseView):
    """7. Unified Per-Device & Network Activity Timeline + 7x24 Heatmap."""

    def __init__(self, api: NetmonApiClient, palette: ThemePalette, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(api, palette, parent)
        t = QtWidgets.QLabel("Activity Timeline & Heatmap")
        t.setObjectName("SectionTitle")
        self.page_layout.addWidget(t)

        hm_card = GlassCard("Weekly Activity Heatmap (7 Days × 24 Hours)")
        self.heatmap = HeatmapWidget()
        self.heatmap.set_palette(palette)
        hm_card.body_layout().addWidget(self.heatmap)
        self.page_layout.addWidget(hm_card)

        tl_card = GlassCard("Chronological Activity & Event Stream")
        self.tbl = SortableTable(
            [("timestamp", "Timestamp"), ("kind", "Category"), ("title", "Activity"), ("detail", "Details")]
        )
        self.tbl.setMinimumHeight(340)
        tl_card.body_layout().addWidget(self.tbl)
        self.page_layout.addWidget(tl_card, 1)

    def on_theme_changed(self, palette: ThemePalette) -> None:
        self.heatmap.set_palette(palette)

    def refresh(self) -> None:
        def _work():
            apps = self.api.get_application_analytics(period="week")
            events = self.api.list_events(limit=150)
            return apps, events

        run_async(_work, on_success=self._apply)

    def _apply(self, payload: tuple[Dict[str, Any], Dict[str, Any]]) -> None:
        apps, events = payload
        grid = [[0.0] * 24 for _ in range(7)]
        rows: List[Dict[str, Any]] = []

        for s in apps.get("sessions", []):
            ts = str(s.get("start_time", ""))
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                grid[dt.weekday()][dt.hour] += float(s.get("duration_seconds", 0.0)) / 60.0
            except ValueError:
                pass
            rows.append(
                {
                    "timestamp": ts[:19].replace("T", " "),
                    "kind": "Application",
                    "title": f"{s.get('device_name')}: {s.get('app_name')}",
                    "detail": _fmt_dur(s.get("duration_seconds", 0.0)),
                }
            )

        for e in events.get("items", []):
            ts = str(e.get("created_at", ""))
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                grid[dt.weekday()][dt.hour] += 1.0
            except ValueError:
                pass
            rows.append(
                {
                    "timestamp": ts[:19].replace("T", " "),
                    "kind": e.get("event_type", "event"),
                    "title": e.get("title", ""),
                    "detail": e.get("message", ""),
                }
            )

        rows.sort(key=lambda r: r["timestamp"], reverse=True)
        self.heatmap.set_matrix(grid)
        self.tbl.set_rows(rows[:300])
