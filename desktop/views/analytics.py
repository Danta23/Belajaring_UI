"""5, 6, 7: Application Analytics, Website Analytics, and Activity Timeline views."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from PyQt5 import QtWidgets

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
        run_async(lambda: self.api.list_devices(page_size=200), on_success=self._populate_devices)
        params = {
            "device_id": self.cmb_device.currentData(),
            "period": self.cmb_period.currentText(),
            "app": self.ed_app.text().strip() or None,
        }
        run_async(lambda: self.api.get_application_analytics(**params), on_success=self._apply_data)

    def _populate_devices(self, res: Dict[str, Any]) -> None:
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

    def _apply_data(self, data: Dict[str, Any]) -> None:
        rankings = data.get("rankings", [])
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
        params = {
            "period": self.cmb_period.currentText(),
            "domain": self.ed_domain.text().strip() or None,
            "browser": self.ed_browser.text().strip() or None,
            "category": self.ed_category.text().strip() or None,
        }
        run_async(lambda: self.api.get_website_analytics(**params), on_success=self._apply_data)

    def _apply_data(self, data: Dict[str, Any]) -> None:
        if data.get("privacy_notice"):
            self.lbl_privacy.setText(data["privacy_notice"])
        rankings = data.get("rankings", [])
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
