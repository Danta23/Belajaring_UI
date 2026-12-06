"""Dedicated 9-tab Device Details inspector window."""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from PyQt5 import QtCore, QtWidgets

from desktop.client import NetmonApiClient, run_async
from desktop.components import (
    BarChartWidget,
    GlassCard,
    LineChartWidget,
    SortableTable,
    StatCard,
)
from desktop.themes.engine import ThemePalette


def _fmt_bytes(val: Optional[int]) -> str:
    if val is None:
        return "Unavailable"
    f = float(val)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if f < 1024.0:
            return f"{f:.1f} {unit}"
        f /= 1024.0
    return f"{f:.1f} PB"


def _fmt_duration(sec: float) -> str:
    mins = int(round(sec / 60.0))
    hrs, rem = divmod(mins, 60)
    return f"{hrs}h {rem}m" if hrs else f"{rem}m"


class DeviceDetailDialog(QtWidgets.QDialog):
    """9-tab Device Details page displaying verified specs, telemetry, and permissions."""

    device_changed = QtCore.pyqtSignal()

    def __init__(
        self,
        api: NetmonApiClient,
        device_id: int,
        palette: ThemePalette,
        parent: Optional[QtWidgets.QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.api = api
        self.device_id = device_id
        self._palette = palette
        self._payload: Dict[str, Any] = {}

        self.setWindowTitle(f"Device Details — #{device_id}")
        self.resize(1040, 740)

        root = QtWidgets.QVBoxLayout(self)
        top = QtWidgets.QHBoxLayout()
        self.lbl_header = QtWidgets.QLabel(f"Loading device #{device_id}...")
        self.lbl_header.setObjectName("SectionTitle")
        self.lbl_meta = QtWidgets.QLabel("")
        self.lbl_meta.setObjectName("MutedText")
        title_col = QtWidgets.QVBoxLayout()
        title_col.addWidget(self.lbl_header)
        title_col.addWidget(self.lbl_meta)
        top.addLayout(title_col, 1)

        btn_refresh = QtWidgets.QPushButton("Refresh")
        btn_refresh.clicked.connect(self.load_data)
        btn_close = QtWidgets.QPushButton("Close")
        btn_close.clicked.connect(self.accept)
        top.addWidget(btn_refresh)
        top.addWidget(btn_close)
        root.addLayout(top)

        self.tabs = QtWidgets.QTabWidget()
        root.addWidget(self.tabs, 1)

        self._build_tabs()
        self.load_data()

    def _build_tabs(self) -> None:
        # 1. Overview
        t_ov = QtWidgets.QWidget()
        ov_l = QtWidgets.QVBoxLayout(t_ov)
        kpi_row = QtWidgets.QHBoxLayout()
        self.kpi_status = StatCard("Connection Status")
        self.kpi_latency = StatCard("Latency")
        self.kpi_conf = StatCard("ID Confidence")
        self.kpi_agent = StatCard("Endpoint Agent")
        for c in (self.kpi_status, self.kpi_latency, self.kpi_conf, self.kpi_agent):
            kpi_row.addWidget(c)
        ov_l.addLayout(kpi_row)

        edit_card = GlassCard("Identity & Classification Override")
        form = QtWidgets.QFormLayout()
        self.ed_custom_name = QtWidgets.QLineEdit()
        self.cmb_category = QtWidgets.QComboBox()
        self.cmb_category.addItems(
            [
                "",
                "smartphone",
                "tablet",
                "laptop",
                "desktop",
                "mac",
                "windows",
                "linux",
                "smart_tv",
                "playstation",
                "router",
                "switch",
                "printer",
                "iot",
                "other",
            ]
        )
        self.ed_notes = QtWidgets.QPlainTextEdit()
        self.ed_notes.setMaximumHeight(80)
        form.addRow("Custom Name", self.ed_custom_name)
        form.addRow("Custom Category", self.cmb_category)
        form.addRow("Operator Notes", self.ed_notes)
        edit_card.body_layout().addLayout(form)
        btn_save_id = QtWidgets.QPushButton("Save Identity Overrides")
        btn_save_id.setObjectName("PrimaryButton")
        btn_save_id.clicked.connect(self._save_identity)
        edit_card.body_layout().addWidget(btn_save_id, alignment=QtCore.Qt.AlignRight)
        ov_l.addWidget(edit_card)
        ov_l.addStretch(1)
        self.tabs.addTab(t_ov, "1. Overview")

        # 2. Specifications
        t_spec = QtWidgets.QWidget()
        spec_l = QtWidgets.QVBoxLayout(t_spec)
        self.lbl_spec_source = QtWidgets.QLabel("Source: Checking...")
        self.lbl_spec_source.setObjectName("MutedText")
        spec_l.addWidget(self.lbl_spec_source)
        self.tbl_specs = SortableTable([("field", "Specification"), ("value", "Value"), ("provenance", "Source / Confidence")])
        spec_l.addWidget(self.tbl_specs, 1)
        self.tabs.addTab(t_spec, "2. Specifications")

        # 3. Network
        t_net = QtWidgets.QWidget()
        net_l = QtWidgets.QVBoxLayout(t_net)
        self.chart_latency = LineChartWidget()
        self.chart_latency.set_palette(self._palette)
        net_l.addWidget(self.chart_latency)
        self.tbl_obs = SortableTable(
            [("observed_at", "Observed"), ("method", "Methods"), ("observed_ip", "IP"), ("open_ports", "Open Ports"), ("services", "Services"), ("confidence", "Conf.")]
        )
        net_l.addWidget(self.tbl_obs, 1)
        self.tabs.addTab(t_net, "3. Network")

        # 4. Application Usage
        t_app = QtWidgets.QWidget()
        app_l = QtWidgets.QVBoxLayout(t_app)
        self.chart_apps = BarChartWidget()
        self.chart_apps.set_palette(self._palette)
        app_l.addWidget(self.chart_apps)
        self.tbl_apps = SortableTable(
            [("app_name", "Application"), ("daily_seconds", "Daily"), ("weekly_seconds", "Weekly"), ("monthly_seconds", "Monthly"), ("session_count", "Sessions")]
        )
        app_l.addWidget(self.tbl_apps, 1)
        self.tabs.addTab(t_app, "4. Application Usage")

        # 5. Website Usage
        t_web = QtWidgets.QWidget()
        web_l = QtWidgets.QVBoxLayout(t_web)
        self.lbl_web_note = QtWidgets.QLabel("")
        self.lbl_web_note.setObjectName("MutedText")
        self.lbl_web_note.setWordWrap(True)
        web_l.addWidget(self.lbl_web_note)
        self.tbl_web = SortableTable(
            [("domain", "Domain"), ("category", "Category"), ("visits", "Visits"), ("active_duration_seconds", "Active Time"), ("browsers", "Browsers"), ("source", "Source")]
        )
        web_l.addWidget(self.tbl_web, 1)
        self.tabs.addTab(t_web, "5. Website Usage")

        # 6. Activity Timeline
        t_tl = QtWidgets.QWidget()
        tl_l = QtWidgets.QVBoxLayout(t_tl)
        self.tbl_timeline = SortableTable(
            [("timestamp", "Timestamp"), ("kind", "Type"), ("title", "Activity"), ("detail", "Details")]
        )
        tl_l.addWidget(self.tbl_timeline, 1)
        self.tabs.addTab(t_tl, "6. Activity Timeline")

        # 7. Statistics
        t_st = QtWidgets.QWidget()
        st_l = QtWidgets.QVBoxLayout(t_st)
        self.chart_bw = LineChartWidget()
        self.chart_bw.set_palette(self._palette)
        self.chart_cpu = LineChartWidget()
        self.chart_cpu.set_palette(self._palette)
        st_l.addWidget(GlassCard("Device Bandwidth (RX / TX KB/s)"))
        st_l.itemAt(st_l.count() - 1).widget().body_layout().addWidget(self.chart_bw)
        st_l.addWidget(GlassCard("Agent Resource Utilization (CPU / RAM %)"))
        st_l.itemAt(st_l.count() - 1).widget().body_layout().addWidget(self.chart_cpu)
        self.tabs.addTab(t_st, "7. Statistics")

        # 8. Monitoring Permissions
        t_perm = QtWidgets.QWidget()
        perm_l = QtWidgets.QVBoxLayout(t_perm)
        perm_card = GlassCard(
            "Consent & Device-Specific Monitoring Controls",
            "All endpoint application & domain monitoring is strictly opt-in and transparent.",
        )
        self.chk_app = QtWidgets.QCheckBox("Enable foreground application usage monitoring")
        self.chk_web = QtWidgets.QCheckBox("Enable domain-only browser usage monitoring")
        self.chk_sw = QtWidgets.QCheckBox("Enable installed software inventory collection")
        self.chk_pause = QtWidgets.QCheckBox("Pause agent activity synchronization")
        for c in (self.chk_app, self.chk_web, self.chk_sw, self.chk_pause):
            perm_card.body_layout().addWidget(c)
        btn_row = QtWidgets.QHBoxLayout()
        btn_apply_perm = QtWidgets.QPushButton("Apply Permissions")
        btn_apply_perm.setObjectName("PrimaryButton")
        btn_apply_perm.clicked.connect(self._save_permissions)
        btn_del = QtWidgets.QPushButton("Delete Device & History")
        btn_del.setObjectName("DangerButton")
        btn_del.clicked.connect(self._delete_device)
        btn_row.addWidget(btn_del)
        btn_row.addStretch(1)
        btn_row.addWidget(btn_apply_perm)
        perm_card.body_layout().addLayout(btn_row)
        perm_l.addWidget(perm_card)
        perm_l.addStretch(1)
        self.tabs.addTab(t_perm, "8. Monitoring Permissions")

        # 9. Advanced Information
        t_adv = QtWidgets.QWidget()
        adv_l = QtWidgets.QVBoxLayout(t_adv)
        self.txt_advanced = QtWidgets.QPlainTextEdit()
        self.txt_advanced.setReadOnly(True)
        adv_l.addWidget(self.txt_advanced, 1)
        self.tabs.addTab(t_adv, "9. Advanced Information")

    def load_data(self) -> None:
        def _work():
            detail = self.api.get_device_detail(self.device_id)
            timeline = self.api.get_device_timeline(self.device_id)
            return detail, timeline

        run_async(_work, on_success=self._populate)

    def _populate(self, data: tuple[Dict[str, Any], Dict[str, Any]]) -> None:
        detail, timeline = data
        self._payload = detail
        dev = detail["device"]
        spec = detail["specification"]

        self.setWindowTitle(f"Device Details — {dev['display_name']}")
        self.lbl_header.setText(f"{dev['display_name']}  ({dev.get('ipv4') or 'No IPv4'})")
        self.lbl_meta.setText(
            f"MAC: {dev.get('mac_address') or 'Unavailable'}  |  Vendor: {dev.get('manufacturer') or 'Unknown'}  |  "
            f"OS: {dev.get('os_name') or 'Unknown'} {dev.get('os_version') or ''}  |  Source: {dev.get('data_source')}"
        )

        status_col = "#10B981" if dev["status"] == "online" else "#EF4444"
        self.kpi_status.set_value(dev["status"].upper(), f"Last seen: {dev['last_seen'][:19]}", status_col)
        lat_txt = f"{dev['latency_ms']:.1f} ms" if dev.get("latency_ms") is not None else "N/A"
        self.kpi_latency.set_value(lat_txt, f"Loss: {dev.get('packet_loss_pct') or 0:.0f}%")
        self.kpi_conf.set_value(f"{int(round(dev['identification_confidence'] * 100))}%", f"Via {dev['discovery_method']}")
        self.kpi_agent.set_value(
            "PAIRED" if dev["agent_paired"] else "NO AGENT",
            "Paused" if dev["agent_paused"] else (dev.get("agent_version") or "Network discovery only"),
            "#10B981" if dev["agent_paired"] and not dev["agent_paused"] else "#F59E0B",
        )

        self.ed_custom_name.setText(dev.get("custom_name") or "")
        idx = self.cmb_category.findText(dev.get("custom_category") or "")
        self.cmb_category.setCurrentIndex(max(0, idx))
        self.ed_notes.setPlainText(dev.get("notes") or "")

        # Specs tab (never fabricate missing specs)
        src = spec.get("source", "unavailable")
        conf_pct = int(round(float(spec.get("confidence", 0.0)) * 100))
        kernel = " ".join(
            value for value in (spec.get("kernel_name"), spec.get("kernel_version")) if value
        ) or "Unavailable"
        self.lbl_spec_source.setText(
            f"Specification Source: {src} (Confidence: {conf_pct}%). "
            + ("Verified by paired endpoint agent." if src == "agent_reported" else "Hardware specs unavailable without a paired endpoint agent.")
        )
        prov = f"{src} ({conf_pct}%)"
        spec_rows = [
            {"field": "Operating System", "value": f"{dev.get('os_name') or 'Unavailable'} {dev.get('os_version') or ''}".strip(), "provenance": f"{dev['data_source']} ({int(dev['os_confidence']*100)}%)"},
            {"field": "Device Manufacturer", "value": spec.get("system_manufacturer") or "Unavailable", "provenance": prov},
            {"field": "Device Model", "value": spec.get("system_model") or "Unavailable", "provenance": prov},
            {"field": "Model Identifier", "value": spec.get("model_identifier") or "Unavailable", "provenance": prov},
            {"field": "CPU Manufacturer / Model", "value": f"{spec.get('cpu_vendor') or ''} {spec.get('cpu_model') or 'Unavailable'}".strip(), "provenance": prov},
            {"field": "CPU Architecture / Cores", "value": f"{spec.get('cpu_arch') or 'Unavailable'} | {spec.get('cpu_cores') or '-'} cores / {spec.get('cpu_logical') or '-'} threads", "provenance": prov},
            {"field": "RAM Total / Available", "value": f"{_fmt_bytes(spec.get('ram_total_bytes'))} / {_fmt_bytes(spec.get('ram_available_bytes'))}", "provenance": prov},
            {"field": "GPU Model", "value": spec.get("gpu_model") or "Unavailable", "provenance": prov},
            {"field": "Kernel", "value": kernel, "provenance": prov},
            {"field": "Uptime / Processes", "value": f"{spec.get('uptime_seconds') or 'Unavailable'}s | {spec.get('process_count') or 'Unavailable'} procs", "provenance": prov},
            {"field": "Disks", "value": json.dumps(spec.get("disks") or []), "provenance": prov},
            {"field": "Battery", "value": json.dumps(spec.get("battery") or {}), "provenance": prov},
            {"field": "Temperatures", "value": json.dumps(spec.get("temperatures") or {}), "provenance": prov},
            {"field": "Installed Software", "value": f"{len(spec.get('installed_software') or [])} items" if dev["software_inventory_enabled"] else "Disabled by consent", "provenance": prov},
        ]
        self.tbl_specs.set_rows(spec_rows)

        # Network tab
        lats = detail.get("latency_history", [])
        self.chart_latency.set_data(
            [x["sampled_at"][11:19] for x in lats],
            [("RTT (ms)", [float(x["rtt_ms"] or 0.0) for x in lats], "#06B6D4")],
            unit="ms",
        )
        obs_rows = [
            {
                **o,
                "open_ports": ", ".join(map(str, o.get("open_ports", []))),
                "services": ", ".join(o.get("services", [])),
            }
            for o in detail.get("observations", [])
        ]
        self.tbl_obs.set_rows(obs_rows)

        # App Usage tab
        apps = detail.get("applications", {}).get("rankings", [])
        self.chart_apps.set_items(
            [(a["app_name"], a["total_seconds"], _fmt_duration(a["total_seconds"])) for a in apps]
        )
        self.tbl_apps.set_rows(
            apps,
            formatters={
                "daily_seconds": lambda v, _r: _fmt_duration(v or 0),
                "weekly_seconds": lambda v, _r: _fmt_duration(v or 0),
                "monthly_seconds": lambda v, _r: _fmt_duration(v or 0),
            },
        )

        # Website Usage tab
        webs = detail.get("websites", {})
        self.lbl_web_note.setText(webs.get("privacy_notice", ""))
        self.tbl_web.set_rows(
            webs.get("rankings", []),
            formatters={
                "active_duration_seconds": lambda v, _r: _fmt_duration(v or 0),
                "browsers": lambda v, _r: ", ".join(v or []),
            },
        )

        # Timeline tab
        self.tbl_timeline.set_rows(timeline.get("items", []))

        # Statistics tab
        metrics = detail.get("interface_metrics", [])
        ts = [m["timestamp"][11:19] for m in metrics]
        self.chart_bw.set_data(
            ts,
            [
                ("Download KB/s", [round((m["rx_bytes_per_sec"] or 0) / 1024.0, 1) for m in metrics], "#3B82F6"),
                ("Upload KB/s", [round((m["tx_bytes_per_sec"] or 0) / 1024.0, 1) for m in metrics], "#10B981"),
            ],
            unit="KB/s",
        )
        self.chart_cpu.set_data(
            ts,
            [
                ("CPU %", [float(m["cpu_percent"] or 0.0) for m in metrics], "#8B5CF6"),
                ("RAM %", [float(m["ram_percent"] or 0.0) for m in metrics], "#F59E0B"),
            ],
            unit="%",
        )

        # Permissions tab
        self.chk_app.setChecked(bool(dev["monitoring_app_enabled"]))
        self.chk_web.setChecked(bool(dev["monitoring_web_enabled"]))
        self.chk_sw.setChecked(bool(dev["software_inventory_enabled"]))
        self.chk_pause.setChecked(bool(dev["agent_paused"]))

        # Advanced tab
        self.txt_advanced.setPlainText(json.dumps(detail, indent=2, default=str))

    def _save_identity(self) -> None:
        payload = {
            "custom_name": self.ed_custom_name.text().strip(),
            "custom_category": self.cmb_category.currentText(),
            "notes": self.ed_notes.toPlainText(),
        }
        run_async(
            lambda: self.api.update_device(self.device_id, payload),
            on_success=lambda _r: (self.device_changed.emit(), self.load_data()),
        )

    def _save_permissions(self) -> None:
        payload = {
            "monitoring_app_enabled": self.chk_app.isChecked(),
            "monitoring_web_enabled": self.chk_web.isChecked(),
            "software_inventory_enabled": self.chk_sw.isChecked(),
            "agent_paused": self.chk_pause.isChecked(),
        }
        run_async(
            lambda: self.api.update_device(self.device_id, payload),
            on_success=lambda _r: (self.device_changed.emit(), self.load_data()),
        )

    def _delete_device(self) -> None:
        res = QtWidgets.QMessageBox.question(
            self,
            "Delete Device",
            "Remove this device and all its collected history?",
        )
        if res == QtWidgets.QMessageBox.Yes:
            run_async(
                lambda: self.api.delete_device(self.device_id),
                on_success=lambda _r: (self.device_changed.emit(), self.accept()),
            )
