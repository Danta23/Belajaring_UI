"""4. Live Traffic & TShark Metadata Analysis view."""

from __future__ import annotations

from typing import Any, Dict, Optional

from PyQt5 import QtWidgets

from desktop.client import NetmonApiClient, run_async
from desktop.components import BarChartWidget, DonutChartWidget, GlassCard, SortableTable
from desktop.themes.engine import ThemePalette
from desktop.views.base import BaseView


class TrafficView(BaseView):
    """Opt-in TShark metadata monitor, protocol breakdown, flows, and DNS stats."""

    def __init__(self, api: NetmonApiClient, palette: ThemePalette, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(api, palette, parent)
        t = QtWidgets.QLabel("Live Traffic & Metadata Inspection")
        t.setObjectName("SectionTitle")
        self.page_layout.addWidget(t)

        scope_card = GlassCard(
            "TShark Metadata-Only Capture Scope (Opt-In)",
            "When enabled, captures a 4-second sample every 60 seconds and requests OS authorization "
            "for each sample. An optional BPF filter may be blank, but capture always stays within "
            "the configured authorized private LAN. Never collects passwords, cookies, payloads, or decrypted HTTPS. "
            "DNS observations are estimates, not proof of pages or apps viewed. Per-device app/domain activity "
            "requires a paired endpoint agent and explicit consent. Full LAN visibility requires router flow "
            "export or managed switch port mirroring.",
        )
        row = QtWidgets.QHBoxLayout()
        self.chk_enabled = QtWidgets.QCheckBox("Enable Automatic Metadata Samples")
        self.cmb_iface = QtWidgets.QComboBox()
        self.ed_bpf = QtWidgets.QLineEdit()
        self.ed_bpf.setPlaceholderText("Optional BPF filter (e.g., not port 22)")
        btn_save = QtWidgets.QPushButton("Save Scope")
        btn_save.setObjectName("PrimaryButton")
        btn_save.clicked.connect(self._save_scope)
        self.btn_capture = QtWidgets.QPushButton("Capture 4s Sample")
        self.btn_capture.clicked.connect(self._capture_now)
        row.addWidget(self.chk_enabled)
        row.addWidget(QtWidgets.QLabel("Interface:"))
        row.addWidget(self.cmb_iface)
        row.addWidget(self.ed_bpf, 1)
        row.addWidget(btn_save)
        row.addWidget(self.btn_capture)
        scope_card.body_layout().addLayout(row)

        self.lbl_scope_status = QtWidgets.QLabel("")
        self.lbl_scope_status.setObjectName("MutedText")
        scope_card.body_layout().addWidget(self.lbl_scope_status)
        self.page_layout.addWidget(scope_card)
        self.authorized_subnets: list[str] = []

        charts = QtWidgets.QHBoxLayout()
        c1 = GlassCard("Protocol Breakdown")
        self.chart_proto = DonutChartWidget("Bytes")
        self.chart_proto.set_palette(palette)
        c1.body_layout().addWidget(self.chart_proto)

        c2 = GlassCard("Top Talkers (IP Metadata Bytes)")
        self.chart_talkers = BarChartWidget()
        self.chart_talkers.set_palette(palette)
        c2.body_layout().addWidget(self.chart_talkers)

        charts.addWidget(c1, 1)
        charts.addWidget(c2, 1)
        self.page_layout.addLayout(charts)

        self.tbl_flows = SortableTable(
            [("timestamp", "Time"), ("src_ip", "Source"), ("dst_ip", "Destination"), ("protocol", "Proto"), ("dst_port", "Dst Port"), ("bytes_count", "Bytes"), ("packets_count", "Packets")]
        )
        self.tbl_flows.setMinimumHeight(220)
        self.tbl_dns = SortableTable(
            [("timestamp", "Time"), ("src_ip", "Client IP"), ("domain", "Queried Domain"), ("query_type", "Type"), ("query_count", "Queries")]
        )
        self.tbl_dns.setMinimumHeight(180)
        self.page_layout.addWidget(GlassCard("Recent Connection Metadata"))
        self.page_layout.itemAt(self.page_layout.count() - 1).widget().body_layout().addWidget(self.tbl_flows)
        self.page_layout.addWidget(GlassCard("DNS Query Metadata (Network Estimates)"))
        self.page_layout.itemAt(self.page_layout.count() - 1).widget().body_layout().addWidget(self.tbl_dns)

    def on_theme_changed(self, palette: ThemePalette) -> None:
        self.chart_proto.set_palette(palette)
        self.chart_talkers.set_palette(palette)

    def refresh(self) -> None:
        run_async(self.api.get_traffic_scope, on_success=self._apply_scope)
        run_async(self.api.get_live_traffic, on_success=self._apply_live)

    def _apply_scope(self, scope: Dict[str, Any]) -> None:
        self.chk_enabled.setChecked(bool(scope.get("traffic_enabled")))
        self.authorized_subnets = list(scope.get("authorized_subnets", []))
        self.ed_bpf.setText(scope.get("capture_filter", ""))
        self.cmb_iface.clear()
        current = scope.get("interface_name", "")
        for item in scope.get("available_interfaces", []):
            self.cmb_iface.addItem(f"{item['name']} — {item['description']}", item["name"])
        idx = self.cmb_iface.findData(current)
        if idx >= 0:
            self.cmb_iface.setCurrentIndex(idx)
        err = scope.get("last_error")
        capture_reason = scope.get("capture_unavailable_reason", "")
        self.btn_capture.setEnabled(bool(scope.get("capture_supported")))
        status = (
            f"TShark installed: {scope.get('tshark_available')}  |  "
            f"Privileged capture: {'available' if scope.get('capture_supported') else 'unavailable'}"
        )
        if capture_reason:
            status += f"  |  {capture_reason}"
        if err:
            status += f"  |  Last error: {err}"
        if scope.get("traffic_enabled"):
            status += "  |  Automatic 4-second sample every 60 seconds"
        last_sample = scope.get("last_automatic_capture")
        if last_sample:
            status += (
                f"  |  Last automatic sample: {last_sample.get('status', 'unknown')} "
                f"({last_sample.get('flows_recorded', 0)} flows, "
                f"{last_sample.get('dns_recorded', 0)} DNS records)"
            )
            if last_sample.get("error"):
                status += f" — {last_sample['error']}"
        self.lbl_scope_status.setText(status)

    def _save_scope(self) -> None:
        iface = self.cmb_iface.currentData() or ""
        payload = {
            "traffic_enabled": self.chk_enabled.isChecked(),
            "interface_name": iface,
            "capture_filter": self.ed_bpf.text().strip(),
            "authorized_subnets": [],
        }
        run_async(
            lambda: self.api.update_traffic_scope(payload),
            on_success=lambda _r: (self.status_message.emit("Traffic monitoring scope updated."), self.refresh()),
            on_error=lambda err: self.status_message.emit(f"Scope error: {err}"),
        )

    def _capture_now(self) -> None:
        interface = self.cmb_iface.currentData() or ""
        scope_text = ", ".join(self.authorized_subnets) or "No private LAN scope configured"
        detail = (
            "Operation: Metadata-only packet capture\n"
            f"Interface: {interface or 'not selected'}\n"
            f"Authorized network scope: {scope_text}\n"
            "Duration: 4 seconds; at most 1,000 packets, truncated to 128 bytes.\n"
            "Only decoded connection/DNS metadata is retained; packet payloads are not saved.\n\n"
            "The operating system will ask for authorization before capture starts."
        )
        if not interface or not self.authorized_subnets:
            self.status_message.emit("Choose an interface and authorized private LAN scope first.")
            return
        if QtWidgets.QMessageBox.question(
            self,
            "Authorize Metadata Capture",
            detail,
            QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No,
            QtWidgets.QMessageBox.No,
        ) != QtWidgets.QMessageBox.Yes:
            self.status_message.emit("Capture canceled.")
            return
        self.btn_capture.setEnabled(False)
        run_async(
            lambda: self.api.capture_traffic_once(4),
            on_success=lambda res: (
                self.btn_capture.setEnabled(True),
                self.status_message.emit(f"Capture result: {res.get('status')} ({res.get('flows_recorded', 0)} flows)"),
                self.refresh(),
            ),
            on_error=lambda err: (
                self.btn_capture.setEnabled(True),
                self.status_message.emit(f"Capture error: {err}"),
            ),
        )

    def _apply_live(self, data: Dict[str, Any]) -> None:
        protos = data.get("protocol_distribution", [])
        tot = sum(p["bytes"] for p in protos)
        self.chart_proto.set_slices(
            [(p["protocol"], float(p["bytes"])) for p in protos],
            f"{tot // 1024} KB",
            "Total",
        )
        talkers = data.get("top_endpoints", [])
        self.chart_talkers.set_items(
            [(t["ip"], float(t["bytes"]), f"{t['bytes'] // 1024} KB") for t in talkers]
        )
        self.tbl_flows.set_rows(
            data.get("flows", []),
            formatters={"timestamp": lambda v, _r: str(v)[11:19]},
        )
        self.tbl_dns.set_rows(
            data.get("dns_queries", []),
            formatters={"timestamp": lambda v, _r: str(v)[11:19]},
        )
