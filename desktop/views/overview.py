"""1. Overview Dashboard view."""

from __future__ import annotations

from collections import deque
from typing import Any, Dict, Optional

from PyQt5 import QtCore, QtWidgets

from desktop.client import NetmonApiClient, run_async
from desktop.components import (
    DonutChartWidget,
    GlassCard,
    LineChartWidget,
    SortableTable,
    StatCard,
)
from desktop.themes.engine import ThemePalette
from desktop.views.base import BaseView


def _fmt_bps(bps: float) -> str:
    kbps = bps / 1024.0
    if kbps < 1024.0:
        return f"{kbps:.1f} KB/s"
    return f"{kbps / 1024.0:.2f} MB/s"


class OverviewView(BaseView):
    """Main Network Monitoring Dashboard combining overview, live traffic, server health, and events."""

    def __init__(self, api: NetmonApiClient, palette: ThemePalette, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(api, palette, parent)
        self._rx_hist: deque[float] = deque(maxlen=24)
        self._tx_hist: deque[float] = deque(maxlen=24)
        self._ts_hist: deque[str] = deque(maxlen=24)

        hdr = QtWidgets.QHBoxLayout()
        title_box = QtWidgets.QVBoxLayout()
        t = QtWidgets.QLabel("Network Overview")
        t.setObjectName("SectionTitle")
        sub = QtWidgets.QLabel("Real-time visibility across authorized LAN devices, traffic metadata, and server health")
        sub.setObjectName("MutedText")
        title_box.addWidget(t)
        title_box.addWidget(sub)
        hdr.addLayout(title_box, 1)

        self.btn_scan = QtWidgets.QPushButton("Scan LAN Now")
        self.btn_scan.setObjectName("PrimaryButton")
        self.btn_scan.setEnabled(self.api.role == "admin")
        self.btn_scan.clicked.connect(self._quick_scan)
        self.btn_refresh = QtWidgets.QPushButton("Refresh")
        self.btn_refresh.clicked.connect(self.refresh)
        hdr.addWidget(self.btn_refresh)
        hdr.addWidget(self.btn_scan)
        self.page_layout.addLayout(hdr)

        # Network Overview KPI Grid
        row1 = QtWidgets.QHBoxLayout()
        self.kpi_total = StatCard("Registered Devices", "0", "Online: 0 | Offline: 0")
        self.kpi_total.setMinimumHeight(120)
        self.kpi_gateway = StatCard("Gateway & Internet", "--", "Checking gateway")
        self.kpi_traffic = StatCard("Server Net Throughput", "0 KB/s", "Monitoring scope disabled")
        self.kpi_server = StatCard("Server Health", "--", "CPU: -- | RAM: -- | Disk: --")
        for c in (self.kpi_total, self.kpi_gateway, self.kpi_traffic, self.kpi_server):
            row1.addWidget(c)
        self.page_layout.addLayout(row1)

        # Charts row
        charts_row = QtWidgets.QHBoxLayout()
        traffic_card = GlassCard("Host Traffic & Gateway Stability", "Live server interface throughput (KB/s)")
        self.chart_traffic = LineChartWidget()
        self.chart_traffic.set_palette(palette)
        traffic_card.body_layout().addWidget(self.chart_traffic)

        proto_card = GlassCard("Protocol Distribution (15m)", "Metadata-only TShark classification")
        self.chart_proto = DonutChartWidget("15m Bytes")
        self.chart_proto.set_palette(palette)
        proto_card.body_layout().addWidget(self.chart_proto)

        charts_row.addWidget(traffic_card, 3)
        charts_row.addWidget(proto_card, 2)
        self.page_layout.addLayout(charts_row)

        # Server Health & Recent Events row
        bottom_row = QtWidgets.QHBoxLayout()
        evt_card = GlassCard("Recent Network & Security Events")
        self.tbl_events = SortableTable(
            [("created_at", "Time"), ("event_type", "Type"), ("severity", "Severity"), ("title", "Event"), ("message", "Details")]
        )
        self.tbl_events.setMinimumHeight(210)
        evt_card.body_layout().addWidget(self.tbl_events)

        iface_card = GlassCard("Active Interfaces & Container Status")
        self.lbl_iface_info = QtWidgets.QLabel("Inspecting interfaces...")
        self.lbl_iface_info.setObjectName("MutedText")
        self.lbl_iface_info.setWordWrap(True)
        self.tbl_containers = SortableTable([("name", "Container"), ("status", "Status")])
        self.tbl_containers.setMaximumHeight(160)
        iface_card.body_layout().addWidget(self.lbl_iface_info)
        iface_card.body_layout().addWidget(self.tbl_containers)

        bottom_row.addWidget(evt_card, 3)
        bottom_row.addWidget(iface_card, 2)
        self.page_layout.addLayout(bottom_row)

    def on_theme_changed(self, palette: ThemePalette) -> None:
        self.chart_traffic.set_palette(palette)
        self.chart_proto.set_palette(palette)
        for c in (self.kpi_total, self.kpi_gateway, self.kpi_traffic, self.kpi_server):
            c.set_reduced_motion(False)

    def set_reduced_motion(self, reduced: bool) -> None:
        for c in (self.kpi_total, self.kpi_gateway, self.kpi_traffic, self.kpi_server):
            c.set_reduced_motion(reduced)

    def refresh(self) -> None:
        run_async(
            self.api.get_overview,
            on_success=self._apply_overview,
            on_error=lambda err: self.status_message.emit(f"Overview error: {err}"),
        )

    def _quick_scan(self) -> None:
        if self.api.role != "admin":
            self.status_message.emit(
                "Network discovery requires an administrator. Configure "
                "NETMON_GITHUB_ADMIN_IDS on the server."
            )
            return
        detail = (
            "Operation: Network discovery\n"
            "Target scope: auto-detected authorized private LAN subnets\n"
            "Methods: ARP, ICMP, DNS, mDNS, SSDP, and Nmap\n"
            "OS fingerprinting: disabled\n\n"
            "Continue only for networks you own or are authorized to monitor."
        )
        if QtWidgets.QMessageBox.question(
            self,
            "Authorize Network Discovery",
            detail,
            QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No,
            QtWidgets.QMessageBox.No,
        ) != QtWidgets.QMessageBox.Yes:
            self.status_message.emit("Discovery canceled.")
            return
        self.btn_scan.setEnabled(False)
        self.status_message.emit("Running authorized LAN discovery scan...")
        run_async(
            lambda: self.api.trigger_discovery([]),
            on_success=lambda res: (
                self.btn_scan.setEnabled(True),
                self.status_message.emit(f"Discovery complete: {res.get('discovered_total', 0)} hosts observed."),
                self.refresh(),
            ),
            on_error=lambda err: (
                self.btn_scan.setEnabled(True),
                self.status_message.emit(f"Discovery error: {err}"),
            ),
        )

    def _apply_overview(self, data: Dict[str, Any]) -> None:
        net = data.get("network_overview", {})
        live = data.get("live_traffic", {})
        srv = data.get("server_health", {})

        self.kpi_total.set_value(
            str(net.get("total_devices", 0)),
            f"Status — Online: {net.get('online_devices', 0)}  |  Offline: {net.get('offline_devices', 0)}  |  Unknown: {net.get('unknown_status_devices', 0)}\n"
            f"New: {net.get('newly_discovered', 0)}  |  Unclassified: {net.get('unknown_devices', 0)}",
            self._palette.accent,
        )

        gw_ok = net.get("gateway_available", False)
        gw_ip = net.get("gateway_ip") or "Unknown"
        gw_rtt = live.get("gateway_latency_ms")
        gw_rtt_txt = f"{gw_rtt:.1f} ms" if gw_rtt is not None else "N/A"
        self.kpi_gateway.set_value(
            "ONLINE" if gw_ok else "CHECK",
            f"Gateway: {gw_ip}  |  RTT: {gw_rtt_txt}  |  Loss: {live.get('gateway_packet_loss_pct') or 0:.0f}%",
            self._palette.success if gw_ok else self._palette.warning,
        )

        rx = float(live.get("server_rx_bps") or 0.0)
        tx = float(live.get("server_tx_bps") or 0.0)
        scope_on = live.get("traffic_monitoring_enabled", False)
        self.kpi_traffic.set_value(
            f"↓ {_fmt_bps(rx)}",
            f"↑ {_fmt_bps(tx)}  |  TShark: {'Enabled (' + (live.get('capture_interface') or '') + ')' if scope_on else 'Opt-in disabled'}",
            self._palette.info if scope_on else self._palette.text_muted,
        )

        cpu = float(srv.get("cpu_percent") or 0.0)
        ram = float(srv.get("ram_percent") or 0.0)
        disk = float(srv.get("disk_percent") or 0.0)
        self.kpi_server.set_value(
            f"CPU {cpu:.0f}%",
            f"RAM: {ram:.0f}%  |  Disk: {disk:.0f}%  |  Source: {srv.get('source', 'unavailable')}",
            self._palette.success if cpu < 85 else self._palette.warning,
        )

        from datetime import datetime

        self._ts_hist.append(datetime.now().strftime("%H:%M:%S"))
        self._rx_hist.append(round(rx / 1024.0, 2))
        self._tx_hist.append(round(tx / 1024.0, 2))
        self.chart_traffic.set_data(
            list(self._ts_hist),
            [
                ("RX KB/s", list(self._rx_hist), self._palette.accent),
                ("TX KB/s", list(self._tx_hist), self._palette.success),
            ],
            unit="KB/s",
        )

        protos = live.get("protocol_distribution", [])
        total_b = sum(p["bytes"] for p in protos)
        self.chart_proto.set_slices(
            [(p["protocol"], float(p["bytes"])) for p in protos],
            f"{total_b // 1024} KB" if total_b else "0 KB",
            "15m Metadata",
        )

        ifaces = net.get("active_interfaces", [])
        iface_lines = [f"{i['interface']}: {i['ipv4']} ({i['cidr']})" for i in ifaces]
        self.lbl_iface_info.setText("\n".join(iface_lines) if iface_lines else "No active LAN interfaces reported.")
        self.tbl_containers.set_rows(srv.get("docker_containers", []))
        self.tbl_events.set_rows(
            data.get("recent_events", []),
            formatters={"created_at": lambda v, _r: str(v)[:19].replace("T", " ")},
        )
