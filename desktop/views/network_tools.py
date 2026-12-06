"""8, 9, 10, 11: Network Map, Internet Speed, Server Monitoring, and Event Logs views."""

from __future__ import annotations

from typing import Any, Dict, Optional

from PyQt5 import QtWidgets

from desktop.client import NetmonApiClient, run_async
from desktop.components import (
    GlassCard,
    LineChartWidget,
    SortableTable,
    StatCard,
    TopologyCanvas,
)
from desktop.themes.engine import ThemePalette
from desktop.views.base import BaseView


class TopologyView(BaseView):
    """8. Interactive Visual Network Map."""

    def __init__(self, api: NetmonApiClient, palette: ThemePalette, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(api, palette, parent)
        hdr = QtWidgets.QHBoxLayout()
        t = QtWidgets.QLabel("Interactive Network Topology")
        t.setObjectName("SectionTitle")
        hdr.addWidget(t, 1)
        btn_ref = QtWidgets.QPushButton("Refresh Map")
        btn_ref.clicked.connect(self.refresh)
        hdr.addWidget(btn_ref)
        self.page_layout.addLayout(hdr)

        self.lbl_note = QtWidgets.QLabel(
            "Solid lines indicate verified switch/WAN links; dashed lines indicate logical L3 gateway segments. "
            "Scroll to zoom, drag to pan, and click any device node to open its 9-tab Device Details inspector."
        )
        self.lbl_note.setObjectName("MutedText")
        self.lbl_note.setWordWrap(True)
        self.page_layout.addWidget(self.lbl_note)

        card = GlassCard()
        self.canvas = TopologyCanvas()
        self.canvas.set_palette(palette)
        self.canvas.device_selected.connect(self.open_device_requested.emit)
        card.body_layout().addWidget(self.canvas)
        self.page_layout.addWidget(card, 1)

    def on_theme_changed(self, palette: ThemePalette) -> None:
        self.canvas.set_palette(palette)

    def refresh(self) -> None:
        run_async(
            self.api.get_topology,
            on_success=lambda res: (
                self.canvas.set_topology(res.get("nodes", []), res.get("edges", [])),
                self.lbl_note.setText(res.get("note", "")),
            ),
        )


class SpeedtestView(BaseView):
    """9. Internet Speed (speedtest-cli) & Latency Stability (gping) view."""

    def __init__(self, api: NetmonApiClient, palette: ThemePalette, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(api, palette, parent)
        hdr = QtWidgets.QHBoxLayout()
        t = QtWidgets.QLabel("Internet Speed & Gateway Stability")
        t.setObjectName("SectionTitle")
        hdr.addWidget(t, 1)
        self.btn_ping = QtWidgets.QPushButton("Sample Latency Now")
        self.btn_ping.clicked.connect(self._sample_latency)
        self.btn_run = QtWidgets.QPushButton("Run Speedtest (Server WAN)")
        self.btn_run.setObjectName("PrimaryButton")
        self.btn_run.clicked.connect(self._run_speedtest)
        hdr.addWidget(self.btn_ping)
        hdr.addWidget(self.btn_run)
        self.page_layout.addLayout(hdr)

        note = QtWidgets.QLabel(
            "Note: Internet speedtests measure the monitoring server's WAN link via speedtest-cli, distinct from per-device LAN traffic."
        )
        note.setObjectName("MutedText")
        self.page_layout.addWidget(note)

        kpis = QtWidgets.QHBoxLayout()
        self.kpi_dl = StatCard("Download Speed", "-- Mbps")
        self.kpi_ul = StatCard("Upload Speed", "-- Mbps")
        self.kpi_ping = StatCard("WAN Ping / Jitter", "-- ms")
        self.kpi_gping = StatCard("Gateway Ping / gping", "-- ms")
        for c in (self.kpi_dl, self.kpi_ul, self.kpi_ping, self.kpi_gping):
            kpis.addWidget(c)
        self.page_layout.addLayout(kpis)

        c_row = QtWidgets.QHBoxLayout()
        c_spd = GlassCard("WAN Speedtest Trend (Mbps)")
        self.chart_speed = LineChartWidget()
        self.chart_speed.set_palette(palette)
        c_spd.body_layout().addWidget(self.chart_speed)

        c_lat = GlassCard("Gateway & Device Latency History (ms)")
        self.chart_lat = LineChartWidget()
        self.chart_lat.set_palette(palette)
        c_lat.body_layout().addWidget(self.chart_lat)
        c_row.addWidget(c_spd, 1)
        c_row.addWidget(c_lat, 1)
        self.page_layout.addLayout(c_row)

        self.tbl = SortableTable(
            [
                ("executed_at", "Executed At"),
                ("download_mbps", "Download (Mbps)"),
                ("upload_mbps", "Upload (Mbps)"),
                ("ping_ms", "Ping (ms)"),
                ("server_name", "Server"),
                ("isp", "ISP"),
                ("error_message", "Status / Error"),
            ]
        )
        self.tbl.setMinimumHeight(200)
        card_h = GlassCard("Speedtest History")
        card_h.body_layout().addWidget(self.tbl)
        self.page_layout.addWidget(card_h)

    def on_theme_changed(self, palette: ThemePalette) -> None:
        self.chart_speed.set_palette(palette)
        self.chart_lat.set_palette(palette)

    def refresh(self) -> None:
        run_async(self.api.get_speedtest_history, on_success=self._apply_speed)
        run_async(lambda: self.api.get_latency(), on_success=self._apply_latency)

    def _run_speedtest(self) -> None:
        self.btn_run.setEnabled(False)
        self.status_message.emit("Running speedtest-cli against nearest WAN server (up to 60s)...")
        run_async(
            self.api.run_speedtest,
            on_success=lambda res: (
                self.btn_run.setEnabled(True),
                self.status_message.emit(
                    f"Speedtest failed: {res.get('error_message')}"
                    if res.get("is_error")
                    else f"Speedtest complete: ↓ {res['download_mbps']} Mbps / ↑ {res['upload_mbps']} Mbps"
                ),
                self.refresh(),
            ),
            on_error=lambda err: (self.btn_run.setEnabled(True), self.status_message.emit(err)),
        )

    def _sample_latency(self) -> None:
        self.btn_ping.setEnabled(False)
        run_async(
            self.api.sample_latency,
            on_success=lambda _r: (self.btn_ping.setEnabled(True), self.refresh()),
            on_error=lambda err: (self.btn_ping.setEnabled(True), self.status_message.emit(err)),
        )

    def _apply_speed(self, data: Dict[str, Any]) -> None:
        items = data.get("items", [])
        valid = [i for i in items if not i.get("is_error")]
        if valid:
            latest = valid[0]
            self.kpi_dl.set_value(f"{latest['download_mbps']:.1f} Mbps", latest.get("server_name", ""))
            self.kpi_ul.set_value(f"{latest['upload_mbps']:.1f} Mbps", latest.get("isp", ""))
            j = f" / {latest['jitter_ms']:.1f} ms" if latest.get("jitter_ms") is not None else ""
            self.kpi_ping.set_value(f"{latest['ping_ms']:.1f} ms{j}", latest.get("server_location", ""))
        ordered = list(reversed(valid))
        self.chart_speed.set_data(
            [str(x["executed_at"])[:16] for x in ordered],
            [
                ("Download", [float(x["download_mbps"]) for x in ordered], self._palette.accent),
                ("Upload", [float(x["upload_mbps"]) for x in ordered], self._palette.success),
            ],
            unit="Mbps",
        )
        self.tbl.set_rows(
            items,
            formatters={
                "executed_at": lambda v, _r: str(v)[:19].replace("T", " "),
                "error_message": lambda v, r: v if r.get("is_error") else "OK",
            },
        )

    def _apply_latency(self, data: Dict[str, Any]) -> None:
        gp = data.get("gping", {})
        samples = data.get("samples", [])
        gw = [s for s in samples if s.get("is_gateway") and s.get("rtt_ms") is not None]
        if gw:
            last = gw[-1]
            self.kpi_gping.set_value(
                f"{last['rtt_ms']:.1f} ms",
                f"Jitter: {last.get('jitter_ms') or 0:.1f} ms | gping: {'installed' if gp.get('available') else 'missing'}",
            )
        else:
            self.kpi_gping.set_value(
                "Ready",
                f"gping: {gp.get('version') or ('available' if gp.get('available') else 'missing')}",
            )
        self.chart_lat.set_data(
            [str(s["sampled_at"])[11:19] for s in samples],
            [
                ("RTT ms", [float(s["rtt_ms"] or 0.0) for s in samples], self._palette.info),
                ("Jitter ms", [float(s["jitter_ms"] or 0.0) for s in samples], self._palette.warning),
            ],
            unit="ms",
        )


class ServerMonitoringView(BaseView):
    """10. Server Monitoring (Glances / psutil / htop / btop / Docker / Backup)."""

    def __init__(self, api: NetmonApiClient, palette: ThemePalette, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(api, palette, parent)
        hdr = QtWidgets.QHBoxLayout()
        t = QtWidgets.QLabel("Monitoring Server Health & Resources")
        t.setObjectName("SectionTitle")
        hdr.addWidget(t, 1)
        btn_backup = QtWidgets.QPushButton("Backup Database")
        btn_backup.clicked.connect(self._backup)
        btn_ret = QtWidgets.QPushButton("Run Retention")
        btn_ret.clicked.connect(self._retention)
        btn_col = QtWidgets.QPushButton("Sample Now")
        btn_col.setObjectName("PrimaryButton")
        btn_col.clicked.connect(self._collect_now)
        hdr.addWidget(btn_backup)
        hdr.addWidget(btn_ret)
        hdr.addWidget(btn_col)
        self.page_layout.addLayout(hdr)

        self.lbl_tools = QtWidgets.QLabel("Checking Glances / htop / btop availability...")
        self.lbl_tools.setObjectName("MutedText")
        self.page_layout.addWidget(self.lbl_tools)

        kpis = QtWidgets.QHBoxLayout()
        self.kpi_cpu = StatCard("Server CPU", "0%")
        self.kpi_ram = StatCard("Server RAM", "0%")
        self.kpi_disk = StatCard("Server Disk", "0%")
        self.kpi_load = StatCard("Load Avg (1/5/15m)", "--")
        for c in (self.kpi_cpu, self.kpi_ram, self.kpi_disk, self.kpi_load):
            kpis.addWidget(c)
        self.page_layout.addLayout(kpis)

        c_card = GlassCard("Server Utilization History (%)")
        self.chart = LineChartWidget()
        self.chart.set_palette(palette)
        c_card.body_layout().addWidget(self.chart)
        self.page_layout.addWidget(c_card)

        self.tbl_containers = SortableTable([("name", "Container Name"), ("image", "Image"), ("status", "Status")])
        self.tbl_containers.setMinimumHeight(180)
        d_card = GlassCard("Docker Containers")
        d_card.body_layout().addWidget(self.tbl_containers)
        self.page_layout.addWidget(d_card)

    def on_theme_changed(self, palette: ThemePalette) -> None:
        self.chart.set_palette(palette)

    def refresh(self) -> None:
        run_async(self.api.get_server_metrics, on_success=self._apply)

    def _collect_now(self) -> None:
        run_async(self.api.collect_server_metrics, on_success=lambda _r: self.refresh())

    def _backup(self) -> None:
        run_async(
            self.api.create_backup,
            on_success=lambda r: self.status_message.emit(f"Backup saved: {r.get('backup_path')}"),
            on_error=lambda e: self.status_message.emit(f"Backup failed: {e}"),
        )

    def _retention(self) -> None:
        run_async(
            self.api.run_retention,
            on_success=lambda r: self.status_message.emit(f"Retention pruned: {r.get('deleted')}"),
        )

    def _apply(self, data: Dict[str, Any]) -> None:
        tools = data.get("tools", {})
        self.lbl_tools.setText(
            f"Server Diagnostics — Glances CLI: {tools.get('glances_cli')}  |  "
            f"htop: {tools.get('htop')}  |  btop: {tools.get('btop')}  |  "
            f"Note: Server host stats are distinct from paired remote endpoint devices."
        )
        items = data.get("items", [])
        if items:
            last = items[-1]
            self.kpi_cpu.set_value(f"{last['cpu_percent']:.1f}%", f"Procs: {last['process_count']} | {last['source']}")
            self.kpi_ram.set_value(
                f"{last['ram_percent']:.1f}%",
                f"Swap: {last['swap_percent']:.1f}%",
            )
            self.kpi_disk.set_value(
                f"{last['disk_percent']:.1f}%",
                f"R: {last['disk_read_bps']/1024:.1f} KB/s | W: {last['disk_write_bps']/1024:.1f} KB/s",
            )
            self.kpi_load.set_value(
                f"{last['load_1m']:.2f}",
                f"5m: {last['load_5m']:.2f} | 15m: {last['load_15m']:.2f}",
            )
            self.tbl_containers.set_rows(last.get("docker_containers", []))

        self.chart.set_data(
            [str(x["collected_at"])[11:19] for x in items],
            [
                ("CPU %", [float(x["cpu_percent"]) for x in items], self._palette.accent),
                ("RAM %", [float(x["ram_percent"]) for x in items], self._palette.warning),
                ("Disk %", [float(x["disk_percent"]) for x in items], self._palette.info),
            ],
            unit="%",
        )


class EventsView(BaseView):
    """11. Network Event Logs, Security Audit Logs, and Data Deletion controls."""

    def __init__(self, api: NetmonApiClient, palette: ThemePalette, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(api, palette, parent)
        hdr = QtWidgets.QHBoxLayout()
        t = QtWidgets.QLabel("Event & Security Audit Logs")
        t.setObjectName("SectionTitle")
        hdr.addWidget(t, 1)
        btn_purge = QtWidgets.QPushButton("Purge Activity Logs...")
        btn_purge.setObjectName("DangerButton")
        btn_purge.clicked.connect(self._purge_dialog)
        btn_exp = QtWidgets.QPushButton("Export Events CSV")
        btn_exp.clicked.connect(self._export)
        hdr.addWidget(btn_purge)
        hdr.addWidget(btn_exp)
        self.page_layout.addLayout(hdr)

        tabs = QtWidgets.QTabWidget()
        self.tbl_events = SortableTable(
            [("created_at", "Timestamp"), ("event_type", "Event Type"), ("severity", "Severity"), ("title", "Title"), ("message", "Message")]
        )
        self.tbl_audit = SortableTable(
            [("created_at", "Timestamp"), ("actor", "Actor"), ("action", "Action"), ("target_type", "Target"), ("target_id", "ID"), ("ip_address", "Client IP")]
        )
        tabs.addTab(self.tbl_events, "Network & Device Events")
        tabs.addTab(self.tbl_audit, "Security Audit Log")
        self.page_layout.addWidget(tabs, 1)

    def refresh(self) -> None:
        fmt_ts = {"created_at": lambda v, _r: str(v)[:19].replace("T", " ")}
        run_async(
            self.api.list_events,
            on_success=lambda res: self.tbl_events.set_rows(res.get("items", []), formatters=fmt_ts),
        )
        run_async(
            self.api.list_audit_logs,
            on_success=lambda res: self.tbl_audit.set_rows(res.get("items", []), formatters=fmt_ts),
        )

    def _export(self) -> None:
        path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Export Events", "netmon_events.csv", "*.csv")
        if not path:
            return
        run_async(
            lambda: self.api.export_dataset("events", fmt="csv"),
            on_success=lambda text: (open(path, "w", encoding="utf-8").write(text), self.status_message.emit(f"Exported to {path}")),
        )

    def _purge_dialog(self) -> None:
        scope, ok = QtWidgets.QInputDialog.getItem(
            self,
            "Data Deletion",
            "Select telemetry dataset to permanently delete:",
            ["applications", "websites", "traffic", "all"],
            0,
            False,
        )
        if ok and scope:
            run_async(
                lambda: self.api.purge_telemetry(scope),
                on_success=lambda r: (self.status_message.emit(f"Purged {scope}: {r.get('deleted')}"), self.refresh()),
            )
