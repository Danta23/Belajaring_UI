"""2. Devices Inventory view with search, filtering, column customization, pagination, and export."""

from __future__ import annotations

from typing import Any, Dict, Optional

from PyQt5 import QtGui, QtWidgets

from desktop.client import NetmonApiClient, run_async
from desktop.components import GlassCard, SortableTable
from desktop.dialogs import AddDeviceDialog, PairAgentDialog
from desktop.settings import DesktopSettings
from desktop.themes.engine import ThemePalette
from desktop.views.base import BaseView


DEVICE_COLUMNS = [
    ("display_name", "Device Name"),
    ("status", "Status"),
    ("ipv4", "IPv4"),
    ("device_model", "Hardware Model"),
    ("os_name", "OS / Kernel"),
    ("live_bandwidth", "Agent RX / TX"),
    ("display_category", "Category"),
    ("latency_ms", "Latency (ms)"),
    ("agent_paired", "Agent"),
    ("data_source", "Source"),
    ("last_seen", "Last Seen"),
    ("mac_address", "MAC Address"),
    ("manufacturer", "Manufacturer"),
]


class DevicesView(BaseView):
    """Centralized device inventory with sorting, filtering, pagination, and pairing."""

    def __init__(
        self,
        api: NetmonApiClient,
        palette: ThemePalette,
        parent: Optional[QtWidgets.QWidget] = None,
        settings: Optional[DesktopSettings] = None,
    ) -> None:
        super().__init__(api, palette, parent)
        self.settings = settings or DesktopSettings()
        self._page = 1
        self._page_size = 50
        self._total = 0
        self._refresh_in_flight = False

        hdr = QtWidgets.QHBoxLayout()
        t = QtWidgets.QLabel("Devices Inventory")
        t.setObjectName("SectionTitle")
        hdr.addWidget(t, 1)

        btn_add = QtWidgets.QPushButton("+ Register Device")
        btn_add.clicked.connect(self._open_add)
        btn_pair = QtWidgets.QPushButton("Pair Endpoint Agent")
        btn_pair.setObjectName("PrimaryButton")
        btn_pair.clicked.connect(self._open_pair)
        btn_cols = QtWidgets.QPushButton("Columns")
        btn_cols.clicked.connect(self._choose_columns)
        btn_export = QtWidgets.QPushButton("Export CSV")
        btn_export.clicked.connect(lambda: self._export("csv"))
        hdr.addWidget(btn_add)
        hdr.addWidget(btn_pair)
        hdr.addWidget(btn_cols)
        hdr.addWidget(btn_export)
        self.page_layout.addLayout(hdr)

        filter_card = GlassCard()
        f_row = QtWidgets.QHBoxLayout()
        self.ed_search = QtWidgets.QLineEdit()
        self.ed_search.setPlaceholderText("Filter by name, IP, MAC, manufacturer, OS...")
        self.ed_search.returnPressed.connect(self._reset_and_refresh)

        self.cmb_status = QtWidgets.QComboBox()
        self.cmb_status.addItems(["All Statuses", "online", "offline", "unknown"])
        self.cmb_status.currentIndexChanged.connect(self._reset_and_refresh)

        self.cmb_category = QtWidgets.QComboBox()
        self.cmb_category.addItems(
            [
                "All Categories",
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
        self.cmb_category.currentIndexChanged.connect(self._reset_and_refresh)

        self.chk_agent_only = QtWidgets.QCheckBox("Paired Agents Only")
        self.chk_agent_only.stateChanged.connect(self._reset_and_refresh)

        btn_apply = QtWidgets.QPushButton("Filter")
        btn_apply.clicked.connect(self._reset_and_refresh)
        f_row.addWidget(self.ed_search, 2)
        f_row.addWidget(self.cmb_status)
        f_row.addWidget(self.cmb_category)
        f_row.addWidget(self.chk_agent_only)
        f_row.addWidget(btn_apply)
        filter_card.body_layout().addLayout(f_row)
        self.page_layout.addWidget(filter_card)

        self.lbl_data_note = QtWidgets.QLabel(
            "Verified OS, kernel, model, and live RX/TX require a paired endpoint agent. "
            "Network-only OS labels are estimates; MAC/vendor details depend on LAN discovery "
            "and randomized MACs may hide the manufacturer."
        )
        self.lbl_data_note.setObjectName("MutedText")
        self.lbl_data_note.setWordWrap(True)
        self.page_layout.addWidget(self.lbl_data_note)

        self.tbl = SortableTable(DEVICE_COLUMNS)
        self.tbl.setMinimumHeight(420)
        column_widths = {
            "display_name": 125,
            "status": 65,
            "ipv4": 100,
            "device_model": 145,
            "os_name": 130,
            "live_bandwidth": 190,
            "display_category": 75,
            "data_source": 115,
            "last_seen": 155,
            "mac_address": 130,
            "manufacturer": 120,
            "latency_ms": 70,
            "agent_paired": 65,
        }
        for index, (key, _label) in enumerate(DEVICE_COLUMNS):
            if key in column_widths:
                self.tbl.setColumnWidth(index, column_widths[key])
            self.tbl.setColumnHidden(
                index, key not in self.settings.visible_device_columns
            )
        self.tbl.row_activated.connect(lambda row: self.open_device_requested.emit(int(row["id"])))
        self.page_layout.addWidget(self.tbl, 1)

        pager = QtWidgets.QHBoxLayout()
        self.lbl_page = QtWidgets.QLabel("Page 1")
        self.lbl_page.setObjectName("MutedText")
        btn_prev = QtWidgets.QPushButton("← Previous")
        btn_prev.clicked.connect(self._prev_page)
        btn_next = QtWidgets.QPushButton("Next →")
        btn_next.clicked.connect(self._next_page)
        btn_inspect = QtWidgets.QPushButton("Inspect Selected Device")
        btn_inspect.clicked.connect(self._inspect_selected)
        pager.addWidget(self.lbl_page, 1)
        pager.addWidget(btn_inspect)
        pager.addWidget(btn_prev)
        pager.addWidget(btn_next)
        self.page_layout.addLayout(pager)

    def _reset_and_refresh(self) -> None:
        self._page = 1
        self.refresh()

    def _prev_page(self) -> None:
        if self._page > 1:
            self._page -= 1
            self.refresh()

    def _next_page(self) -> None:
        if self._page * self._page_size < self._total:
            self._page += 1
            self.refresh()

    def refresh(self) -> None:
        if self._refresh_in_flight:
            return
        self._refresh_in_flight = True
        status = self.cmb_status.currentText()
        cat = self.cmb_category.currentText()
        params = {
            "search": self.ed_search.text().strip() or None,
            "status": None if status.startswith("All") else status,
            "category": None if cat.startswith("All") else cat,
            "agent_only": "true" if self.chk_agent_only.isChecked() else None,
            "page": self._page,
            "page_size": self._page_size,
        }
        def _load():
            return self.api.list_devices(**params), self.api.get_live_traffic(minutes=1)

        run_async(
            _load,
            on_success=self._apply_devices,
            on_error=self._on_load_error,
        )

    def _on_load_error(self, error: str) -> None:
        self._refresh_in_flight = False
        self.status_message.emit(f"Device load error: {error}")

    def _apply_devices(self, payload: tuple[Dict[str, Any], Dict[str, Any]]) -> None:
        self._refresh_in_flight = False
        res, traffic = payload
        self._total = int(res.get("total", 0))
        rates = {
            int(item["device_id"]): item
            for item in traffic.get("per_device_bandwidth", [])
        }
        items = [
            {
                **item,
                "live_bandwidth": rates.get(int(item["id"])),
            }
            for item in res.get("items", [])
        ]
        self.tbl.set_rows(
            items,
            formatters={
                "status": lambda v, _r: str(v).upper(),
                "os_name": self._format_os_kernel,
                "device_model": lambda v, _r: v or "Not reported",
                "live_bandwidth": lambda _v, r: self._format_live_bandwidth(r),
                "latency_ms": lambda v, _r: f"{v:.1f}" if v is not None else "-",
                "mac_address": lambda v, _r: v or "Not discovered",
                "manufacturer": lambda v, _r: v or "Unknown",
                "agent_paired": lambda v, r: ("Paused" if r.get("agent_paused") else "Paired") if v else "No",
                "last_seen": lambda v, _r: str(v)[:19].replace("T", " "),
            },
        )
        max_p = max(1, (self._total + self._page_size - 1) // self._page_size)
        self.lbl_page.setText(f"Showing {len(items)} of {self._total} devices — Page {self._page} / {max_p}")

    @staticmethod
    def _format_os_version(value: Any, row: Dict[str, Any]) -> str:
        if not value:
            return "Not identified"
        result = str(value)
        version = row.get("os_version")
        if version:
            result = f"{result} {version}"
        if row.get("data_source") == "network_inferred":
            result += " (inferred)"
        return result

    @classmethod
    def _format_os_kernel(cls, value: Any, row: Dict[str, Any]) -> str:
        result = cls._format_os_version(value, row)
        kernel_name = row.get("kernel_name")
        kernel_version = row.get("kernel_version")
        if kernel_name and kernel_version:
            return f"{result} | {kernel_name} {kernel_version}"
        if kernel_version:
            return f"{result} | Kernel {kernel_version}"
        return result

    @staticmethod
    def _format_live_bandwidth(row: Dict[str, Any]) -> str:
        metric = row.get("live_bandwidth")
        if not metric or metric.get("source") != "agent_reported":
            return "No fresh agent data"

        def format_rate(value: Any) -> str:
            rate = max(0.0, float(value or 0.0)) / 1024.0
            return f"{rate / 1024.0:.1f} MB/s" if rate >= 1024.0 else f"{rate:.1f} KB/s"

        rx = format_rate(metric.get("rx_bytes_per_sec"))
        tx = format_rate(metric.get("tx_bytes_per_sec"))
        timestamp = str(metric.get("timestamp") or "")
        sampled_at = f" ({timestamp[11:19]} UTC)" if len(timestamp) >= 19 else ""
        return f"RX {rx} / TX {tx}{sampled_at}"

    def _inspect_selected(self) -> None:
        row = self.tbl.selected_row_payload()
        if row and row.get("id"):
            self.open_device_requested.emit(int(row["id"]))

    def _open_add(self) -> None:
        dlg = AddDeviceDialog(self.api, self)
        if dlg.exec_() == QtWidgets.QDialog.Accepted:
            self.refresh()

    def _open_pair(self) -> None:
        PairAgentDialog(self.api, self).exec_()

    def _choose_columns(self) -> None:
        menu = QtWidgets.QMenu(self)
        for idx, (key, label) in enumerate(DEVICE_COLUMNS):
            act = menu.addAction(label)
            act.setCheckable(True)
            act.setChecked(not self.tbl.isColumnHidden(idx))
            act.triggered.connect(
                lambda checked, c=idx, column_key=key: self._set_column_visible(
                    c, column_key, checked
                )
            )
        menu.exec_(QtGui.QCursor.pos())

    def _set_column_visible(self, index: int, key: str, visible: bool) -> None:
        self.tbl.setColumnHidden(index, not visible)
        visible_keys = [
            column_key
            for column_index, (column_key, _) in enumerate(DEVICE_COLUMNS)
            if not self.tbl.isColumnHidden(column_index)
        ]
        if not visible_keys:
            self.tbl.setColumnHidden(index, False)
            visible_keys = [key]
        self.settings.visible_device_columns = visible_keys
        self.settings.save()

    def _export(self, fmt: str) -> None:
        path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Export Devices", f"netmon_devices.{fmt}", f"*.{fmt}")
        if not path:
            return
        run_async(
            lambda: self.api.export_dataset("devices", fmt=fmt),
            on_success=lambda text: (
                open(path, "w", encoding="utf-8").write(text),
                self.status_message.emit(f"Exported devices to {path}"),
            ),
        )
