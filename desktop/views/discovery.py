"""3. Network Discovery view."""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from PyQt5 import QtWidgets

from desktop.client import NetmonApiClient, run_async
from desktop.components import GlassCard, SortableTable
from desktop.themes.engine import ThemePalette
from desktop.views.base import BaseView


class DiscoveryView(BaseView):
    """Conservative authorized LAN discovery launcher and results browser."""

    def __init__(self, api: NetmonApiClient, palette: ThemePalette, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(api, palette, parent)
        t = QtWidgets.QLabel("Network Discovery Engine")
        t.setObjectName("SectionTitle")
        self.page_layout.addWidget(t)

        cfg_card = GlassCard(
            "Authorized Discovery Scope",
            "Only scan explicitly authorized local subnets. OS fingerprinting reports confidence levels.",
        )
        form = QtWidgets.QFormLayout()
        self.ed_subnets = QtWidgets.QLineEdit()
        self.ed_subnets.setPlaceholderText("Leave blank to auto-detect active local LAN CIDR (e.g., 10.23.0.0/24)")
        form.addRow("Target Subnets (comma separated)", self.ed_subnets)
        cfg_card.body_layout().addLayout(form)

        methods_row = QtWidgets.QHBoxLayout()
        self.method_checks: Dict[str, QtWidgets.QCheckBox] = {}
        for m in ("arp", "icmp", "dns", "mdns", "ssdp", "nmap"):
            chk = QtWidgets.QCheckBox(m.upper())
            chk.setChecked(True)
            self.method_checks[m] = chk
            methods_row.addWidget(chk)
        self.chk_os = QtWidgets.QCheckBox("Nmap OS Fingerprinting (-O)")
        methods_row.addWidget(self.chk_os)
        methods_row.addStretch(1)
        cfg_card.body_layout().addLayout(methods_row)

        actions = QtWidgets.QHBoxLayout()
        self.btn_run = QtWidgets.QPushButton("Run Discovery Scan")
        self.btn_run.setObjectName("PrimaryButton")
        self.btn_run.setEnabled(self.api.role == "admin")
        self.btn_run.clicked.connect(self._run_scan)
        self.lbl_diag = QtWidgets.QLabel(
            "Ready"
            if self.api.role == "admin"
            else "Administrator role required. Configure NETMON_GITHUB_ADMIN_IDS on the server."
        )
        self.lbl_diag.setObjectName("MutedText")
        actions.addWidget(self.btn_run)
        actions.addWidget(self.lbl_diag, 1)
        cfg_card.body_layout().addLayout(actions)
        self.page_layout.addWidget(cfg_card)

        self.tbl = SortableTable(
            [
                ("display_name", "Device"),
                ("ipv4", "IPv4"),
                ("mac_address", "MAC"),
                ("mac_randomized", "Randomized MAC"),
                ("manufacturer", "Manufacturer"),
                ("os_name", "OS Guess"),
                ("identification_confidence", "Confidence"),
                ("discovery_method", "Methods"),
            ]
        )
        self.tbl.setMinimumHeight(360)
        for index, width in enumerate((165, 125, 135, 130, 140, 125, 100, 160)):
            self.tbl.setColumnWidth(index, width)
        self.tbl.row_activated.connect(lambda r: self.open_device_requested.emit(int(r["id"])))
        self.page_layout.addWidget(self.tbl, 1)

    def refresh(self) -> None:
        run_async(
            lambda: self.api.list_devices(page_size=200),
            on_success=lambda res: self.tbl.set_rows(
                res.get("items", []),
                formatters={
                    "mac_randomized": lambda v, _r: "Yes (LAA)" if v else "No",
                    "identification_confidence": lambda v, _r: f"{int(round(float(v or 0) * 100))}%",
                },
            ),
        )

    def _run_scan(self) -> None:
        if self.api.role != "admin":
            self.lbl_diag.setText(
                "Administrator role required. Configure NETMON_GITHUB_ADMIN_IDS on the server."
            )
            return
        subnets = [s.strip() for s in self.ed_subnets.text().split(",") if s.strip()]
        methods = [m for m, chk in self.method_checks.items() if chk.isChecked()]
        if not methods:
            self.lbl_diag.setText("Select at least one discovery method.")
            return
        scope_text = ", ".join(subnets) if subnets else "auto-detected authorized private LANs"
        detail = (
            "Operation: Network discovery\n"
            f"Target scope: {scope_text}\n"
            f"Methods: {', '.join(methods)}\n"
            f"OS fingerprinting: {'enabled' if self.chk_os.isChecked() else 'disabled'}\n\n"
            "Continue only for networks you own or are authorized to monitor."
        )
        if QtWidgets.QMessageBox.question(
            self,
            "Authorize Network Discovery",
            detail,
            QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No,
            QtWidgets.QMessageBox.No,
        ) != QtWidgets.QMessageBox.Yes:
            self.lbl_diag.setText("Discovery canceled.")
            return
        self.btn_run.setEnabled(False)
        self.lbl_diag.setText(f"Scanning {scope_text} asynchronously...")

        run_async(
            lambda: self.api.trigger_discovery(
                subnets,
                enable_os_detection=self.chk_os.isChecked(),
                methods=methods,
            ),
            on_success=self._on_scan_done,
            on_error=lambda err: (
                self.btn_run.setEnabled(True),
                self.lbl_diag.setText(f"Scan error: {err}"),
            ),
        )

    def _on_scan_done(self, res: Dict[str, Any]) -> None:
        self.btn_run.setEnabled(True)
        diag = res.get("diagnostics") or {}
        diag_txt = f" | Diagnostics: {json.dumps(diag)}" if diag else ""
        self.lbl_diag.setText(
            f"Discovered {res.get('discovered_total', 0)} hosts "
            f"(Created: {res.get('created', 0)}, Updated: {res.get('updated', 0)}) "
            f"on {', '.join(res.get('subnets', []))}{diag_txt}"
        )
        self.refresh()
