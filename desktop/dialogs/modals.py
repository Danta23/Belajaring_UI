"""Desktop dialogs for authentication, pairing, manual devices, and global search."""

from __future__ import annotations

import ipaddress
import platform
import time
import webbrowser
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

from PyQt5 import QtCore, QtWidgets

from desktop.client import NetmonApiClient, run_async
from desktop.components import GlassCard, SortableTable
from desktop.settings import (
    CredentialStoreError,
    delete_session_token,
    save_session_token,
)


class LoginDialog(QtWidgets.QDialog):
    """Modal login & backend connection dialog."""

    def __init__(
        self,
        api: NetmonApiClient,
        default_url: str,
        default_username: str,
        verify_tls: bool,
        parent: Optional[QtWidgets.QWidget] = None,
        saved_session_token: Optional[str] = None,
    ) -> None:
        super().__init__(parent)
        self.api = api
        self._github_only = platform.system() == "Windows"
        self.setWindowTitle("Sign In or Switch Account — Netmon_UI")
        self.setMinimumWidth(420)

        root = QtWidgets.QVBoxLayout(self)
        card = GlassCard(
            "Connect to Netmon_UI Server",
            "Switching accounts signs out the current session first. Local sign-in uses a "
            "Netmon account password; sudo credentials are never requested.",
        )
        form = QtWidgets.QFormLayout()

        self.ed_url = QtWidgets.QLineEdit(default_url)
        self.ed_user = QtWidgets.QLineEdit(default_username)
        self.ed_pass = QtWidgets.QLineEdit()
        self.ed_pass.setEchoMode(QtWidgets.QLineEdit.Password)
        self.ed_pass.setPlaceholderText("Netmon account password (not sudo)")
        self.chk_tls = QtWidgets.QCheckBox("Verify TLS certificates")
        self.chk_tls.setChecked(verify_tls)
        self.chk_remember = QtWidgets.QCheckBox(
            "Remember this device (store session in OS credential manager)"
        )
        self.chk_remember.setChecked(True)

        form.addRow("Server URL", self.ed_url)
        form.addRow("Username or email", self.ed_user)
        form.addRow("Password", self.ed_pass)
        form.addRow("", self.chk_tls)
        form.addRow("", self.chk_remember)
        if self._github_only:
            for field in (self.ed_user, self.ed_pass):
                label = form.labelForField(field)
                if label:
                    label.hide()
                field.hide()
        card.body_layout().addLayout(form)

        self.lbl_error = QtWidgets.QLabel("")
        self.lbl_error.setStyleSheet("color: #EF4444;")
        self.lbl_error.setWordWrap(True)
        card.body_layout().addWidget(self.lbl_error)

        btn_row = QtWidgets.QHBoxLayout()
        self.btn_login = QtWidgets.QPushButton("Sign In")
        self.btn_login.setObjectName("PrimaryButton")
        self.btn_login.clicked.connect(self._attempt_login)
        if self._github_only:
            self.btn_login.hide()
        self.btn_github = QtWidgets.QPushButton("Continue with GitHub")
        self.btn_github.clicked.connect(self._attempt_github_login)
        btn_cancel = QtWidgets.QPushButton("Cancel")
        btn_cancel.clicked.connect(self.reject)
        btn_row.addStretch(1)
        btn_row.addWidget(self.btn_github)
        btn_row.addWidget(btn_cancel)
        btn_row.addWidget(self.btn_login)
        card.body_layout().addLayout(btn_row)

        root.addWidget(card)
        self.ed_pass.returnPressed.connect(self._attempt_login)
        if saved_session_token:
            self.api.token = saved_session_token
            self.btn_login.setEnabled(False)
            self.lbl_error.setText("Restoring the saved session...")
            QtCore.QTimer.singleShot(0, self._restore_session)

    @property
    def selected_url(self) -> str:
        return self.ed_url.text().strip()

    @property
    def selected_username(self) -> str:
        return self.ed_user.text().strip()

    @property
    def selected_verify_tls(self) -> bool:
        return self.chk_tls.isChecked()

    @property
    def remember_session(self) -> bool:
        return self.chk_remember.isChecked()

    def _finish_sign_in(self, fallback_username: str) -> None:
        self.btn_login.setEnabled(True)
        self.btn_github.setEnabled(True)
        account_username = self.api.username or fallback_username
        self.ed_user.setText(account_username)
        try:
            if self.remember_session:
                save_session_token(self.selected_url, account_username, self.api.token or "")
                self.api.session_persisted = True
            elif self.api.session_persisted:
                delete_session_token(self.selected_url, account_username)
                self.api.session_persisted = False
        except CredentialStoreError as exc:
            QtWidgets.QMessageBox.warning(
                self,
                "Session Not Remembered",
                f"You are signed in, but the session could not be saved securely:\n{exc}",
            )
        self.accept()

    def _restore_session(self) -> None:
        def _work():
            from desktop.client.api_client import ApiError

            try:
                user = self.api.get_current_user()
                return {"user": user, "status_code": None}
            except ApiError as exc:
                return {"error": str(exc), "status_code": exc.status_code}

        def _ok(result: Dict[str, Any]) -> None:
            if "user" in result:
                if (
                    self._github_only
                    and result["user"].get("auth_provider") != "github"
                ):
                    self.api.token = None
                    self.api.username = None
                    self.api.role = None
                    try:
                        delete_session_token(
                            self.selected_url, result["user"]["username"]
                        )
                    except CredentialStoreError as exc:
                        self.lbl_error.setText(
                            "Windows sign-in is GitHub-only, and the saved local "
                            f"session could not be removed: {exc}"
                        )
                    else:
                        self.api.session_persisted = False
                        self.lbl_error.setText(
                            "Windows sign-in is GitHub-only. The saved local-account "
                            "session was removed; continue with GitHub."
                        )
                    self.btn_github.setEnabled(True)
                    return
                self.ed_user.setText(result["user"]["username"])
                self.accept()
                return

            self.api.token = None
            self.api.username = None
            self.api.role = None
            if result["status_code"] in (401, 403):
                try:
                    delete_session_token(self.selected_url, self.ed_user.text())
                except CredentialStoreError as exc:
                    self.lbl_error.setText(f"{result['error']} ({exc})")
                else:
                    self.api.session_persisted = False
                    self.lbl_error.setText(
                        "The saved session expired. Please sign in again."
                    )
            else:
                self.lbl_error.setText(
                    f"Could not restore the saved session: {result['error']}"
                )
            self.btn_login.setEnabled(True)

        def _err(message: str) -> None:
            self.api.token = None
            self.api.username = None
            self.api.role = None
            self.lbl_error.setText(f"Could not restore the saved session: {message}")
            self.btn_login.setEnabled(True)

        run_async(_work, on_success=_ok, on_error=_err)

    def _attempt_login(self) -> None:
        if self._github_only:
            self.lbl_error.setText(
                "Windows sign-in is available through GitHub only."
            )
            return
        url = self.ed_url.text().strip()
        user = self.ed_user.text().strip()
        pwd = self.ed_pass.text()
        if not url or not user or not pwd:
            self.lbl_error.setText("Server URL, username, and password are required.")
            return
        self.btn_login.setEnabled(False)
        self.lbl_error.setText("Authenticating...")
        self.api.configure(url, verify_tls=self.chk_tls.isChecked())

        def _work():
            return self.api.login(user, pwd)

        def _ok(_res):
            self._finish_sign_in(user)

        def _err(msg: str):
            self.btn_login.setEnabled(True)
            self.lbl_error.setText(msg)

        run_async(_work, on_success=_ok, on_error=_err)


    def _attempt_github_login(self) -> None:
        url = self.ed_url.text().strip()
        if not url:
            self.lbl_error.setText("Server URL is required.")
            return
        self.api.configure(url, verify_tls=self.chk_tls.isChecked())
        self.btn_login.setEnabled(False)
        self.btn_github.setEnabled(False)
        self.lbl_error.setText(
            "Opening GitHub in your browser. To switch GitHub identities, sign out "
            "of GitHub in that browser first if it reuses the previous account."
        )

        def _work() -> Dict[str, Any]:
            from desktop.client.api_client import ApiError

            flow = self.api.start_github_login()
            if not webbrowser.open(flow["authorization_url"]):
                raise ApiError("Could not open a browser for GitHub sign-in.")

            deadline = time.monotonic() + flow.get("expires_in", 300)
            while time.monotonic() < deadline:
                result = self.api.poll_github_login(flow["poll_token"])
                if result.get("status") == "complete":
                    return result
                time.sleep(2)
            raise ApiError("GitHub sign-in timed out. Please try again.")

        def _ok(_result: Dict[str, Any]) -> None:
            self._finish_sign_in("")

        def _err(message: str) -> None:
            self.btn_login.setEnabled(True)
            self.btn_github.setEnabled(True)
            self.lbl_error.setText(message)

        run_async(_work, on_success=_ok, on_error=_err)


class PairAgentDialog(QtWidgets.QDialog):
    """Opens the authenticated, short-lived device pairing portal."""

    def __init__(self, api: NetmonApiClient, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(parent)
        self.api = api
        self.setWindowTitle("Pair a Device")
        self.setMinimumWidth(480)

        root = QtWidgets.QVBoxLayout(self)
        card = GlassCard(
            "Device Pairing Portal",
            "Approve new device requests and manage paired agents in your browser.",
        )
        notice = QtWidgets.QLabel(
            "The local portal uses HTTP and is not encrypted. Use it only on a trusted "
            "private LAN. Pairing codes expire quickly, and every device requires approval."
        )
        notice.setWordWrap(True)
        notice.setStyleSheet("color: #FBBF24;")
        card.body_layout().addWidget(notice)

        self.lbl_status = QtWidgets.QLabel("")
        self.lbl_status.setWordWrap(True)
        card.body_layout().addWidget(self.lbl_status)

        btns = QtWidgets.QHBoxLayout()
        self.btn_open = QtWidgets.QPushButton("Open Pairing Portal")
        self.btn_open.setObjectName("PrimaryButton")
        self.btn_open.clicked.connect(self._open_portal)
        btn_close = QtWidgets.QPushButton("Close")
        btn_close.clicked.connect(self.accept)
        btns.addStretch(1)
        btns.addWidget(btn_close)
        btns.addWidget(self.btn_open)
        card.body_layout().addLayout(btns)
        root.addWidget(card)

    def _open_portal(self) -> None:
        if self.api.role != "admin":
            self.lbl_status.setText("Only an administrator can manage device pairing.")
            return
        try:
            server = urlsplit(self.api.base_url)
            is_loopback = bool(
                server.scheme in {"http", "https"}
                and server.hostname
                and not server.username
                and not server.password
                and not server.query
                and not server.fragment
                and server.path in {"", "/"}
                and (
                    server.hostname.lower() == "localhost"
                    or ipaddress.ip_address(server.hostname).is_loopback
                )
            )
        except ValueError:
            is_loopback = False
        if not is_loopback:
            self.lbl_status.setText(
                "For security, the desktop can open the pairing portal only through a "
                "loopback URL. Use 127.0.0.1 or an SSH tunnel; no account token was sent."
            )
            return
        self.btn_open.setEnabled(False)
        self.lbl_status.setText("Creating a one-time portal grant...")
        def _work():
            return self.api.create_pairing_portal_grant()

        def _ok(res: Dict[str, Any]):
            portal_url = f"{self.api.base_url.rstrip('/')}/#grant={res['grant']}"
            if webbrowser.open(portal_url):
                self.lbl_status.setText(
                    "Portal opened in your browser. The one-time grant expires in 60 seconds."
                )
            else:
                self.lbl_status.setText(
                    "Could not open a browser automatically. Check the local server connection "
                    "and try again."
                )
            self.btn_open.setEnabled(True)

        def _err(msg: str):
            self.btn_open.setEnabled(True)
            self.lbl_status.setText(f"Could not open the pairing portal: {msg}")

        run_async(_work, on_success=_ok, on_error=_err)


class AddDeviceDialog(QtWidgets.QDialog):
    """Manually register an authorized LAN device."""

    def __init__(self, api: NetmonApiClient, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(parent)
        self.api = api
        self.created_device: Optional[Dict[str, Any]] = None
        self.setWindowTitle("Register Authorized Device")
        self.setMinimumWidth(420)

        root = QtWidgets.QVBoxLayout(self)
        card = GlassCard("Manual Device Registration")
        form = QtWidgets.QFormLayout()
        self.ed_name = QtWidgets.QLineEdit()
        self.ed_ip = QtWidgets.QLineEdit()
        self.ed_mac = QtWidgets.QLineEdit()
        self.ed_host = QtWidgets.QLineEdit()
        self.ed_os = QtWidgets.QLineEdit()
        self.cmb_cat = QtWidgets.QComboBox()
        self.cmb_cat.addItems(
            [
                "desktop",
                "laptop",
                "mac",
                "windows",
                "linux",
                "smartphone",
                "tablet",
                "smart_tv",
                "playstation",
                "router",
                "switch",
                "printer",
                "iot",
                "other",
            ]
        )
        self.chk_gw = QtWidgets.QCheckBox("Mark as primary gateway / router")
        form.addRow("Device Name *", self.ed_name)
        form.addRow("IPv4 Address", self.ed_ip)
        form.addRow("MAC Address", self.ed_mac)
        form.addRow("Hostname", self.ed_host)
        form.addRow("Category", self.cmb_cat)
        form.addRow("Operating System", self.ed_os)
        form.addRow("", self.chk_gw)
        card.body_layout().addLayout(form)

        self.lbl_err = QtWidgets.QLabel("")
        self.lbl_err.setStyleSheet("color: #EF4444;")
        card.body_layout().addWidget(self.lbl_err)

        btns = QtWidgets.QHBoxLayout()
        self.btn_save = QtWidgets.QPushButton("Save Device")
        self.btn_save.setObjectName("PrimaryButton")
        self.btn_save.clicked.connect(self._save)
        btn_cancel = QtWidgets.QPushButton("Cancel")
        btn_cancel.clicked.connect(self.reject)
        btns.addStretch(1)
        btns.addWidget(btn_cancel)
        btns.addWidget(self.btn_save)
        card.body_layout().addLayout(btns)
        root.addWidget(card)

    def _save(self) -> None:
        name = self.ed_name.text().strip()
        if not name:
            self.lbl_err.setText("Device name is required.")
            return
        self.btn_save.setEnabled(False)
        payload = {
            "name": name,
            "ipv4": self.ed_ip.text().strip() or None,
            "mac_address": self.ed_mac.text().strip() or None,
            "hostname": self.ed_host.text().strip() or None,
            "category": self.cmb_cat.currentText(),
            "os_name": self.ed_os.text().strip() or None,
            "is_gateway": self.chk_gw.isChecked(),
        }

        def _ok(dev):
            self.created_device = dev
            self.accept()

        def _err(msg: str):
            self.btn_save.setEnabled(True)
            self.lbl_err.setText(msg)

        run_async(lambda: self.api.create_device(payload), on_success=_ok, on_error=_err)


class SearchResultsDialog(QtWidgets.QDialog):
    """Global search results across devices, apps, domains, and events."""

    device_requested = QtCore.pyqtSignal(int)

    def __init__(self, results: Dict[str, Any], parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"Search Results: {results.get('query', '')}")
        self.resize(760, 520)

        root = QtWidgets.QVBoxLayout(self)
        tabs = QtWidgets.QTabWidget()

        dev_tbl = SortableTable(
            [("display_name", "Name"), ("ipv4", "IPv4"), ("mac_address", "MAC"), ("status", "Status")]
        )
        dev_tbl.set_rows(results.get("devices", []))
        dev_tbl.row_activated.connect(lambda r: self._open_dev(r.get("id")))
        tabs.addTab(dev_tbl, f"Devices ({len(results.get('devices', []))})")

        app_tbl = SortableTable([("app_name", "Application"), ("device_id", "Device ID")])
        app_tbl.set_rows(results.get("applications", []))
        app_tbl.row_activated.connect(lambda r: self._open_dev(r.get("device_id")))
        tabs.addTab(app_tbl, f"Applications ({len(results.get('applications', []))})")

        dom_tbl = SortableTable([("domain", "Domain"), ("device_id", "Device ID")])
        dom_tbl.set_rows(results.get("domains", []))
        dom_tbl.row_activated.connect(lambda r: self._open_dev(r.get("device_id")))
        tabs.addTab(dom_tbl, f"Domains ({len(results.get('domains', []))})")

        evt_tbl = SortableTable([("created_at", "Time"), ("event_type", "Type"), ("title", "Event")])
        evt_tbl.set_rows(results.get("events", []))
        tabs.addTab(evt_tbl, f"Events ({len(results.get('events', []))})")

        root.addWidget(tabs)
        btn_close = QtWidgets.QPushButton("Close")
        btn_close.clicked.connect(self.accept)
        root.addWidget(btn_close, alignment=QtCore.Qt.AlignRight)

    def _open_dev(self, dev_id: Optional[int]) -> None:
        if dev_id is not None:
            self.device_requested.emit(int(dev_id))
            self.accept()
