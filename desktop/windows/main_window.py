"""Primary Netmon_UI desktop window uniting sidebar navigation, global search, and live WebSocket."""

from __future__ import annotations

from typing import Dict, Optional

from PyQt5 import QtCore, QtWidgets

from desktop.assets import app_icon
from desktop.client import NetmonApiClient, RealtimeWebSocketWorker, run_async
from desktop.components import SidebarNav
from desktop.dialogs import LoginDialog, SearchResultsDialog
from desktop.settings import CredentialStoreError, DesktopSettings, delete_session_token
from desktop.themes.engine import ThemeManager, ThemePalette
from desktop.views import (
    ActivityTimelineView,
    ApplicationAnalyticsView,
    DevicesView,
    DiscoveryView,
    EventsView,
    OverviewView,
    ServerMonitoringView,
    SettingsView,
    SpeedtestView,
    TopologyView,
    TrafficView,
    WebsiteAnalyticsView,
)
from desktop.views.base import BaseView
from desktop.windows.device_detail import DeviceDetailDialog


def _should_refresh_view(event_type: str, view_key: str) -> bool:
    if event_type == "agent_telemetry":
        return view_key in {
            "overview",
            "devices",
            "events",
            "topology",
            "app_analytics",
            "web_analytics",
            "timeline",
        }
    if event_type in ("discovery_completed", "event_logged"):
        return view_key in ("overview", "devices", "events", "topology")
    if event_type == "traffic_capture_completed":
        return view_key in ("overview", "traffic", "web_analytics")
    if event_type == "server_metrics":
        return view_key in ("overview", "server")
    return False


class MainWindow(QtWidgets.QMainWindow):
    """Main Netmon_UI desktop shell."""

    def __init__(
        self,
        api: NetmonApiClient,
        settings: DesktopSettings,
        theme_manager: ThemeManager,
        parent: Optional[QtWidgets.QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.api = api
        self.settings = settings
        self.theme_manager = theme_manager
        self._palette: ThemePalette = theme_manager.palette

        self.setWindowTitle("Netmon_UI — Authorized Local Network Intelligence")
        self.setWindowIcon(app_icon())
        self.resize(1360, 860)

        central = QtWidgets.QWidget()
        central.setObjectName("CentralRoot")
        self.setCentralWidget(central)

        root_h = QtWidgets.QHBoxLayout(central)
        root_h.setContentsMargins(0, 0, 0, 0)
        root_h.setSpacing(0)

        self.sidebar = SidebarNav()
        self.sidebar.nav_selected.connect(self.navigate_to)
        self.sidebar.theme_toggle_clicked.connect(self.toggle_dark_light)
        root_h.addWidget(self.sidebar)

        right_col = QtWidgets.QVBoxLayout()
        right_col.setContentsMargins(0, 0, 0, 0)
        right_col.setSpacing(0)

        # Top Bar with Global Search and user session badge
        top_bar = QtWidgets.QFrame()
        top_bar.setObjectName("TopBarFrame")
        top_bar.setFixedHeight(58)
        tb_l = QtWidgets.QHBoxLayout(top_bar)
        tb_l.setContentsMargins(18, 8, 18, 8)

        self.ed_global_search = QtWidgets.QLineEdit()
        self.ed_global_search.setPlaceholderText("Global Search: devices, IPs, MACs, applications, website domains, events...")
        self.ed_global_search.returnPressed.connect(self._run_global_search)
        btn_search = QtWidgets.QPushButton("Search")
        btn_search.clicked.connect(self._run_global_search)

        self.lbl_user = QtWidgets.QLabel(self._user_badge_text())
        self.lbl_user.setObjectName("MutedText")
        btn_reconnect = QtWidgets.QPushButton("Switch Account / Sign Out")
        btn_reconnect.clicked.connect(self._reauthenticate)

        tb_l.addWidget(self.ed_global_search, 1)
        tb_l.addWidget(btn_search)
        tb_l.addSpacing(12)
        tb_l.addWidget(self.lbl_user)
        tb_l.addWidget(btn_reconnect)
        right_col.addWidget(top_bar)

        # Stacked Views
        self.stack = QtWidgets.QStackedWidget()
        right_col.addWidget(self.stack, 1)
        root_h.addLayout(right_col, 1)

        self.views: Dict[str, BaseView] = {
            "overview": OverviewView(api, self._palette),
            "devices": DevicesView(api, self._palette, settings=settings),
            "discovery": DiscoveryView(api, self._palette),
            "traffic": TrafficView(api, self._palette),
            "app_analytics": ApplicationAnalyticsView(api, self._palette),
            "web_analytics": WebsiteAnalyticsView(api, self._palette),
            "timeline": ActivityTimelineView(api, self._palette),
            "topology": TopologyView(api, self._palette),
            "speedtest": SpeedtestView(api, self._palette),
            "server": ServerMonitoringView(api, self._palette),
            "events": EventsView(api, self._palette),
            "settings": SettingsView(api, settings, self._palette),
        }
        self._current_key = "overview"

        for key, view in self.views.items():
            self.stack.addWidget(view)
            view.open_device_requested.connect(self.open_device_detail)
            view.status_message.connect(lambda msg: self.statusBar().showMessage(msg, 6000))

        settings_view = self.views["settings"]
        assert isinstance(settings_view, SettingsView)
        settings_view.settings_updated.connect(self._on_settings_updated)

        self.statusBar().showMessage("Ready")

        # Background WebSocket worker
        self.ws_worker = RealtimeWebSocketWorker(
            api.websocket_url,
            verify_tls=settings.verify_tls,
        )
        self.ws_worker.event_received.connect(self._on_ws_event)
        self.ws_worker.state_changed.connect(
            lambda ok, txt: self.sidebar.set_ws_status(ok, txt, self._palette)
        )
        self.ws_worker.start()

        # Gentle UI refresh timer (non-blocking)
        self._refresh_timer = QtCore.QTimer(self)
        self._refresh_timer.setInterval(15000)
        self._refresh_timer.timeout.connect(self._refresh_active_view)
        self._refresh_timer.start()
        self._event_refresh_timer = QtCore.QTimer(self)
        self._event_refresh_timer.setSingleShot(True)
        self._event_refresh_timer.setInterval(250)
        self._event_refresh_timer.timeout.connect(self._refresh_active_view)

        self.navigate_to("overview")

    def navigate_to(self, key: str) -> None:
        if key not in self.views:
            return
        self._current_key = key
        self.sidebar.set_active(key)
        target = self.views[key]
        self.stack.setCurrentWidget(target)

        if not self.settings.reduced_motion:
            fx = QtWidgets.QGraphicsOpacityEffect(target)
            target.setGraphicsEffect(fx)
            anim = QtCore.QPropertyAnimation(fx, b"opacity", target)
            anim.setDuration(160)
            anim.setStartValue(0.65)
            anim.setEndValue(1.0)
            anim.finished.connect(lambda: target.setGraphicsEffect(None))
            anim.start(QtCore.QAbstractAnimation.DeleteWhenStopped)

        if self.api.token:
            target.refresh()

    def _refresh_active_view(self) -> None:
        if self.api.token and self._current_key in (
            "overview",
            "server",
            "traffic",
            "devices",
            "app_analytics",
            "web_analytics",
        ):
            self.views[self._current_key].refresh()

    def toggle_dark_light(self) -> None:
        self.settings.theme_mode = "light" if self._palette.is_dark else "dark"
        self.settings.save()
        settings_view = self.views["settings"]
        assert isinstance(settings_view, SettingsView)
        settings_view.cmb_theme.setCurrentText(self.settings.theme_mode)
        self._on_settings_updated(self.settings)

    def _on_settings_updated(self, new_settings: DesktopSettings) -> None:
        self.settings = new_settings
        app = QtWidgets.QApplication.instance()
        if isinstance(app, QtWidgets.QApplication):
            self._palette = self.theme_manager.apply(app, new_settings)
            for view in self.views.values():
                view.set_palette(self._palette)
            ov = self.views["overview"]
            if isinstance(ov, OverviewView):
                ov.set_reduced_motion(new_settings.reduced_motion)

    def open_device_detail(self, device_id: int) -> None:
        dlg = DeviceDetailDialog(self.api, device_id, self._palette, self)
        dlg.device_changed.connect(self._refresh_active_view)
        dlg.exec_()

    def _run_global_search(self) -> None:
        q = self.ed_global_search.text().strip()
        if not q:
            return
        run_async(
            lambda: self.api.global_search(q),
            on_success=self._show_search_results,
            on_error=lambda err: self.statusBar().showMessage(f"Search error: {err}", 5000),
        )

    def _show_search_results(self, results: dict) -> None:
        dlg = SearchResultsDialog(results, self)
        dlg.device_requested.connect(self.open_device_detail)
        dlg.exec_()

    def _on_ws_event(self, payload: dict) -> None:
        ev_type = payload.get("type", "")
        if _should_refresh_view(ev_type, self._current_key):
            data = payload.get("data", {})
            if ev_type == "agent_telemetry" and isinstance(data, dict):
                current_view = self.views[self._current_key]
                if isinstance(current_view, ApplicationAnalyticsView):
                    current_view.apply_live_activity(data)
                elif isinstance(current_view, WebsiteAnalyticsView):
                    current_view.apply_live_activity(data)
            self._event_refresh_timer.start()

    def _reauthenticate(self) -> None:
        try:
            if self.api.session_persisted and self.api.username:
                delete_session_token(self.api.base_url, self.api.username)
                self.api.session_persisted = False
        except CredentialStoreError as exc:
            QtWidgets.QMessageBox.warning(
                self,
                "Saved Session Not Removed",
                f"The saved session could not be removed from the OS credential manager:\n{exc}",
            )
        self.api.logout()
        dlg = LoginDialog(
            self.api,
            self.settings.server_url,
            self.settings.last_username,
            self.settings.verify_tls,
            self,
        )
        if dlg.exec_() == QtWidgets.QDialog.Accepted:
            self.settings.server_url = dlg.selected_url
            self.settings.last_username = dlg.selected_username
            self.settings.verify_tls = dlg.selected_verify_tls
            self.settings.save()
            self.lbl_user.setText(self._user_badge_text())
            self._refresh_active_view()
        else:
            self.close()

    def _user_badge_text(self) -> str:
        role = "Administrator" if self.api.role == "admin" else "Member"
        return f"Signed in: {self.api.username or 'offline'} ({role})"

    def closeEvent(self, event) -> None:
        self._refresh_timer.stop()
        self.ws_worker.stop()
        QtCore.QThreadPool.globalInstance().waitForDone(1500)
        super().closeEvent(event)
