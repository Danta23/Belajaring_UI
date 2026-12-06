"""Desktop Qt application lifecycle bootstrap."""

from __future__ import annotations

import sys
from typing import Optional

from PyQt5 import QtCore, QtWidgets

from desktop.assets import app_icon
from desktop.client import NetmonApiClient
from desktop.dialogs import LoginDialog
from desktop.settings import (
    CredentialStoreError,
    DesktopSettings,
    load_session_token,
)
from desktop.themes import ThemeManager
from desktop.windows import MainWindow


def create_qt_application(argv: Optional[list[str]] = None) -> QtWidgets.QApplication:
    QtCore.QCoreApplication.setAttribute(QtCore.Qt.AA_EnableHighDpiScaling, True)
    QtCore.QCoreApplication.setAttribute(QtCore.Qt.AA_UseHighDpiPixmaps, True)
    app = QtWidgets.QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName("Netmon_UI")
    app.setOrganizationName("Netmon_UI")
    app.setWindowIcon(app_icon())
    return app


def run_desktop(skip_login: bool = False) -> int:
    app = create_qt_application()
    settings = DesktopSettings.load()
    theme_manager = ThemeManager(settings)
    theme_manager.apply(app, settings)

    api = NetmonApiClient(base_url=settings.server_url, verify_tls=settings.verify_tls)

    if not skip_login:
        saved_session_token = None
        try:
            saved_session_token = load_session_token(
                settings.server_url, settings.last_username
            )
        except CredentialStoreError as exc:
            QtWidgets.QMessageBox.warning(
                None,
                "Credential Manager Unavailable",
                f"The saved session could not be read securely:\n{exc}\n\n"
                "You can still sign in, but this device may not be able to remember the session.",
            )
        api.session_persisted = saved_session_token is not None
        login = LoginDialog(
            api,
            default_url=settings.server_url,
            default_username=settings.last_username,
            verify_tls=settings.verify_tls,
            saved_session_token=saved_session_token,
        )
        if login.exec_() != QtWidgets.QDialog.Accepted:
            return 0
        settings.server_url = login.selected_url
        settings.last_username = login.selected_username
        settings.verify_tls = login.selected_verify_tls
        settings.save()

    win = MainWindow(api=api, settings=settings, theme_manager=theme_manager)
    win.show()
    return app.exec_()
