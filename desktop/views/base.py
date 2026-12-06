"""Base view class with theme updates and non-blocking async refresh support."""

from __future__ import annotations

from typing import Optional

from PyQt5 import QtCore, QtWidgets

from desktop.client import NetmonApiClient
from desktop.themes.engine import ThemePalette


class BaseView(QtWidgets.QScrollArea):
    """Scrollable page base shared by all 12 navigation views."""

    open_device_requested = QtCore.pyqtSignal(int)
    status_message = QtCore.pyqtSignal(str)

    def __init__(
        self,
        api: NetmonApiClient,
        palette: ThemePalette,
        parent: Optional[QtWidgets.QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.api = api
        self._palette = palette
        self.setWidgetResizable(True)
        self._container = QtWidgets.QWidget()
        self.page_layout = QtWidgets.QVBoxLayout(self._container)
        self.page_layout.setContentsMargins(20, 18, 20, 22)
        self.page_layout.setSpacing(14)
        self.setWidget(self._container)

    def set_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        self.on_theme_changed(palette)

    def on_theme_changed(self, palette: ThemePalette) -> None:
        pass

    def refresh(self) -> None:
        pass
