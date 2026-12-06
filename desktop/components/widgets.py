"""Core Liquid Glass / Fluent UI cards, KPI tiles, sidebar, and tables."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from PyQt5 import QtCore, QtGui, QtWidgets

from desktop.themes.engine import ThemePalette


class GlassCard(QtWidgets.QFrame):
    """Layered translucent panel with subtle specular border."""

    def __init__(
        self,
        title: Optional[str] = None,
        subtitle: Optional[str] = None,
        alt: bool = False,
        parent: Optional[QtWidgets.QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("GlassCardAlt" if alt else "GlassCard")
        self.root_layout = QtWidgets.QVBoxLayout(self)
        self.root_layout.setContentsMargins(16, 14, 16, 14)
        self.root_layout.setSpacing(10)

        if title:
            header = QtWidgets.QHBoxLayout()
            title_col = QtWidgets.QVBoxLayout()
            title_col.setSpacing(2)
            self.title_label = QtWidgets.QLabel(title)
            self.title_label.setObjectName("CardTitle")
            title_col.addWidget(self.title_label)
            if subtitle:
                self.subtitle_label = QtWidgets.QLabel(subtitle)
                self.subtitle_label.setObjectName("MutedText")
                self.subtitle_label.setWordWrap(True)
                title_col.addWidget(self.subtitle_label)
            else:
                self.subtitle_label = None
            header.addLayout(title_col, 1)
            self.header_actions = QtWidgets.QHBoxLayout()
            header.addLayout(self.header_actions)
            self.root_layout.addLayout(header)
        else:
            self.title_label = None
            self.subtitle_label = None
            self.header_actions = None

    def body_layout(self) -> QtWidgets.QVBoxLayout:
        return self.root_layout


class StatCard(GlassCard):
    """Animated KPI metric card with status pill and source/subtext."""

    def __init__(
        self,
        title: str,
        initial_value: str = "--",
        subtext: str = "",
        accent_hex: str = "#3B82F6",
        parent: Optional[QtWidgets.QWidget] = None,
    ) -> None:
        super().__init__(parent=parent)
        self._accent_hex = accent_hex
        self.setMinimumHeight(106)

        top = QtWidgets.QHBoxLayout()
        self.lbl_title = QtWidgets.QLabel(title)
        self.lbl_title.setObjectName("MutedText")
        self.dot = QtWidgets.QLabel("●")
        self.dot.setStyleSheet(f"color: {accent_hex}; font-size: 11pt;")
        top.addWidget(self.lbl_title, 1)
        top.addWidget(self.dot)
        self.root_layout.addLayout(top)

        self.lbl_value = QtWidgets.QLabel(initial_value)
        self.lbl_value.setObjectName("KpiValue")
        self.root_layout.addWidget(self.lbl_value)

        self.lbl_sub = QtWidgets.QLabel(subtext)
        self.lbl_sub.setObjectName("MutedText")
        self.lbl_sub.setWordWrap(True)
        self.root_layout.addWidget(self.lbl_sub)

        self._opacity_fx = QtWidgets.QGraphicsOpacityEffect(self.lbl_value)
        self.lbl_value.setGraphicsEffect(self._opacity_fx)
        self._anim = QtCore.QPropertyAnimation(self._opacity_fx, b"opacity", self)
        self._anim.setDuration(220)
        self._anim.setStartValue(0.45)
        self._anim.setEndValue(1.0)
        self._reduced_motion = False

    def set_reduced_motion(self, reduced: bool) -> None:
        self._reduced_motion = reduced

    def set_value(self, value_text: str, subtext: Optional[str] = None, color_hex: Optional[str] = None) -> None:
        changed = self.lbl_value.text() != value_text
        self.lbl_value.setText(value_text)
        if subtext is not None:
            self.lbl_sub.setText(subtext)
        if color_hex:
            self._accent_hex = color_hex
            self.dot.setStyleSheet(f"color: {color_hex}; font-size: 11pt;")
        if changed and not self._reduced_motion:
            self._anim.stop()
            self._anim.start()


class SortableTable(QtWidgets.QTableWidget):
    """Consistent themed data table with sorting and row payload tracking."""

    row_activated = QtCore.pyqtSignal(dict)

    def __init__(self, columns: List[tuple[str, str]], parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(0, len(columns), parent)
        self.columns = columns  # list of (key, header_label)
        self._rows_data: List[Dict[str, Any]] = []
        self.setHorizontalHeaderLabels([label for _, label in columns])
        for index, (_key, label) in enumerate(columns):
            header_item = self.horizontalHeaderItem(index)
            if header_item:
                header_item.setToolTip(label)
        self.setAlternatingRowColors(True)
        self.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
        self.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.setSortingEnabled(True)
        self.verticalHeader().setVisible(False)
        self.horizontalHeader().setStretchLastSection(True)
        self.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Interactive)
        self.cellDoubleClicked.connect(self._on_double_click)

    def set_rows(self, rows: List[Dict[str, Any]], formatters: Optional[Dict[str, Callable[[Any, Dict[str, Any]], str]]] = None) -> None:
        was_sorting = self.isSortingEnabled()
        self.setSortingEnabled(False)
        self._rows_data = list(rows)
        self.setRowCount(len(rows))
        fmts = formatters or {}

        for r_idx, row in enumerate(rows):
            for c_idx, (key, _label) in enumerate(self.columns):
                raw = row.get(key)
                text = fmts[key](raw, row) if key in fmts else ("" if raw is None else str(raw))
                item = QtWidgets.QTableWidgetItem(text)
                item.setData(QtCore.Qt.UserRole, r_idx)
                if text:
                    item.setToolTip(text)
                if isinstance(raw, (int, float)):
                    item.setData(QtCore.Qt.EditRole, raw)
                self.setItem(r_idx, c_idx, item)
        self.setSortingEnabled(was_sorting)

    def selected_row_payload(self) -> Optional[Dict[str, Any]]:
        row_idx = self.currentRow()
        if row_idx < 0:
            return None
        item = self.item(row_idx, 0)
        if not item:
            return None
        orig = item.data(QtCore.Qt.UserRole)
        if isinstance(orig, int) and 0 <= orig < len(self._rows_data):
            return self._rows_data[orig]
        return None

    def _on_double_click(self, row_idx: int, _col: int) -> None:
        item = self.item(row_idx, 0)
        if not item:
            return
        orig = item.data(QtCore.Qt.UserRole)
        if isinstance(orig, int) and 0 <= orig < len(self._rows_data):
            self.row_activated.emit(self._rows_data[orig])


class SidebarNav(QtWidgets.QFrame):
    """Primary 12-section sidebar navigation with status footer."""

    nav_selected = QtCore.pyqtSignal(str)
    theme_toggle_clicked = QtCore.pyqtSignal()

    NAV_ITEMS = [
        ("overview", "Overview", "◈"),
        ("devices", "Devices", "▣"),
        ("discovery", "Network Discovery", "◎"),
        ("traffic", "Live Traffic", "⇅"),
        ("app_analytics", "Application Analytics", "◫"),
        ("web_analytics", "Website Analytics", "◉"),
        ("timeline", "Activity Timeline", "◷"),
        ("topology", "Network Map", "❖"),
        ("speedtest", "Internet Speed", "⚡"),
        ("server", "Server Monitoring", "⚙"),
        ("events", "Event Logs", "☰"),
        ("settings", "Settings", "✦"),
    ]

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(parent)
        self.setObjectName("SidebarFrame")
        self.setFixedWidth(236)
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(14, 18, 14, 14)
        layout.setSpacing(6)

        brand = QtWidgets.QLabel("NETMON_UI")
        brand.setStyleSheet("font-size: 15pt; font-weight: 800; letter-spacing: 1px;")
        tagline = QtWidgets.QLabel("Authorized LAN Intelligence")
        tagline.setObjectName("MutedText")
        layout.addWidget(brand)
        layout.addWidget(tagline)
        layout.addSpacing(10)

        self.buttons: Dict[str, QtWidgets.QPushButton] = {}
        for key, label, glyph in self.NAV_ITEMS:
            btn = QtWidgets.QPushButton(f"  {glyph}   {label}")
            btn.setObjectName("NavItemButton")
            btn.setCursor(QtCore.Qt.PointingHandCursor)
            btn.clicked.connect(lambda _checked=False, k=key: self.nav_selected.emit(k))
            layout.addWidget(btn)
            self.buttons[key] = btn

        layout.addStretch(1)

        self.ws_status = QtWidgets.QLabel("● Connecting...")
        self.ws_status.setObjectName("MutedText")
        self.ws_status.setWordWrap(True)
        layout.addWidget(self.ws_status)

        self.btn_theme = QtWidgets.QPushButton("◐  Toggle Dark / Light")
        self.btn_theme.setCursor(QtCore.Qt.PointingHandCursor)
        self.btn_theme.clicked.connect(self.theme_toggle_clicked.emit)
        layout.addWidget(self.btn_theme)

        self.set_active("overview")

    def set_active(self, key: str) -> None:
        for k, btn in self.buttons.items():
            btn.setProperty("active", k == key)
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def set_ws_status(self, connected: bool, text: str, palette: Optional[ThemePalette] = None) -> None:
        color = (palette.success if palette else "#10B981") if connected else (palette.warning if palette else "#F59E0B")
        self.ws_status.setText(f"● {text}")
        self.ws_status.setStyleSheet(f"color: {color}; font-size: 10pt;")
