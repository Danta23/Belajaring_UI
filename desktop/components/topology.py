"""Interactive QPainter LAN Topology visualization canvas."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Tuple

from PyQt5 import QtCore, QtGui, QtWidgets

from desktop.themes.engine import ThemePalette


class TopologyCanvas(QtWidgets.QWidget):
    """Interactive pan/zoom network topology map with clickable device nodes."""

    device_selected = QtCore.pyqtSignal(int)

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(420)
        self.setMouseTracking(True)
        self._nodes: List[Dict[str, Any]] = []
        self._edges: List[Dict[str, Any]] = []
        self._positions: Dict[str, QtCore.QPointF] = {}
        self._hovered_id: Optional[str] = None
        self._selected_id: Optional[str] = None
        self._zoom: float = 1.0
        self._pan = QtCore.QPointF(0, 0)
        self._drag_start: Optional[QtCore.QPoint] = None
        self._palette: Optional[ThemePalette] = None

    def set_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        self.update()

    def set_topology(self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]) -> None:
        self._nodes = nodes
        self._edges = edges
        self._layout_nodes()
        self.update()

    def _layout_nodes(self) -> None:
        self._positions.clear()
        if not self._nodes:
            return

        cx, cy = 0.0, 0.0
        internet = [n for n in self._nodes if n.get("kind") == "internet"]
        gateways = [n for n in self._nodes if n.get("is_gateway")]
        switches = [n for n in self._nodes if n.get("category") == "switch" and not n.get("is_gateway")]
        endpoints = [
            n
            for n in self._nodes
            if n not in internet and n not in gateways and n not in switches
        ]

        for n in internet:
            self._positions[n["id"]] = QtCore.QPointF(cx, cy - 230)
        for i, n in enumerate(gateways):
            offset = (i - (len(gateways) - 1) / 2.0) * 160
            self._positions[n["id"]] = QtCore.QPointF(cx + offset, cy - 95)

        if switches:
            for i, n in enumerate(switches):
                offset = (i - (len(switches) - 1) / 2.0) * 180
                self._positions[n["id"]] = QtCore.QPointF(cx + offset, cy + 25)

        radius = max(175.0, min(280.0, 120.0 + len(endpoints) * 11.0))
        count = max(1, len(endpoints))
        for i, n in enumerate(endpoints):
            angle = (2.0 * math.pi * i) / count - math.pi / 2.0
            ring_scale = 1.0 if i % 2 == 0 or count <= 10 else 1.25
            self._positions[n["id"]] = QtCore.QPointF(
                cx + math.cos(angle) * radius * ring_scale,
                cy + 75 + math.sin(angle) * (radius * 0.72 * ring_scale),
            )

    def _to_screen(self, pt: QtCore.QPointF) -> QtCore.QPointF:
        return QtCore.QPointF(
            self.width() / 2.0 + self._pan.x() + pt.x() * self._zoom,
            self.height() / 2.0 + self._pan.y() + pt.y() * self._zoom,
        )

    def _node_at(self, pos: QtCore.QPoint) -> Optional[Dict[str, Any]]:
        hit_r = 26.0 * self._zoom
        for n in self._nodes:
            world = self._positions.get(n["id"])
            if world is None:
                continue
            sc = self._to_screen(world)
            if math.hypot(pos.x() - sc.x(), pos.y() - sc.y()) <= hit_r:
                return n
        return None

    def wheelEvent(self, event: QtGui.QWheelEvent) -> None:
        delta = event.angleDelta().y()
        factor = 1.12 if delta > 0 else 0.89
        self._zoom = max(0.45, min(2.4, self._zoom * factor))
        self.update()

    def mousePressEvent(self, event: QtGui.QMouseEvent) -> None:
        if event.button() == QtCore.Qt.LeftButton:
            node = self._node_at(event.pos())
            if node is not None:
                self._selected_id = node["id"]
                if node.get("device_id") is not None:
                    self.device_selected.emit(int(node["device_id"]))
                self.update()
                return
            self._drag_start = event.pos()

    def mouseMoveEvent(self, event: QtGui.QMouseEvent) -> None:
        if self._drag_start is not None:
            diff = event.pos() - self._drag_start
            self._pan += QtCore.QPointF(diff.x(), diff.y())
            self._drag_start = event.pos()
            self.update()
            return
        node = self._node_at(event.pos())
        new_hover = node["id"] if node else None
        if new_hover != self._hovered_id:
            self._hovered_id = new_hover
            self.setCursor(QtCore.Qt.PointingHandCursor if node else QtCore.Qt.ArrowCursor)
            self.update()

    def mouseReleaseEvent(self, _event: QtGui.QMouseEvent) -> None:
        self._drag_start = None

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.Antialiasing, True)

        bg_surface = QtGui.QColor(self._palette.bg_surface_alt if self._palette else "#1E273B")
        text_p = QtGui.QColor(self._palette.text_primary if self._palette else "#F1F5F9")
        text_s = QtGui.QColor(self._palette.text_secondary if self._palette else "#94A3B8")
        accent = QtGui.QColor(self._palette.accent if self._palette else "#3B82F6")
        border_col = QtGui.QColor(self._palette.border_strong if self._palette else "#475569")

        if not self._nodes:
            painter.setPen(text_s)
            painter.drawText(self.rect(), QtCore.Qt.AlignCenter, "Run Network Discovery to populate topology")
            return

        # Draw edges first
        for edge in self._edges:
            p1 = self._positions.get(edge["source"])
            p2 = self._positions.get(edge["target"])
            if p1 is None or p2 is None:
                continue
            s1, s2 = self._to_screen(p1), self._to_screen(p2)
            verified = bool(edge.get("verified"))
            edge_col = QtGui.QColor(accent if verified else border_col)
            edge_col.setAlpha(180 if verified else 120)
            style = QtCore.Qt.SolidLine if verified else QtCore.Qt.DashLine
            painter.setPen(QtGui.QPen(edge_col, 2.0 if verified else 1.4, style))
            painter.drawLine(s1, s2)

        # Draw nodes
        status_colors = {
            "online": "#10B981",
            "offline": "#EF4444",
            "unknown": "#F59E0B",
        }
        cat_glyphs = {
            "internet": "☁",
            "router": "⌘",
            "switch": "⇄",
            "smartphone": "📱",
            "tablet": "▯",
            "laptop": "💻",
            "desktop": "🖥",
            "mac": "",
            "windows": "⊞",
            "linux": "🐧",
            "smart_tv": "📺",
            "playstation": "🎮",
            "printer": "🖨",
            "iot": "◈",
        }

        for n in self._nodes:
            world = self._positions.get(n["id"])
            if world is None:
                continue
            sc = self._to_screen(world)
            r = 22.0 * self._zoom
            nid = n["id"]
            st_col = QtGui.QColor(status_colors.get(n.get("status", "unknown"), "#94A3B8"))

            if nid in (self._hovered_id, self._selected_id):
                halo = QtGui.QColor(accent)
                halo.setAlpha(70)
                painter.setPen(QtCore.Qt.NoPen)
                painter.setBrush(halo)
                painter.drawEllipse(sc, r + 8, r + 8)

            painter.setBrush(bg_surface)
            painter.setPen(QtGui.QPen(st_col, 2.5))
            painter.drawEllipse(sc, r, r)

            glyph = cat_glyphs.get(n.get("kind") or n.get("category", "other"), "●")
            painter.setPen(text_p)
            painter.setFont(QtGui.QFont("sans-serif", max(9, int(12 * self._zoom))))
            painter.drawText(QtCore.QRectF(sc.x() - r, sc.y() - r, r * 2, r * 2), QtCore.Qt.AlignCenter, glyph)

            lbl = str(n.get("label", ""))[:22]
            ip = n.get("ipv4") or ""
            painter.setFont(QtGui.QFont("sans-serif", max(8, int(9 * self._zoom)), QtGui.QFont.DemiBold))
            painter.drawText(
                QtCore.QRectF(sc.x() - 75, sc.y() + r + 3, 150, 16),
                QtCore.Qt.AlignCenter,
                lbl,
            )
            if ip:
                painter.setPen(text_s)
                painter.setFont(QtGui.QFont("monospace", max(7, int(8 * self._zoom))))
                painter.drawText(
                    QtCore.QRectF(sc.x() - 75, sc.y() + r + 18, 150, 14),
                    QtCore.Qt.AlignCenter,
                    ip,
                )
