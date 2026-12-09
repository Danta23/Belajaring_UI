"""Blueprint-style interactive LAN topology canvas."""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

from PyQt5 import QtCore, QtGui, QtWidgets

from desktop.themes.engine import ThemePalette


class TopologyCanvas(QtWidgets.QWidget):
    """Interactive pan/zoom network topology with a layered blueprint layout."""

    device_selected = QtCore.pyqtSignal(int)

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(620)
        self.setMouseTracking(True)
        self._nodes: List[Dict[str, Any]] = []
        self._edges: List[Dict[str, Any]] = []
        self._positions: Dict[str, QtCore.QPointF] = {}
        self._hovered_id: Optional[str] = None
        self._selected_id: Optional[str] = None
        self._zoom = 1.0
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
        """Place devices in separated WAN, gateway, switch, and endpoint bands."""
        self._positions.clear()
        if not self._nodes:
            return

        width = max(720.0, float(self.width()))
        height = max(620.0, float(self.height()))
        internet = [node for node in self._nodes if node.get("kind") == "internet"]
        gateways = [
            node
            for node in self._nodes
            if node.get("is_gateway") and node not in internet
        ]
        switches = [
            node
            for node in self._nodes
            if node.get("category") == "switch" and node not in gateways
        ]
        placed = internet + gateways + switches
        endpoints = [node for node in self._nodes if node not in placed]
        center_x = 0.0

        def place_row(nodes: List[Dict[str, Any]], y: float, max_span: float) -> None:
            if not nodes:
                return
            span = min(max_span, max(0.0, (len(nodes) - 1) * 185.0))
            step = span / max(1, len(nodes) - 1)
            for index, node in enumerate(nodes):
                x = center_x - span / 2.0 + index * step
                self._positions[node["id"]] = QtCore.QPointF(x, y)

        place_row(internet, -height * 0.31, width * 0.45)
        place_row(gateways, -height * 0.13, width * 0.72)
        place_row(switches, height * 0.04, width * 0.82)

        if endpoints:
            columns = max(1, min(len(endpoints), int((width * 0.82) // 185.0)))
            rows = math.ceil(len(endpoints) / columns)
            span = min(width * 0.82, max(0.0, (columns - 1) * 185.0))
            step_x = span / max(1, columns - 1)
            row_spacing = min(150.0, max(98.0, height * 0.12))
            center_y = height * (0.18 if switches else 0.14)
            for index, node in enumerate(endpoints):
                row, column = divmod(index, columns)
                row_count = min(columns, len(endpoints) - row * columns)
                row_span = min(width * 0.82, max(0.0, (row_count - 1) * 185.0))
                row_step = row_span / max(1, row_count - 1)
                x = center_x - row_span / 2.0 + column * row_step
                y = center_y + (row - (rows - 1) / 2.0) * row_spacing
                self._positions[node["id"]] = QtCore.QPointF(x, y)

    def resizeEvent(self, event: QtGui.QResizeEvent) -> None:
        super().resizeEvent(event)
        self._layout_nodes()

    def _to_screen(self, point: QtCore.QPointF) -> QtCore.QPointF:
        return QtCore.QPointF(
            self.width() / 2.0 + self._pan.x() + point.x() * self._zoom,
            self.height() / 2.0 + self._pan.y() + point.y() * self._zoom,
        )

    def _node_at(self, pos: QtCore.QPoint) -> Optional[Dict[str, Any]]:
        hit_radius = 28.0 * self._zoom
        for node in self._nodes:
            world = self._positions.get(node["id"])
            if world is None:
                continue
            screen = self._to_screen(world)
            if math.hypot(pos.x() - screen.x(), pos.y() - screen.y()) <= hit_radius:
                return node
        return None

    def wheelEvent(self, event: QtGui.QWheelEvent) -> None:
        self._zoom = max(0.45, min(2.4, self._zoom * (1.12 if event.angleDelta().y() > 0 else 0.89)))
        self.update()

    def mousePressEvent(self, event: QtGui.QMouseEvent) -> None:
        if event.button() == QtCore.Qt.LeftButton:
            node = self._node_at(event.pos())
            if node is not None:
                self._selected_id = node["id"]
                if node.get("device_id") is not None:
                    self.device_selected.emit(int(node["device_id"]))
                self.update()
            else:
                self._drag_start = event.pos()

    def mouseMoveEvent(self, event: QtGui.QMouseEvent) -> None:
        if self._drag_start is not None:
            delta = event.pos() - self._drag_start
            self._pan += QtCore.QPointF(delta.x(), delta.y())
            self._drag_start = event.pos()
            self.update()
            return
        node = self._node_at(event.pos())
        hovered = node["id"] if node else None
        if hovered != self._hovered_id:
            self._hovered_id = hovered
            self.setCursor(QtCore.Qt.PointingHandCursor if node else QtCore.Qt.ArrowCursor)
            self.update()

    def mouseReleaseEvent(self, _event: QtGui.QMouseEvent) -> None:
        self._drag_start = None

    def _colors(self) -> Dict[str, QtGui.QColor]:
        light = bool(self._palette and not self._palette.is_dark)
        values = {
            "background": "#EAF5FC" if light else "#071B2E",
            "grid": "#B6D5E7" if light else "#163650",
            "major_grid": "#8FB8D0" if light else "#204B69",
            "text": "#123B58" if light else "#E2F5FF",
            "secondary": "#386681" if light else "#8FB7CC",
            "edge": "#177BA8" if light else "#39BDEB",
            "edge_soft": "#78AFC9" if light else "#26749A",
            "frame": "#7EAFC8" if light else "#24516E",
            "node_fill": "#F4FAFE" if light else "#0A2941",
        }
        return {key: QtGui.QColor(value) for key, value in values.items()}

    def _draw_blueprint(self, painter: QtGui.QPainter, colors: Dict[str, QtGui.QColor]) -> None:
        rect = self.rect()
        painter.fillRect(rect, colors["background"])
        minor_step, major_step = 24, 120
        minor = QtGui.QColor(colors["grid"])
        minor.setAlpha(92)
        major = QtGui.QColor(colors["major_grid"])
        major.setAlpha(110)
        for x in range(0, rect.width() + 1, minor_step):
            is_major = x % major_step == 0
            painter.setPen(QtGui.QPen(major if is_major else minor, 1 if is_major else 0.6))
            painter.drawLine(x, 0, x, rect.height())
        for y in range(0, rect.height() + 1, minor_step):
            is_major = y % major_step == 0
            painter.setPen(QtGui.QPen(major if is_major else minor, 1 if is_major else 0.6))
            painter.drawLine(0, y, rect.width(), y)

        frame = rect.adjusted(18, 18, -18, -18)
        painter.setPen(QtGui.QPen(colors["frame"], 1.2))
        painter.setBrush(QtCore.Qt.NoBrush)
        painter.drawRect(frame)
        tick = 16
        for x, dx in ((frame.left(), 1), (frame.right(), -1)):
            for y, dy in ((frame.top(), 1), (frame.bottom(), -1)):
                painter.drawLine(x, y, x + dx * tick, y)
                painter.drawLine(x, y, x, y + dy * tick)

        painter.setPen(colors["secondary"])
        painter.setFont(QtGui.QFont("monospace", 9, QtGui.QFont.DemiBold))
        painter.drawText(frame.adjusted(14, 8, -10, -10), QtCore.Qt.AlignTop | QtCore.Qt.AlignLeft, "NETMON  /  LAN TOPOLOGY")
        painter.drawText(frame.adjusted(10, 8, -14, -10), QtCore.Qt.AlignTop | QtCore.Qt.AlignRight, f"NODES {len(self._nodes):02d}  ·  LINKS {len(self._edges):02d}")

    def _draw_edges(self, painter: QtGui.QPainter, colors: Dict[str, QtGui.QColor]) -> None:
        groups: Dict[Tuple[str, bool], List[QtCore.QPointF]] = defaultdict(list)
        positions = self._positions
        for edge in self._edges:
            source = positions.get(edge.get("source"))
            target = positions.get(edge.get("target"))
            if source is not None and target is not None:
                groups[(edge["source"], bool(edge.get("verified")))].append(target)

        for (source_id, verified), targets in groups.items():
            source = self._to_screen(positions[source_id])
            screen_targets = [self._to_screen(target) for target in targets]
            target_y = sum(point.y() for point in screen_targets) / len(screen_targets)
            bus_y = source.y() + (target_y - source.y()) * 0.52
            edge_color = QtGui.QColor(colors["edge"] if verified else colors["edge_soft"])
            edge_color.setAlpha(220 if verified else 175)
            pen = QtGui.QPen(edge_color, 2.0 if verified else 1.5)
            if not verified:
                pen.setStyle(QtCore.Qt.DashLine)
            pen.setCapStyle(QtCore.Qt.RoundCap)
            painter.setPen(pen)
            painter.drawLine(source, QtCore.QPointF(source.x(), bus_y))
            if len(screen_targets) > 1:
                left = min(point.x() for point in screen_targets)
                right = max(point.x() for point in screen_targets)
                painter.drawLine(QtCore.QPointF(left, bus_y), QtCore.QPointF(right, bus_y))
            for target in screen_targets:
                painter.drawLine(QtCore.QPointF(target.x(), bus_y), target)
                painter.setBrush(edge_color)
                painter.setPen(QtCore.Qt.NoPen)
                painter.drawEllipse(QtCore.QPointF(target.x(), bus_y), 2.4, 2.4)

    @staticmethod
    def _draw_device_symbol(
        painter: QtGui.QPainter, center: QtCore.QPointF, category: str, color: QtGui.QColor
    ) -> None:
        painter.save()
        painter.setPen(QtGui.QPen(color, 1.7))
        painter.setBrush(QtCore.Qt.NoBrush)
        x, y = center.x(), center.y()
        if category in {"router", "internet"}:
            body = QtCore.QRectF(x - 12, y - 8, 24, 16)
            painter.drawRoundedRect(body, 3, 3)
            painter.drawLine(QtCore.QPointF(x - 7, y + 2), QtCore.QPointF(x + 7, y + 2))
            painter.drawEllipse(QtCore.QPointF(x - 6, y - 3), 1.4, 1.4)
            painter.drawEllipse(QtCore.QPointF(x, y - 3), 1.4, 1.4)
            painter.drawEllipse(QtCore.QPointF(x + 6, y - 3), 1.4, 1.4)
        elif category == "switch":
            body = QtCore.QRectF(x - 14, y - 8, 28, 16)
            painter.drawRoundedRect(body, 2, 2)
            for offset in (-8, -3, 3, 8):
                painter.drawEllipse(QtCore.QPointF(x + offset, y), 1.3, 1.3)
        elif category in {"smartphone", "tablet"}:
            body = QtCore.QRectF(x - 8, y - 13, 16, 26)
            painter.drawRoundedRect(body, 3, 3)
            painter.drawLine(QtCore.QPointF(x - 3, y + 8), QtCore.QPointF(x + 3, y + 8))
        else:
            body = QtCore.QRectF(x - 13, y - 9, 26, 18)
            painter.drawRoundedRect(body, 2, 2)
            painter.drawLine(QtCore.QPointF(x, y + 9), QtCore.QPointF(x, y + 13))
            painter.drawLine(QtCore.QPointF(x - 7, y + 13), QtCore.QPointF(x + 7, y + 13))
        painter.restore()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.Antialiasing, True)
        colors = self._colors()
        self._draw_blueprint(painter, colors)

        if not self._nodes:
            painter.setPen(colors["secondary"])
            painter.setFont(QtGui.QFont("sans-serif", 12))
            painter.drawText(self.rect(), QtCore.Qt.AlignCenter, "Run Network Discovery to map this network")
            return

        self._draw_edges(painter, colors)
        status_colors = {"online": "#2CCB91", "offline": "#F06A72", "unknown": "#E5B84B"}
        for node in self._nodes:
            world = self._positions.get(node["id"])
            if world is None:
                continue
            screen = self._to_screen(world)
            radius = 24.0 * self._zoom
            node_id = node["id"]
            status = QtGui.QColor(status_colors.get(node.get("status", "unknown"), "#9AAFC0"))
            if node_id in (self._hovered_id, self._selected_id):
                halo = QtGui.QColor(colors["edge"])
                halo.setAlpha(65)
                painter.setPen(QtCore.Qt.NoPen)
                painter.setBrush(halo)
                painter.drawEllipse(screen, radius + 9, radius + 9)

            painter.setBrush(colors["node_fill"])
            painter.setPen(QtGui.QPen(status, 2.4))
            painter.drawEllipse(screen, radius, radius)
            category = str(node.get("kind") or node.get("category") or "device")
            self._draw_device_symbol(painter, screen, category, colors["text"])

            label = str(node.get("label", ""))[:28]
            ip = str(node.get("ipv4") or "")
            painter.setPen(colors["text"])
            painter.setFont(QtGui.QFont("sans-serif", max(8, int(9 * self._zoom)), QtGui.QFont.DemiBold))
            painter.drawText(
                QtCore.QRectF(screen.x() - 92, screen.y() + radius + 5, 184, 16),
                QtCore.Qt.AlignCenter,
                label,
            )
            if ip:
                painter.setPen(colors["secondary"])
                painter.setFont(QtGui.QFont("monospace", max(7, int(8 * self._zoom))))
                painter.drawText(
                    QtCore.QRectF(screen.x() - 92, screen.y() + radius + 21, 184, 14),
                    QtCore.Qt.AlignCenter,
                    ip,
                )

        legend_rect = QtCore.QRectF(36, self.height() - 48, 330, 24)
        painter.setFont(QtGui.QFont("sans-serif", 9))
        painter.setPen(colors["edge"])
        painter.drawLine(
            QtCore.QPointF(legend_rect.left(), legend_rect.center().y()),
            QtCore.QPointF(legend_rect.left() + 34, legend_rect.center().y()),
        )
        painter.setPen(colors["secondary"])
        painter.drawText(legend_rect.adjusted(42, 0, 0, 0), QtCore.Qt.AlignVCenter | QtCore.Qt.AlignLeft, "Verified link")
        dashed = QtGui.QPen(colors["edge_soft"], 1.5, QtCore.Qt.DashLine)
        painter.setPen(dashed)
        x = legend_rect.left() + 154
        painter.drawLine(
            QtCore.QPointF(x, legend_rect.center().y()),
            QtCore.QPointF(x + 34, legend_rect.center().y()),
        )
        painter.setPen(colors["secondary"])
        painter.drawText(QtCore.QRectF(x + 42, legend_rect.top(), 140, 24), QtCore.Qt.AlignVCenter, "Logical segment")
