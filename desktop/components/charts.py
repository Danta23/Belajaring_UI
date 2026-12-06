"""Custom QPainter charts: Line/Area, Bar, Donut, and Activity Heatmap."""

from __future__ import annotations

from typing import List, Optional, Tuple

from PyQt5 import QtCore, QtGui, QtWidgets

from desktop.themes.engine import ThemePalette


_SERIES_COLORS = [
    "#3B82F6",
    "#06B6D4",
    "#10B981",
    "#8B5CF6",
    "#F59E0B",
    "#EC4899",
    "#EF4444",
]


class LineChartWidget(QtWidgets.QWidget):
    """Smooth anti-aliased multi-series line & gradient area chart."""

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(180)
        self._labels: List[str] = []
        self._series: List[Tuple[str, List[float], str]] = []
        self._unit: str = ""
        self._palette: Optional[ThemePalette] = None

    def set_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        self.update()

    def set_data(
        self,
        labels: List[str],
        series: List[Tuple[str, List[float], Optional[str]]],
        unit: str = "",
    ) -> None:
        self._labels = labels
        self._series = [
            (name, vals, color or _SERIES_COLORS[idx % len(_SERIES_COLORS)])
            for idx, (name, vals, color) in enumerate(series)
        ]
        self._unit = unit
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.Antialiasing, True)

        w, h = self.width(), self.height()
        pad_l, pad_r, pad_t, pad_b = 54, 18, 24, 28
        plot_w = max(10, w - pad_l - pad_r)
        plot_h = max(10, h - pad_t - pad_b)

        text_col = QtGui.QColor(self._palette.text_secondary if self._palette else "#94A3B8")
        grid_col = QtGui.QColor(self._palette.border if self._palette else "#334155")
        grid_col.setAlpha(90)

        all_vals = [v for _, vals, _ in self._series for v in vals if v is not None]
        if not all_vals:
            painter.setPen(text_col)
            painter.drawText(self.rect(), QtCore.Qt.AlignCenter, "No measurements recorded yet")
            return

        max_val = max(all_vals)
        min_val = min(0.0, min(all_vals))
        span = max(1e-6, max_val - min_val)

        # Horizontal gridlines & Y ticks
        painter.setFont(QtGui.QFont("sans-serif", 9))
        for step in range(5):
            frac = step / 4.0
            y = pad_t + plot_h - frac * plot_h
            painter.setPen(QtGui.QPen(grid_col, 1, QtCore.Qt.DashLine))
            painter.drawLine(int(pad_l), int(y), int(pad_l + plot_w), int(y))
            val = min_val + frac * span
            painter.setPen(text_col)
            lbl = f"{val:.1f}{self._unit}" if val < 100 else f"{val:.0f}{self._unit}"
            painter.drawText(4, int(y - 7), pad_l - 10, 14, QtCore.Qt.AlignRight | QtCore.Qt.AlignVCenter, lbl)

        # Series lines + area fill
        for idx, (name, vals, hex_col) in enumerate(self._series):
            if not vals:
                continue
            col = QtGui.QColor(hex_col)
            n = len(vals)
            pts: List[QtCore.QPointF] = []
            for i, v in enumerate(vals):
                x = pad_l + (plot_w * (i / max(1, n - 1)))
                y = pad_t + plot_h - ((v - min_val) / span) * plot_h
                pts.append(QtCore.QPointF(x, y))

            path = QtGui.QPainterPath()
            path.moveTo(pts[0])
            for pt in pts[1:]:
                path.lineTo(pt)

            if len(pts) >= 2:
                area = QtGui.QPainterPath(path)
                area.lineTo(pts[-1].x(), pad_t + plot_h)
                area.lineTo(pts[0].x(), pad_t + plot_h)
                area.closeSubpath()
                grad = QtGui.QLinearGradient(0, pad_t, 0, pad_t + plot_h)
                c_top = QtGui.QColor(col)
                c_top.setAlpha(65)
                c_bot = QtGui.QColor(col)
                c_bot.setAlpha(0)
                grad.setColorAt(0.0, c_top)
                grad.setColorAt(1.0, c_bot)
                painter.fillPath(area, grad)

            painter.setPen(QtGui.QPen(col, 2.2, QtCore.Qt.SolidLine, QtCore.Qt.RoundCap, QtCore.Qt.RoundJoin))
            painter.drawPath(path)

            # Legend pill
            lx = pad_l + idx * 145
            painter.setBrush(col)
            painter.setPen(QtCore.Qt.NoPen)
            painter.drawEllipse(lx, 6, 8, 8)
            painter.setPen(text_col)
            painter.drawText(lx + 13, 3, 130, 16, QtCore.Qt.AlignLeft | QtCore.Qt.AlignVCenter, name)

        # X labels (start, mid, end)
        if self._labels:
            painter.setPen(text_col)
            indices = sorted({0, len(self._labels) // 2, len(self._labels) - 1})
            for i in indices:
                x = pad_l + (plot_w * (i / max(1, len(self._labels) - 1)))
                painter.drawText(int(x - 40), h - 22, 80, 18, QtCore.Qt.AlignCenter, str(self._labels[i])[:10])


class BarChartWidget(QtWidgets.QWidget):
    """Horizontal rounded bar chart ideal for app, domain, and device rankings."""

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(180)
        self._items: List[Tuple[str, float, str]] = []
        self._palette: Optional[ThemePalette] = None

    def set_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        self.update()

    def set_items(self, items: List[Tuple[str, float, str]]) -> None:
        """Accept list of (label, numeric_value, formatted_value_label)."""
        self._items = items[:10]
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.Antialiasing, True)

        text_primary = QtGui.QColor(self._palette.text_primary if self._palette else "#F1F5F9")
        text_sec = QtGui.QColor(self._palette.text_secondary if self._palette else "#94A3B8")
        accent = QtGui.QColor(self._palette.accent if self._palette else "#3B82F6")
        track = QtGui.QColor(self._palette.border if self._palette else "#334155")
        track.setAlpha(60)

        if not self._items:
            painter.setPen(text_sec)
            painter.drawText(self.rect(), QtCore.Qt.AlignCenter, "No ranking data available")
            return

        w, h = self.width(), self.height()
        max_val = max(1e-6, max(v for _, v, _ in self._items))
        row_h = max(22, min(34, (h - 16) // max(1, len(self._items))))
        label_w = min(160, int(w * 0.32))
        val_w = 80
        bar_area_w = max(40, w - label_w - val_w - 28)

        painter.setFont(QtGui.QFont("sans-serif", 10))
        for idx, (label, val, val_str) in enumerate(self._items):
            y = 8 + idx * row_h
            painter.setPen(text_primary)
            elided = painter.fontMetrics().elidedText(label, QtCore.Qt.ElideRight, label_w - 8)
            painter.drawText(6, y, label_w - 8, row_h, QtCore.Qt.AlignLeft | QtCore.Qt.AlignVCenter, elided)

            bar_y = y + (row_h - 10) // 2
            painter.setPen(QtCore.Qt.NoPen)
            painter.setBrush(track)
            painter.drawRoundedRect(label_w, bar_y, bar_area_w, 10, 5, 5)

            fill_w = max(4, int((val / max_val) * bar_area_w))
            bar_col = QtGui.QColor(accent if idx == 0 else _SERIES_COLORS[idx % len(_SERIES_COLORS)])
            painter.setBrush(bar_col)
            painter.drawRoundedRect(label_w, bar_y, fill_w, 10, 5, 5)

            painter.setPen(text_sec)
            painter.drawText(
                label_w + bar_area_w + 8,
                y,
                val_w,
                row_h,
                QtCore.Qt.AlignRight | QtCore.Qt.AlignVCenter,
                val_str,
            )


class DonutChartWidget(QtWidgets.QWidget):
    """Ring/Donut distribution chart with center label and side legend."""

    def __init__(self, center_caption: str = "Total", parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(190)
        self._slices: List[Tuple[str, float, str]] = []
        self._center_caption = center_caption
        self._center_value = "0"
        self._palette: Optional[ThemePalette] = None

    def set_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        self.update()

    def set_slices(self, slices: List[Tuple[str, float]], center_value: str, center_caption: Optional[str] = None) -> None:
        self._slices = [
            (label, max(0.0, val), _SERIES_COLORS[i % len(_SERIES_COLORS)])
            for i, (label, val) in enumerate(slices[:7])
            if val > 0
        ]
        self._center_value = center_value
        if center_caption is not None:
            self._center_caption = center_caption
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.Antialiasing, True)

        text_p = QtGui.QColor(self._palette.text_primary if self._palette else "#F1F5F9")
        text_s = QtGui.QColor(self._palette.text_secondary if self._palette else "#94A3B8")

        if not self._slices:
            painter.setPen(text_s)
            painter.drawText(self.rect(), QtCore.Qt.AlignCenter, "No distribution data yet")
            return

        w, h = self.width(), self.height()
        size = max(90, min(h - 24, int(w * 0.45)))
        rect = QtCore.QRectF(18, (h - size) / 2, size, size)
        total = max(1e-6, sum(v for _, v, _ in self._slices))

        start_angle = 90 * 16
        pen_width = max(14, int(size * 0.17))
        arc_rect = rect.adjusted(pen_width / 2, pen_width / 2, -pen_width / 2, -pen_width / 2)
        for _label, val, hex_col in self._slices:
            span = -int(round((val / total) * 360 * 16))
            pen = QtGui.QPen(QtGui.QColor(hex_col), pen_width, QtCore.Qt.SolidLine, QtCore.Qt.FlatCap)
            painter.setPen(pen)
            painter.drawArc(arc_rect, start_angle, span)
            start_angle += span

        painter.setPen(text_p)
        painter.setFont(QtGui.QFont("sans-serif", 13, QtGui.QFont.Bold))
        painter.drawText(rect.adjusted(0, -10, 0, 0), QtCore.Qt.AlignCenter, self._center_value)
        painter.setPen(text_s)
        painter.setFont(QtGui.QFont("sans-serif", 9))
        painter.drawText(rect.adjusted(0, 26, 0, 0), QtCore.Qt.AlignCenter, self._center_caption)

        lx = int(rect.right() + 22)
        ly = max(16, int((h - len(self._slices) * 24) / 2))
        painter.setFont(QtGui.QFont("sans-serif", 10))
        for i, (label, val, hex_col) in enumerate(self._slices):
            y = ly + i * 24
            painter.setBrush(QtGui.QColor(hex_col))
            painter.setPen(QtCore.Qt.NoPen)
            painter.drawRoundedRect(lx, y + 4, 10, 10, 3, 3)
            painter.setPen(text_p)
            pct = (val / total) * 100.0
            painter.drawText(lx + 16, y, max(40, w - lx - 20), 18, QtCore.Qt.AlignLeft | QtCore.Qt.AlignVCenter, f"{label} ({pct:.0f}%)")


class HeatmapWidget(QtWidgets.QWidget):
    """7-day x 24-hour activity intensity heatmap."""

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(175)
        self._grid: List[List[float]] = [[0.0] * 24 for _ in range(7)]
        self._palette: Optional[ThemePalette] = None

    def set_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        self.update()

    def set_matrix(self, matrix_7x24: List[List[float]]) -> None:
        self._grid = matrix_7x24
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.Antialiasing, True)

        days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
        text_s = QtGui.QColor(self._palette.text_secondary if self._palette else "#94A3B8")
        accent = QtGui.QColor(self._palette.accent if self._palette else "#3B82F6")
        empty_cell = QtGui.QColor(self._palette.border if self._palette else "#334155")
        empty_cell.setAlpha(45)

        w, h = self.width(), self.height()
        pad_l, pad_t, pad_b = 40, 12, 22
        cell_w = max(8.0, (w - pad_l - 12) / 24.0)
        cell_h = max(12.0, (h - pad_t - pad_b) / 7.0)
        max_v = max([1e-6] + [v for row in self._grid for v in row])

        painter.setFont(QtGui.QFont("sans-serif", 9))
        for r in range(7):
            y = pad_t + r * cell_h
            painter.setPen(text_s)
            painter.drawText(4, int(y), pad_l - 8, int(cell_h), QtCore.Qt.AlignRight | QtCore.Qt.AlignVCenter, days[r])
            for c in range(24):
                x = pad_l + c * cell_w
                val = self._grid[r][c] if r < len(self._grid) and c < len(self._grid[r]) else 0.0
                if val <= 0:
                    col = empty_cell
                else:
                    col = QtGui.QColor(accent)
                    col.setAlpha(int(65 + 190 * min(1.0, val / max_v)))
                painter.setPen(QtCore.Qt.NoPen)
                painter.setBrush(col)
                painter.drawRoundedRect(QtCore.QRectF(x + 1.5, y + 1.5, cell_w - 3, cell_h - 3), 3, 3)

        painter.setPen(text_s)
        for hr in (0, 6, 12, 18, 23):
            x = pad_l + hr * cell_w
            painter.drawText(int(x - 10), h - 18, 28, 16, QtCore.Qt.AlignCenter, f"{hr:02d}")
