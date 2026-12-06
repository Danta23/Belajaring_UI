"""Programmatic QIcon & asset loader for Netmon_UI."""

from __future__ import annotations

from pathlib import Path

from PyQt5 import QtGui, QtSvg


ASSETS_DIR = Path(__file__).resolve().parent


def app_icon() -> QtGui.QIcon:
    svg_path = ASSETS_DIR / "netmon_ui.svg"
    if svg_path.exists():
        renderer = QtSvg.QSvgRenderer(str(svg_path))
        pixmap = QtGui.QPixmap(256, 256)
        pixmap.fill(QtGui.QColor(0, 0, 0, 0))
        painter = QtGui.QPainter(pixmap)
        renderer.render(painter)
        painter.end()
        return QtGui.QIcon(pixmap)
    return QtGui.QIcon()
