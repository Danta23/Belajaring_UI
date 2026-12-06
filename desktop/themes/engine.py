"""Dynamic Liquid Glass / Fluent / macOS inspired theme engine for PyQt5."""

from __future__ import annotations

import platform
import subprocess
from dataclasses import dataclass
from typing import Dict

from PyQt5 import QtCore, QtGui, QtWidgets

from desktop.settings.store import DesktopSettings


@dataclass(frozen=True)
class ThemePalette:
    is_dark: bool
    bg_window: str
    bg_sidebar: str
    bg_surface: str
    bg_surface_alt: str
    bg_input: str
    bg_hover: str
    border: str
    border_strong: str
    text_primary: str
    text_secondary: str
    text_muted: str
    accent: str
    accent_hover: str
    accent_soft: str
    success: str
    warning: str
    danger: str
    info: str
    shadow_rgba: str
    font_family: str
    mono_family: str
    effective_font_pt: int
    font_weight_css: int
    pad_sm: int
    pad_md: int
    pad_lg: int
    row_height: int
    focus_border: str


def _clamp(val: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, val))


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    cleaned = hex_color.strip().lstrip("#")
    if len(cleaned) == 3:
        cleaned = "".join(c * 2 for c in cleaned)
    if len(cleaned) != 6:
        return (59, 130, 246)
    try:
        return (int(cleaned[0:2], 16), int(cleaned[2:4], 16), int(cleaned[4:6], 16))
    except ValueError:
        return (59, 130, 246)


def _rgba(hex_color: str, alpha: float) -> str:
    r, g, b = _hex_to_rgb(hex_color)
    return f"rgba({r}, {g}, {b}, {max(0.0, min(1.0, alpha)):.2f})"


def _shift_hex(hex_color: str, delta: int) -> str:
    r, g, b = _hex_to_rgb(hex_color)
    return f"#{_clamp(r + delta, 0, 255):02X}{_clamp(g + delta, 0, 255):02X}{_clamp(b + delta, 0, 255):02X}"


def detect_system_dark_mode() -> bool:
    """Detect OS dark/light preference without external dependencies."""
    if platform.system().lower() == "darwin":
        try:
            res = subprocess.run(
                ["defaults", "read", "-g", "AppleInterfaceStyle"],
                capture_output=True,
                text=True,
                timeout=1,
            )
            return "dark" in res.stdout.lower()
        except Exception:
            pass
    app = QtWidgets.QApplication.instance()
    if app is not None:
        win_col = app.palette().color(QtGui.QPalette.Window)
        return win_col.lightness() < 128
    return True


def build_palette(settings: DesktopSettings) -> ThemePalette:
    """Resolve concrete palette values from user ThemeSettings."""
    mode = (settings.theme_mode or "dark").lower()
    is_dark = detect_system_dark_mode() if mode == "system" else (mode != "light")

    accent = settings.accent_color if settings.accent_color.startswith("#") else "#3B82F6"
    r, g, b = _hex_to_rgb(accent)
    accent = f"#{r:02X}{g:02X}{b:02X}"
    accent_hover = _shift_hex(accent, 18 if is_dark else -18)

    trans_ratio = _clamp(settings.transparency_intensity, 0, 100) / 100.0
    surface_alpha = 0.96 if settings.high_contrast else (0.94 - trans_ratio * 0.24)
    sidebar_alpha = 0.98 if settings.high_contrast else (0.95 - trans_ratio * 0.20)

    if is_dark:
        bg_window = "#0A0D14" if settings.high_contrast else "#0E121B"
        bg_sidebar = _rgba("#121724", sidebar_alpha)
        bg_surface = _rgba("#161D2C", surface_alpha)
        bg_surface_alt = _rgba("#1E273B", min(0.98, surface_alpha + 0.05))
        bg_input = "#101622" if settings.high_contrast else "rgba(15, 20, 32, 0.85)"
        bg_hover = _rgba(accent, 0.16)
        border = "rgba(255, 255, 255, 0.28)" if settings.high_contrast else "rgba(255, 255, 255, 0.10)"
        border_strong = "rgba(255, 255, 255, 0.55)" if settings.high_contrast else "rgba(255, 255, 255, 0.18)"
        text_primary = "#FFFFFF" if settings.high_contrast else "#F1F5F9"
        text_secondary = "#E2E8F0" if settings.high_contrast else "#94A3B8"
        text_muted = "#CBD5E1" if settings.high_contrast else "#64748B"
        shadow_rgba = "rgba(0, 0, 0, 0.45)"
    else:
        bg_window = "#F8FAFC" if settings.high_contrast else "#EEF2F7"
        bg_sidebar = _rgba("#FFFFFF", sidebar_alpha)
        bg_surface = _rgba("#FFFFFF", surface_alpha)
        bg_surface_alt = _rgba("#F1F5F9", min(0.98, surface_alpha + 0.04))
        bg_input = "#FFFFFF"
        bg_hover = _rgba(accent, 0.10)
        border = "rgba(15, 23, 42, 0.32)" if settings.high_contrast else "rgba(15, 23, 42, 0.10)"
        border_strong = "rgba(15, 23, 42, 0.60)" if settings.high_contrast else "rgba(15, 23, 42, 0.20)"
        text_primary = "#000000" if settings.high_contrast else "#0F172A"
        text_secondary = "#1E293B" if settings.high_contrast else "#475569"
        text_muted = "#334155" if settings.high_contrast else "#64748B"
        shadow_rgba = "rgba(15, 23, 42, 0.12)"

    density = (settings.interface_density or "comfortable").lower()
    if density == "compact":
        pad_sm, pad_md, pad_lg, row_height = 6, 10, 14, 30
    elif density == "spacious":
        pad_sm, pad_md, pad_lg, row_height = 12, 18, 24, 44
    else:
        pad_sm, pad_md, pad_lg, row_height = 8, 14, 18, 36

    scale = max(0.85, min(1.4, float(settings.ui_scale or 1.0)))
    base_pt = _clamp(int(settings.font_size or 12), 9, 20) + (2 if settings.larger_text else 0)
    effective_pt = max(9, int(round(base_pt * scale)))

    weight_map = {
        "light": 300,
        "regular": 400,
        "medium": 500,
        "semibold": 600,
        "bold": 700,
    }
    font_weight_css = weight_map.get((settings.font_weight or "regular").lower(), 400)

    default_ui_font = (
        "Helvetica Neue, Segoe UI, Inter, Noto Sans, sans-serif"
    )
    default_mono = "Menlo, JetBrains Mono, Cascadia Mono, Consolas, monospace"
    font_family = settings.font_family.strip() or default_ui_font
    mono_family = settings.monospace_font.strip() or default_mono

    focus_border = f"2px solid {accent}" if settings.clear_focus_indicators else f"1px solid {border_strong}"

    return ThemePalette(
        is_dark=is_dark,
        bg_window=bg_window,
        bg_sidebar=bg_sidebar,
        bg_surface=bg_surface,
        bg_surface_alt=bg_surface_alt,
        bg_input=bg_input,
        bg_hover=bg_hover,
        border=border,
        border_strong=border_strong,
        text_primary=text_primary,
        text_secondary=text_secondary,
        text_muted=text_muted,
        accent=accent,
        accent_hover=accent_hover,
        accent_soft=_rgba(accent, 0.16),
        success="#10B981",
        warning="#F59E0B",
        danger="#EF4444",
        info="#06B6D4",
        shadow_rgba=shadow_rgba,
        font_family=font_family,
        mono_family=mono_family,
        effective_font_pt=effective_pt,
        font_weight_css=font_weight_css,
        pad_sm=pad_sm,
        pad_md=pad_md,
        pad_lg=pad_lg,
        row_height=row_height,
        focus_border=focus_border,
    )


def generate_stylesheet(p: ThemePalette) -> str:
    """Compile complete Netmon_UI Qt Stylesheet (QSS) from ThemePalette."""
    return f"""
QWidget {{
    font-family: {p.font_family};
    font-size: {p.effective_font_pt}pt;
    font-weight: {p.font_weight_css};
    color: {p.text_primary};
}}

QMainWindow, QDialog {{
    background-color: {p.bg_window};
}}

QWidget#CentralRoot {{
    background-color: {p.bg_window};
}}

QFrame#SidebarFrame {{
    background-color: {p.bg_sidebar};
    border-right: 1px solid {p.border};
}}

QFrame#TopBarFrame {{
    background-color: {p.bg_surface};
    border-bottom: 1px solid {p.border};
}}

QFrame#GlassCard {{
    background-color: {p.bg_surface};
    border: 1px solid {p.border};
    border-radius: 14px;
}}

QFrame#GlassCardAlt {{
    background-color: {p.bg_surface_alt};
    border: 1px solid {p.border};
    border-radius: 12px;
}}

QLabel#SectionTitle {{
    font-size: {p.effective_font_pt + 5}pt;
    font-weight: 700;
    color: {p.text_primary};
}}

QLabel#CardTitle {{
    font-size: {p.effective_font_pt + 1}pt;
    font-weight: 600;
    color: {p.text_primary};
}}

QLabel#MutedText {{
    color: {p.text_secondary};
    font-size: {max(9, p.effective_font_pt - 1)}pt;
}}

QLabel#MonoValue {{
    font-family: {p.mono_family};
    color: {p.text_primary};
}}

QLabel#KpiValue {{
    font-size: {p.effective_font_pt + 10}pt;
    font-weight: 700;
    color: {p.text_primary};
}}

QPushButton {{
    background-color: {p.bg_surface_alt};
    border: 1px solid {p.border_strong};
    border-radius: 9px;
    padding: 7px 14px;
    color: {p.text_primary};
    font-weight: 600;
}}
QPushButton:hover {{
    background-color: {p.bg_hover};
    border-color: {p.accent};
}}
QPushButton:focus {{
    border: {p.focus_border};
}}
QPushButton#PrimaryButton {{
    background-color: {p.accent};
    border: 1px solid {p.accent};
    color: #FFFFFF;
}}
QPushButton#PrimaryButton:hover {{
    background-color: {p.accent_hover};
}}
QPushButton#DangerButton {{
    background-color: rgba(239, 68, 68, 0.16);
    border: 1px solid rgba(239, 68, 68, 0.45);
    color: {p.danger};
}}

QPushButton#NavItemButton {{
    text-align: left;
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 10px;
    padding: 9px 12px;
    color: {p.text_secondary};
    font-weight: 500;
}}
QPushButton#NavItemButton:hover {{
    background-color: {p.bg_hover};
    color: {p.text_primary};
}}
QPushButton#NavItemButton[active="true"] {{
    background-color: {p.accent_soft};
    border: 1px solid {p.accent};
    color: {p.text_primary};
    font-weight: 700;
}}

QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QTextEdit, QPlainTextEdit {{
    background-color: {p.bg_input};
    border: 1px solid {p.border_strong};
    border-radius: 8px;
    padding: 6px 10px;
    color: {p.text_primary};
    selection-background-color: {p.accent};
}}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QTextEdit:focus {{
    border: {p.focus_border};
}}

QComboBox QAbstractItemView {{
    background-color: {p.bg_window};
    border: 1px solid {p.border_strong};
    selection-background-color: {p.accent};
    color: {p.text_primary};
}}

QTableWidget, QTreeWidget, QListWidget {{
    background-color: {p.bg_surface};
    alternate-background-color: {p.bg_surface_alt};
    border: 1px solid {p.border};
    border-radius: 10px;
    gridline-color: {p.border};
    color: {p.text_primary};
    selection-background-color: {p.accent_soft};
    selection-color: {p.text_primary};
}}
QHeaderView::section {{
    background-color: {p.bg_surface_alt};
    color: {p.text_secondary};
    border: none;
    border-bottom: 1px solid {p.border};
    padding: 7px 10px;
    font-weight: 600;
}}

QTabWidget::pane {{
    border: 1px solid {p.border};
    border-radius: 12px;
    background-color: {p.bg_surface};
    padding: 8px;
}}
QTabBar::tab {{
    background-color: transparent;
    color: {p.text_secondary};
    border-bottom: 2px solid transparent;
    padding: 8px 14px;
    font-weight: 600;
}}
QTabBar::tab:selected {{
    color: {p.accent};
    border-bottom: 2px solid {p.accent};
}}

QScrollArea {{
    border: none;
    background-color: transparent;
}}
QScrollBar:vertical {{
    background: transparent;
    width: 8px;
    margin: 2px;
}}
QScrollBar::handle:vertical {{
    background: {p.border_strong};
    border-radius: 4px;
    min-height: 24px;
}}
QScrollBar:horizontal {{
    background: transparent;
    height: 8px;
}}
QScrollBar::handle:horizontal {{
    background: {p.border_strong};
    border-radius: 4px;
}}

QCheckBox, QRadioButton {{
    spacing: 8px;
    color: {p.text_primary};
}}
QSlider::groove:horizontal {{
    height: 6px;
    background: {p.border_strong};
    border-radius: 3px;
}}
QSlider::handle:horizontal {{
    background: {p.accent};
    width: 16px;
    height: 16px;
    margin: -5px 0;
    border-radius: 8px;
}}
QProgressBar {{
    border: 1px solid {p.border};
    border-radius: 6px;
    background-color: {p.bg_input};
    text-align: center;
    color: {p.text_primary};
}}
QProgressBar::chunk {{
    background-color: {p.accent};
    border-radius: 5px;
}}
"""


class ThemeManager(QtCore.QObject):
    """Applies live theme changes and notifies custom QPainter widgets."""

    theme_changed = QtCore.pyqtSignal(object)

    def __init__(self, settings: DesktopSettings) -> None:
        super().__init__()
        self.settings = settings
        self.palette = build_palette(settings)

    def apply(self, app: QtWidgets.QApplication, settings: DesktopSettings | None = None) -> ThemePalette:
        if settings is not None:
            self.settings = settings
        self.palette = build_palette(self.settings)

        q_palette = QtGui.QPalette()
        q_palette.setColor(QtGui.QPalette.Window, QtGui.QColor(self.palette.bg_window))
        q_palette.setColor(QtGui.QPalette.WindowText, QtGui.QColor(self.palette.text_primary))
        q_palette.setColor(QtGui.QPalette.Base, QtGui.QColor(self.palette.bg_window))
        q_palette.setColor(QtGui.QPalette.Text, QtGui.QColor(self.palette.text_primary))
        q_palette.setColor(QtGui.QPalette.ButtonText, QtGui.QColor(self.palette.text_primary))
        q_palette.setColor(QtGui.QPalette.Highlight, QtGui.QColor(self.palette.accent))
        app.setPalette(q_palette)

        font = QtGui.QFont()
        if self.settings.font_family.strip():
            font.setFamily(self.settings.font_family.strip())
        font.setPointSize(self.palette.effective_font_pt)
        app.setFont(font)

        app.setStyleSheet(generate_stylesheet(self.palette))
        self.theme_changed.emit(self.palette)
        return self.palette
