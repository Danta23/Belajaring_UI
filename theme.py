from PyQt5.QtCore import QEasingCurve, QPropertyAnimation
from PyQt5.QtWidgets import QGraphicsDropShadowEffect
from PyQt5.QtGui import QColor


QSS = """
* { font-family: 'Inter', 'SF Pro Display', 'Segoe UI', sans-serif; color: #eaf1ff; }
QMainWindow, QWidget#root { background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #101827, stop:.55 #18263a, stop:1 #101622); }
QFrame#sidebar, QFrame#glassCard, QFrame#topbar { background: rgba(26, 39, 59, 228); border: 1px solid rgba(184,211,255,48); border-radius: 18px; }
QFrame#sidebar { background: rgba(19,30,47,235); }
QLabel#brand { font-size: 24px; font-weight: 750; color: #f3f7ff; }
QLabel#title { font-size: 27px; font-weight: 700; }
QLabel#muted { color: #a9bad4; }
QPushButton { background: rgba(68,91,126,120); border: 1px solid rgba(196,218,255,65); border-radius: 10px; padding: 10px 15px; font-weight: 600; }
QPushButton:hover { background: rgba(87,133,199,165); border-color: rgba(179,215,255,150); }
QPushButton:pressed { background: rgba(55,103,171,210); }
QPushButton#primary { background: #397de8; border: 1px solid #7eb0ff; }
QPushButton#nav { text-align: left; background: transparent; border: 0; padding: 11px 13px; color: #b7c7df; }
QPushButton#nav:checked { background: rgba(57,125,232,72); color: white; }
QLineEdit, QComboBox, QSpinBox { background: rgba(10,18,31,180); border: 1px solid rgba(187,213,250,72); border-radius: 9px; padding: 9px 11px; selection-background-color: #397de8; }
QPlainTextEdit { background: rgba(7,12,21,220); border: 1px solid rgba(156,187,232,55); border-radius: 12px; padding: 10px; color: #d3e2f9; font-family: Menlo, Consolas, monospace; }
QTabWidget::pane { border: 0; }
QProgressBar { height: 10px; border: 0; border-radius: 5px; background: rgba(255,255,255,30); text-align: center; }
QProgressBar::chunk { border-radius: 5px; background: #56c8b0; }
QScrollArea { border: 0; background: transparent; }
"""


def add_shadow(widget, blur=28, opacity=75):
    shadow = QGraphicsDropShadowEffect(widget)
    shadow.setBlurRadius(blur)
    shadow.setOffset(0, 9)
    shadow.setColor(QColor(0, 0, 0, opacity))
    widget.setGraphicsEffect(shadow)


def fade(widget, start=0.0, end=1.0, duration=220):
    widget.setWindowOpacity(start)
    animation = QPropertyAnimation(widget, b"windowOpacity", widget)
    animation.setDuration(duration)
    animation.setStartValue(start)
    animation.setEndValue(end)
    animation.setEasingCurve(QEasingCurve.OutCubic)
    animation.start(QPropertyAnimation.DeleteWhenStopped)
    return animation


QSS_LIGHT = QSS.replace("#101827", "#e8eff9").replace("#18263a", "#f5f8fd").replace("#101622", "#e4ebf5").replace("#eaf1ff", "#1b2a40").replace("#f3f7ff", "#14243a").replace("#d3e2f9", "#243953").replace("rgba(26, 39, 59, 228)", "rgba(255, 255, 255, 235)").replace("rgba(19,30,47,235)", "rgba(246, 249, 255, 242)").replace("rgba(7,12,21,220)", "rgba(250, 252, 255, 238)").replace("rgba(10,18,31,180)", "rgba(255, 255, 255, 220)").replace("#a9bad4", "#526781").replace("#b7c7df", "#526781")
