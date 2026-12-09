import os
import sys
from pathlib import Path

from PyQt5.QtWidgets import QApplication

from main_window import LoginWindow, MainWindow
from theme import QSS


def load_local_environment():
    env_file = Path(__file__).resolve().parent / ".env"
    if not env_file.exists():
        return
    for raw in env_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        os.environ.setdefault(name.strip(), value.strip().strip("\"'"))


def main():
    load_local_environment()
    app = QApplication(sys.argv)
    app.setApplicationName("Belajaring UI")
    app.setOrganizationName("Belajaring")
    app.setStyleSheet(QSS)
    while True:
        window = LoginWindow()
        holder = {}
        def open_workspace(profile):
            holder["window"] = MainWindow(profile)
            holder["window"].show()
        window.authenticated.connect(open_workspace)
        window.show()
        code = app.exec_()
        if code != 42:
            return code


if __name__ == "__main__":
    raise SystemExit(main())
