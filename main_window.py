import os
import platform
import re
import shlex
import shutil
import subprocess
import urllib.parse

from PyQt5.QtCore import QEasingCurve, QPropertyAnimation, QProcess, Qt, QUrl, pyqtSignal, QRect, QParallelAnimationGroup, QSequentialAnimationGroup
from PyQt5.QtGui import QPixmap
from PyQt5.QtWidgets import (
    QApplication, QCheckBox, QFrame, QGraphicsOpacityEffect, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
    QMainWindow, QMessageBox, QPlainTextEdit, QPushButton, QStackedWidget,
    QVBoxLayout, QWidget,
)
from PyQt5.QtGui import QDesktopServices
from PyQt5.QtGui import QTextCursor
from PyQt5.QtWidgets import QProgressBar, QComboBox

from auth import AvatarLoader, ExistingSession, GitHubDeviceLogin, client_id, logout
from theme import QSS, QSS_LIGHT, add_shadow
from tools import CommandCard, authorized_host
from workers import OllamaHint


def glass_card(title, description=""):
    frame = QFrame()
    frame.setObjectName("glassCard")
    add_shadow(frame)
    layout = QVBoxLayout(frame)
    heading = QLabel(title)
    heading.setStyleSheet("font-size:17px;font-weight:700")
    layout.addWidget(heading)
    if description:
        note = QLabel(description)
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)
    return frame, layout


class LoginWindow(QWidget):
    authenticated = pyqtSignal(dict)

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Belajaring UI · Sign in")
        self.setMinimumSize(520, 440)
        self.worker = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(40, 38, 40, 38)
        card, body = glass_card("Belajaring UI", "Learn networking by doing — with guided practice and a local lab.")
        body.addSpacing(12)
        body.addWidget(QLabel("Sign in with GitHub to save your learning profile on this device."))
        self.login_button = QPushButton("Continue with GitHub")
        self.login_button.setObjectName("primary")
        self.login_button.clicked.connect(self.begin_login)
        body.addWidget(self.login_button)
        self.status = QLabel("Your OAuth token is stored in the operating system keychain.")
        self.status.setObjectName("muted")
        self.status.setWordWrap(True)
        body.addWidget(self.status)
        self.code = QLabel("")
        self.code.setAlignment(Qt.AlignCenter)
        self.code.setStyleSheet("font-size:30px;font-weight:800;letter-spacing:5px")
        body.addWidget(self.code)
        self.open_link = QPushButton("Open GitHub verification page")
        self.open_link.hide()
        self.open_link.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(self.verify_url)))
        body.addWidget(self.open_link)
        self.oauth_settings = QPushButton("Open GitHub Developer settings")
        self.oauth_settings.hide()
        self.oauth_settings.clicked.connect(lambda: QDesktopServices.openUrl(QUrl("https://github.com/settings/developers")))
        body.addWidget(self.oauth_settings)
        layout.addStretch(1)
        layout.addWidget(card)
        layout.addStretch(1)
        if not client_id():
            self.status.setText("Add GITHUB_CLIENT_ID to .env (see README), then restart Belajaring UI.")
            self.login_button.setEnabled(False)
        else:
            self.status.setText("Checking for a saved GitHub session…")
            self.login_button.setEnabled(False)
            self.session_worker = ExistingSession()
            self.session_worker.checked.connect(self._session_checked)
            self.session_worker.start()

    def _session_checked(self, user):
        if user:
            self.authenticated.emit(user)
            self.close()
        else:
            self.status.setText("Sign in to begin. The session token is stored in your OS keychain.")
            self.login_button.setEnabled(True)

    def begin_login(self):
        self.login_button.setEnabled(False)
        self.status.setText("Requesting a one-time sign-in code…")
        self.worker = GitHubDeviceLogin(client_id())
        self.worker.code_ready.connect(self.show_code)
        self.worker.done.connect(self.authenticated.emit)
        self.worker.done.connect(lambda _user: self.close())
        self.worker.failed.connect(self.show_error)
        self.worker.start()

    def show_code(self, code, url, _expires):
        self.verify_url = url
        self.code.setText(code)
        self.open_link.show()
        self.status.setText("Enter this code on GitHub. Waiting for approval…")
        QDesktopServices.openUrl(QUrl(url))

    def show_error(self, message):
        self.status.setText(message)
        self.oauth_settings.setVisible("OAuth" in message or "Device Flow" in message)
        self.login_button.setEnabled(True)


class PracticePage(QWidget):
    def __init__(self, user):
        super().__init__()
        self.user = user
        self.hint_level = 0
        self.hint_worker = None
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 18, 24, 24)
        header = QHBoxLayout()
        title = QLabel("Practice workspace")
        title.setObjectName("title")
        header.addWidget(title)
        header.addStretch(1)
        self.exam_button = QPushButton("Enter exam mode →")
        self.exam_button.setObjectName("primary")
        header.addWidget(self.exam_button)
        root.addLayout(header)
        self.tools = CommandCard()
        root.addWidget(self.tools)

        grid = QGridLayout()
        grid.setSpacing(14)
        self.lesson_card, lessons = glass_card("Guided networking lessons", "Pick a small lab challenge. Mark it complete to save local progress.")
        self.lesson_picker = QComboBox()
        self.lesson_data = {
            "Read a route table": "Goal: learn how packets choose a route. On your own computer, use `netstat -rn` (macOS/Linux) or `route print` (Windows). Identify the default gateway and explain what the default route means.",
            "Explore DNS": "Goal: observe name resolution using an authorized example domain. Try `nslookup example.com` or `dig example.com`. Identify the resolver and compare the answer records.",
            "Map a private lab host": "Goal: inspect a single private lab computer you own or have permission to test. Use Nmap against one private IP, then explain what an open port means. Keep scans inside your lab.",
        }
        self.lesson_picker.addItems(self.lesson_data.keys())
        self.lesson_description = QLabel("")
        self.lesson_description.setObjectName("muted")
        self.lesson_description.setWordWrap(True)
        self.lesson_picker.currentTextChanged.connect(lambda title: self.lesson_description.setText(self.lesson_data.get(title, "")))
        self.lesson_description.setText(self.lesson_data[self.lesson_picker.currentText()])
        lesson_actions = QHBoxLayout()
        load_lesson = QPushButton("Load lesson into tutor")
        load_lesson.clicked.connect(self.load_lesson)
        self.complete_lesson = QPushButton("Mark complete")
        self.complete_lesson.clicked.connect(self.mark_lesson_complete)
        lesson_actions.addWidget(load_lesson)
        lesson_actions.addWidget(self.complete_lesson)
        lessons.addWidget(self.lesson_picker)
        lessons.addWidget(self.lesson_description)
        lessons.addLayout(lesson_actions)
        grid.addWidget(self.lesson_card, 0, 0)

        self.tutor_card, tutor = glass_card("Local AI tutor", "Hints use the Ollama service on your machine. Your tool output is sent only to that local endpoint.")
        self.context = QLineEdit()
        self.context.setPlaceholderText("What are you learning? Paste a short command or output snippet…")
        self.hint_button = QPushButton("Need a Hint?")
        self.hint_button.clicked.connect(self.ask_hint)
        self.hint_output = QPlainTextEdit()
        self.hint_output.setReadOnly(True)
        self.hint_output.setPlaceholderText("Ask for a progressive hint when you get stuck.")
        self.hint_output.setMaximumHeight(120)
        tutor.addWidget(self.context)
        tutor.addWidget(self.hint_button)
        tutor.addWidget(self.hint_output)
        grid.addWidget(self.tutor_card, 0, 1)

        self.remote_card, remote = glass_card("SSH & VNC practice", "Connect only to a computer you own or have permission to access. SSH opens your system terminal; VNC opens your installed screen-sharing client.")
        fields = QGridLayout()
        self.host = QLineEdit()
        self.host.setPlaceholderText("Private lab IP, e.g. 192.168.1.20")
        self.ssh_user = QLineEdit()
        self.ssh_user.setPlaceholderText("SSH username")
        fields.addWidget(QLabel("Host"), 0, 0); fields.addWidget(self.host, 0, 1)
        fields.addWidget(QLabel("Username"), 1, 0); fields.addWidget(self.ssh_user, 1, 1)
        remote.addLayout(fields)
        buttons = QHBoxLayout()
        ssh = QPushButton("Open SSH terminal")
        vnc = QPushButton("Open VNC viewer")
        ssh.clicked.connect(self.open_ssh)
        vnc.clicked.connect(self.open_vnc)
        buttons.addWidget(ssh); buttons.addWidget(vnc)
        remote.addLayout(buttons)
        grid.addWidget(self.remote_card, 1, 0, 1, 2)
        root.addLayout(grid)
        root.addStretch(1)

    def load_lesson(self):
        title = self.lesson_picker.currentText()
        self.context.setText(f"Lesson: {title}\n{self.lesson_data[title]}\n\nGive me one small next step, then wait for my result.")
        self.hint_output.appendPlainText(f"Loaded lesson: {title}. Try the goal, then ask for a hint if you need one.\n")

    def mark_lesson_complete(self):
        from progress import completed_lessons, mark_complete
        mark_complete(self.lesson_picker.currentText())
        done = completed_lessons()
        QMessageBox.information(self, "Progress saved", f"{len(done)} of {len(self.lesson_data)} lessons completed on this device.")
        window = self.window()
        if hasattr(window, "update_progress"):
            window.update_progress()

    def ask_hint(self):
        self.hint_level = min(3, self.hint_level + 1)
        self.hint_button.setEnabled(False)
        self.hint_button.setText("Thinking locally…")
        self.hint_worker = OllamaHint(self.context.text(), self.hint_level)
        self.hint_worker.result.connect(self._hint_ready)
        self.hint_worker.error.connect(self._hint_error)
        self.hint_worker.start()

    def _hint_ready(self, text):
        self.hint_output.appendPlainText(f"Hint {self.hint_level}: {text}\n")
        self._hint_done()

    def _hint_error(self, text):
        self.hint_output.appendPlainText(text)
        self._hint_done()

    def _hint_done(self):
        self.hint_button.setEnabled(True)
        self.hint_button.setText("Need a Hint?" if self.hint_level < 3 else "Ask for another level 3 hint")

    def remote_target(self):
        if not self.host.text().strip():
            raise ValueError("Enter a private lab host first.")
        return authorized_host(self.host.text())

    def open_ssh(self):
        try:
            host = self.remote_target()
            username = self.ssh_user.text().strip()
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", username):
                raise ValueError("Enter a valid SSH username.")
            ssh = shutil.which("ssh")
            if not ssh:
                raise ValueError("OpenSSH client is not installed.")
            destination = f"{username}@[{host}]" if ":" in host else f"{username}@{host}"
            system = platform.system()
            if system == "Darwin":
                command = f"{shlex.quote(ssh)} {shlex.quote(destination)}"
                script = f'tell application "Terminal" to do script "{command}"'
                subprocess.Popen(["osascript", "-e", script])
            elif system == "Windows":
                subprocess.Popen(["cmd.exe", "/c", "start", "", ssh, destination])
            else:
                terminals = (("x-terminal-emulator", ["-e"]), ("gnome-terminal", ["--"]), ("konsole", ["-e"]), ("xterm", ["-e"]))
                terminal = next(((shutil.which(name), prefix) for name, prefix in terminals if shutil.which(name)), None)
                if not terminal:
                    raise ValueError("Install a desktop terminal emulator to open SSH from Belajaring UI.")
                subprocess.Popen([terminal[0], *terminal[1], ssh, destination])
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, "SSH not opened", str(exc))

    def open_vnc(self):
        try:
            host = self.remote_target()
            uri_host = f"[{host}]" if ":" in host else host
            opened = QDesktopServices.openUrl(QUrl(f"vnc://{uri_host}"))
            if not opened:
                raise ValueError("No VNC app is registered for vnc:// links. Install a VNC viewer, then try again.")
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, "VNC not opened", str(exc))


class ExamPage(QWidget):
    exit_exam = pyqtSignal()

    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        top = QHBoxLayout()
        title = QLabel("Exam mode · terminal challenge")
        title.setObjectName("title")
        top.addWidget(title)
        top.addStretch(1)
        leave = QPushButton("Exit exam")
        leave.clicked.connect(self.exit_exam.emit)
        top.addWidget(leave)
        layout.addLayout(top)
        note = QLabel("GUI helpers and tutor hints are hidden. Practice only inside systems you’re authorized to use.")
        note.setObjectName("muted")
        layout.addWidget(note)
        self.console = QPlainTextEdit()
        self.console.setReadOnly(True)
        self.console.setPlaceholderText("Starting your terminal…")
        self.input = QLineEdit()
        self.input.setPlaceholderText("Type a command and press Enter")
        layout.addWidget(self.console, 1)
        layout.addWidget(self.input)
        self.shell = QProcess(self)
        self.shell.readyReadStandardOutput.connect(self._stdout)
        self.shell.readyReadStandardError.connect(self._stderr)
        self.input.returnPressed.connect(self.send_line)
        self.shell.finished.connect(lambda *_: self.console.appendPlainText("\n[terminal closed]"))

    def start_shell(self):
        if self.shell.state() != QProcess.NotRunning:
            return
        system = platform.system()
        if system == "Windows":
            powershell = shutil.which("pwsh") or shutil.which("powershell")
            if powershell:
                self.shell.start(powershell, ["-NoLogo"])
            else:
                self.shell.start(os.environ.get("COMSPEC", "cmd.exe"), ["/Q"])
        elif system == "Darwin":
            self.shell.start(shutil.which("zsh") or "/bin/sh", ["-l"])
        else:
            self.shell.start(shutil.which("bash") or "/bin/sh", ["-i"])
        self.console.appendPlainText("Terminal session started. This is your normal user shell, not a security sandbox.\n")

    def send_line(self):
        if self.shell.state() == QProcess.NotRunning:
            self.start_shell()
        line = self.input.text()
        self.input.clear()
        self.shell.write((line + "\n").encode())

    def _stdout(self):
        self.console.moveCursor(QTextCursor.End)
        self.console.insertPlainText(bytes(self.shell.readAllStandardOutput()).decode(errors="replace"))
        self.console.ensureCursorVisible()

    def _stderr(self):
        self.console.moveCursor(QTextCursor.End)
        self.console.insertPlainText(bytes(self.shell.readAllStandardError()).decode(errors="replace"))
        self.console.ensureCursorVisible()


class MainWindow(QMainWindow):
    def __init__(self, user):
        super().__init__()
        self.user = user
        self.avatar_loader = None
        self.setWindowTitle("Belajaring UI · Networking Lab")
        self.setMinimumSize(1080, 720)
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        layout = QHBoxLayout(root)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(14)
        self.sidebar = QFrame()
        self.sidebar.setObjectName("sidebar")
        add_shadow(self.sidebar)
        side = QVBoxLayout(self.sidebar)
        side.setContentsMargins(16, 20, 16, 16)
        brand = QLabel("Belajaring UI")
        brand.setObjectName("brand")
        side.addWidget(brand)
        side.addWidget(QLabel("Networking learning lab"))
        side.addSpacing(18)
        profile = QHBoxLayout()
        self.avatar = QLabel((user.get("login") or "?" )[0:1].upper())
        self.avatar.setFixedSize(42, 42)
        self.avatar.setAlignment(Qt.AlignCenter)
        self.avatar.setStyleSheet("border-radius:21px;background:#397de8;font-weight:800;font-size:18px")
        profile.addWidget(self.avatar)
        profile_text = QVBoxLayout()
        profile_text.addWidget(QLabel(user.get("login", "GitHub learner")))
        profile_text.addWidget(QLabel("Learning profile"))
        profile.addLayout(profile_text)
        side.addLayout(profile)
        self.progress = QProgressBar()
        self.progress.setRange(0, 3)
        side.addWidget(self.progress)
        from progress import completed_lessons
        self.update_progress(len(completed_lessons()))
        side.addSpacing(12)
        self.nav_indicator = QFrame(self.sidebar)
        self.nav_indicator.setStyleSheet("background:#4c91ff;border-radius:2px")
        self.nav_buttons = []
        for label in ("Practice Lab", "Exam Mode"):
            button = QPushButton(label)
            button.setObjectName("nav")
            button.setCheckable(True)
            side.addWidget(button)
            self.nav_buttons.append(button)
        side.addStretch(1)
        self.theme_button = QPushButton("Switch to light theme")
        self.theme_button.clicked.connect(self.toggle_theme)
        side.addWidget(self.theme_button)
        sign_out = QPushButton("Sign out")
        sign_out.clicked.connect(self.sign_out)
        side.addWidget(sign_out)
        self.light_theme = False
        layout.addWidget(self.sidebar, 0)

        self.pages = QStackedWidget()
        self.practice = PracticePage(user)
        self.exam = ExamPage()
        self.pages.addWidget(self.practice)
        self.pages.addWidget(self.exam)
        layout.addWidget(self.pages, 1)
        self.nav_buttons[0].clicked.connect(lambda: self.show_page(0))
        self.nav_buttons[1].clicked.connect(lambda: self.show_page(1))
        self.practice.exam_button.clicked.connect(lambda: self.show_page(1))
        self.exam.exit_exam.connect(lambda: self.show_page(0))
        self.show_page(0, animate=False)
        self.setStyleSheet("QWidget#root { border-radius:22px; }")
        self.load_avatar()

    def update_progress(self, count=None):
        if count is None:
            from progress import completed_lessons
            count = len(completed_lessons())
        self.progress.setValue(min(count, 3))
        self.progress.setFormat(f"Learning progress · {min(count, 3)}/3")

    def load_avatar(self):
        if self.user.get("avatar_url"):
            self.avatar_loader = AvatarLoader(self.user["avatar_url"])
            self.avatar_loader.loaded.connect(self.set_avatar)
            self.avatar_loader.start()

    def set_avatar(self, data):
        pixmap = QPixmap()
        if pixmap.loadFromData(data):
            self.avatar.setPixmap(pixmap.scaled(42, 42, Qt.KeepAspectRatioByExpanding, Qt.SmoothTransformation))

    def show_page(self, index, animate=True):
        self.nav_buttons[index].setChecked(True)
        button = self.nav_buttons[index]
        self.nav_indicator.raise_()
        target = button.geometry()
        end_geometry = QRect(4, target.y() + 4, 3, target.height() - 8)
        nav = QPropertyAnimation(self.nav_indicator, b"geometry")
        nav.setDuration(220 if animate else 0)
        nav.setEasingCurve(QEasingCurve.OutCubic)
        nav.setStartValue(self.nav_indicator.geometry())
        nav.setEndValue(end_geometry)
        self.nav_indicator.setGeometry(end_geometry) if not animate else None
        if not animate:
            self.pages.setCurrentIndex(index)
            if index == 1:
                self.exam.start_shell()
            nav.start(QPropertyAnimation.DeleteWhenStopped)
            return
        effect = QGraphicsOpacityEffect(self.pages)
        effect.setOpacity(1.0)
        self.pages.setGraphicsEffect(effect)
        leave = QPropertyAnimation(effect, b"opacity")
        leave.setDuration(95)
        leave.setStartValue(1.0)
        leave.setEndValue(0.72)
        leave.setEasingCurve(QEasingCurve.InOutQuad)
        enter = QPropertyAnimation(effect, b"opacity")
        enter.setDuration(150)
        enter.setStartValue(0.72)
        enter.setEndValue(1.0)
        enter.setEasingCurve(QEasingCurve.OutCubic)
        sequence = QSequentialAnimationGroup()
        sequence.addAnimation(leave)
        sequence.addAnimation(enter)
        leave.finished.connect(lambda: self.pages.setCurrentIndex(index))
        leave.finished.connect(lambda: self.exam.start_shell() if index == 1 else None)
        sequence.finished.connect(lambda: self.pages.setGraphicsEffect(None))
        group = QParallelAnimationGroup(self)
        group.addAnimation(nav)
        group.addAnimation(sequence)
        group.start(QParallelAnimationGroup.DeleteWhenStopped)

    def toggle_theme(self):
        self.light_theme = not self.light_theme
        QApplication.instance().setStyleSheet(QSS_LIGHT if self.light_theme else QSS)
        self.theme_button.setText("Switch to dark theme" if self.light_theme else "Switch to light theme")

    def sign_out(self):
        logout()
        self.close()
        QApplication.instance().exit(42)
