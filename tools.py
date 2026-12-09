import ipaddress
import shutil

from PyQt5.QtCore import QProcess
from PyQt5.QtGui import QTextCursor
from PyQt5.QtWidgets import (
    QCheckBox, QComboBox, QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
    QMessageBox, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget,
)

from theme import add_shadow


def authorized_host(value):
    try:
        host = ipaddress.ip_address(value.strip())
    except ValueError:
        raise ValueError("Enter one private lab IP address, without a CIDR range.")
    authorized_target(str(host))
    return str(host)


def authorized_target(value):
    """Accept loopback or private lab IPs/networks only, bounded to 4096 addresses."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise ValueError("Enter a valid IP address or CIDR range (for example 192.168.1.20 or 10.0.0.0/24).")
    private_ranges = (
        ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"), ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"),
    )
    if not any(network.subnet_of(scope) for scope in private_ranges if network.version == scope.version):
        raise ValueError("Scans are limited to private or loopback lab networks.")
    if network.num_addresses > 4096:
        raise ValueError("Please narrow the scan to 4,096 addresses or fewer.")
    return str(network.network_address) if network.prefixlen == network.max_prefixlen else str(network)


class CommandCard(QFrame):
    def __init__(self):
        super().__init__()
        self.setObjectName("glassCard")
        add_shadow(self)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Networking tools"))
        row = QHBoxLayout()
        self.tool = QComboBox()
        self.tool.addItems(["Nmap · discover lab hosts", "TShark · capture 15 seconds", "gping · watch a host", "speedtest-cli · measure link"])
        self.target = QLineEdit()
        self.target.setPlaceholderText("Private lab host or subnet (e.g. 192.168.1.0/24)")
        self.extra = QLineEdit()
        self.extra.setPlaceholderText("Optional Tshark display filter (e.g. dns)")
        self.authorized = QCheckBox("I own or have permission to test this network")
        self.run_button = QPushButton("Run tool")
        self.run_button.setObjectName("primary")
        row.addWidget(self.tool, 2)
        row.addWidget(self.target, 3)
        row.addWidget(self.run_button)
        layout.addLayout(row)
        layout.addWidget(self.extra)
        layout.addWidget(self.authorized)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setPlaceholderText("Tool output appears here. Commands run locally without blocking the app.")
        self.output.setMinimumHeight(190)
        layout.addWidget(self.output)
        self.process = QProcess(self)
        self.process.readyReadStandardOutput.connect(self._read_stdout)
        self.process.readyReadStandardError.connect(self._read_stderr)
        self.process.finished.connect(self._finished)
        self.run_button.clicked.connect(self.run_tool)
        self.tool.currentIndexChanged.connect(self._update_fields)
        self._update_fields()

    def _update_fields(self):
        index = self.tool.currentIndex()
        self.target.setVisible(index in (0, 1, 2))
        self.extra.setVisible(index == 1)
        self.authorized.setVisible(index in (0, 1, 2))

    def run_tool(self):
        if self.process.state() != QProcess.NotRunning:
            self.process.kill()
            return
        index = self.tool.currentIndex()
        commands = []
        try:
            if index == 0:
                if not self.authorized.isChecked():
                    raise ValueError("Confirm you have permission before scanning.")
                target = authorized_target(self.target.text())
                exe = shutil.which("nmap")
                if not exe:
                    raise ValueError("nmap is not installed. See the setup guide.")
                commands = [exe, "-sV", "--", target]
            elif index == 1:
                if not self.authorized.isChecked():
                    raise ValueError("Confirm you have permission before capturing traffic.")
                exe = shutil.which("tshark")
                if not exe:
                    raise ValueError("tshark is not installed. Install Wireshark with its CLI tools.")
                interface = self.target.text().strip()
                if not interface or any(c.isspace() for c in interface):
                    raise ValueError("Enter a network interface name (for example en0 or Ethernet).")
                commands = [exe, "-i", interface, "-a", "duration:15", "-l"]
                display_filter = self.extra.text().strip()
                if display_filter:
                    commands += ["-Y", display_filter]
            elif index == 2:
                if not self.authorized.isChecked():
                    raise ValueError("Confirm you have permission before pinging this host.")
                target = authorized_host(self.target.text())
                exe = shutil.which("gping")
                if not exe:
                    raise ValueError("gping is not installed. See the setup guide.")
                commands = [exe, target]
            else:
                exe = shutil.which("speedtest-cli")
                if not exe:
                    raise ValueError("speedtest-cli is not installed. See the setup guide.")
                commands = [exe, "--simple"]
        except ValueError as exc:
            QMessageBox.warning(self, "Cannot run tool", str(exc))
            return
        self.output.clear()
        self.output.appendPlainText("$ " + " ".join(commands))
        self.run_button.setText("Stop")
        self.process.start(commands[0], commands[1:])

    def _read_stdout(self):
        self.output.moveCursor(QTextCursor.End)
        self.output.insertPlainText(bytes(self.process.readAllStandardOutput()).decode(errors="replace"))

    def _read_stderr(self):
        self.output.moveCursor(QTextCursor.End)
        self.output.insertPlainText(bytes(self.process.readAllStandardError()).decode(errors="replace"))

    def _finished(self, code, _status):
        self.run_button.setText("Run tool")
        self.output.appendPlainText(f"\n[finished with exit code {code}]")

