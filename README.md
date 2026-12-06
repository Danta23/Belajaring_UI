# Netmon_UI

Netmon_UI is a self-hosted LAN visibility platform for authorized networks. It combines a PyQt5 desktop client, a FastAPI backend, optional endpoint agents, browser domain-usage integrations, network discovery, metadata-only traffic analysis, and historical analytics.

Project homepage: [danta23.github.io/Netmon_UI](https://danta23.github.io/Netmon_UI/)

> Netmon_UI is for devices you own or are explicitly authorized to monitor. It does not collect passwords, private messages, screen content, cookies, URL paths, queries, or packet payloads.

## Core features

- Authorized subnet discovery using ARP, ICMP, DNS, mDNS, SSDP, and optional Nmap XML results
- Device inventory, MAC randomization tracking, category correction, provenance, and confidence
- Opt-in metadata-only TShark capture
- gping/system latency sampling and server speedtest history
- Agent reporting for hardware, OS/kernel name and version, disk, network interfaces, uptime, and consent-controlled foreground usage
- Paired agents provide the actual OS release and machine model/identifier when the OS exposes them; unpaired devices remain clearly network-inferred
- Domain-only browser activity from Chromium and Firefox integrations
- Daily, weekly, monthly, and trend analytics with CSV/JSON export
- PyQt5 dark, light, and system themes with live appearance and accessibility settings
- Optional session persistence through the operating system credential manager (never stores the account password)
- HMAC-signed sessions, API tokens, pairing tokens, RBAC, audit logs, and retention controls
- SQLite by default, with optional PostgreSQL support

## Requirements

- Python 3.11 or newer
- PyQt5 5.15+
- Optional: Docker and Docker Compose
- Optional monitoring tools: `nmap`, `tshark`, `gping`, `speedtest-cli`, `glances`

## Quick start

Create a virtual environment and install the project:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

Copy and review the environment configuration:

```bash
cp .env.example .env
```

Set at least a strong secret and unique credentials before starting the service:

```bash
export NETMON_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export NETMON_ADMIN_USERNAME="admin"
export NETMON_ADMIN_PASSWORD="replace-with-a-strong-password"
export NETMON_AUTHORIZED_SUBNETS="10.23.0.0/24"
```

Start the backend:

```bash
python -m backend.main
```

In another terminal, start the desktop client:

```bash
source .venv/bin/activate
python -m desktop.main
```

On macOS or Linux with zsh, the convenience scripts start both the backend and desktop app in the background:

```bash
./scripts/start.zsh
./scripts/stop.zsh
```

The scripts store PID files and logs in the ignored `.run/` directory. They use the current environment and `.venv` interpreter when available; the `.env` file is not sourced automatically. Export any required `NETMON_*` settings in the terminal before running `start.zsh`.

The API listens on `127.0.0.1:8745` by default. Open `http://127.0.0.1:8745/docs` for the authenticated API documentation.

The first-run administrator account is created from `NETMON_ADMIN_USERNAME` and `NETMON_ADMIN_PASSWORD`. Members create/sign in to accounts with **Continue with GitHub** in the desktop dialog. Configure a GitHub OAuth App on the backend using `NETMON_GITHUB_CLIENT_ID`, `NETMON_GITHUB_CLIENT_SECRET`, and `NETMON_GITHUB_CALLBACK_URL` (see [Remote Access and Account Setup](docs/remote_access.md)). GitHub users are members by default; to grant server administration, explicitly set `NETMON_GITHUB_ADMIN_IDS` to trusted numeric GitHub user IDs. Existing GitHub accounts are reconciled with this allowlist whenever the backend starts and when they sign in. The OAuth app requests only the GitHub `read:user` scope; its secret stays on the backend and must never be bundled with the desktop app or committed. Existing local password accounts, including the administrator, can continue to sign in with username/password. Members see network-level aggregate summaries and only devices paired to their own account; administrators can manage all devices.

On first desktop sign-in, **Remember this device** is enabled by default and stores the expiring session token in the operating system credential manager (macOS Keychain, Windows Credential Manager, or the Linux desktop keyring). The account password is never saved. Uncheck the option to disable persistence; if the credential manager is unavailable or locked, the desktop reports that and continues with a session for the current run.

## Docker deployment

```bash
docker compose -f docker/docker-compose.yml up --build -d
docker compose -f docker/docker-compose.yml ps
docker compose -f docker/docker-compose.yml logs -f netmon-api
```

The Compose file exposes the API on loopback by default. Set `NETMON_BIND_IP` only to an address you intend to make reachable. Set `NETMON_AUTHORIZED_SUBNETS` explicitly before enabling discovery.

For PostgreSQL:

```bash
NETMON_DATABASE_URL="postgresql+psycopg://netmon:strong-password@postgres:5432/netmon" \
docker compose -f docker/docker-compose.yml --profile postgres up --build -d
```

Data is stored in named Docker volumes. Backups can be initiated through the API or by copying the persistent database volume while the service is stopped.

## Discovery and traffic safety

Discovery requires an explicit confirmation, is restricted to private subnets configured in `NETMON_AUTHORIZED_SUBNETS` (or detected private LANs when none are configured), and rejects public or out-of-scope targets. Background discovery is limited to the local ARP cache.

TShark capture is disabled by default. Each sample requires confirmation of its interface and authorized subnet scope, followed by the operating system's native authorization dialog. A root-owned, command-restricted helper runs `dumpcap` for at most 20 seconds and 1,000 packets, pipes the capture directly to TShark, and returns metadata only. Netmon_UI never asks for or stores a sudo password. Install the platform helper using the OS package/installer; if it is absent or authorization is canceled, capture fails closed. Docker runs the Arch-based API as an unprivileged user with all capabilities dropped; it does not attempt host authorization or packet capture.

Switched LAN visibility is limited to traffic visible at the monitoring interface. Monitoring traffic from multiple hosts may require router flow export, a managed switch mirror/SPAN port, or a properly positioned gateway collector.

## Endpoint agents

Agents provide information that network discovery cannot reliably obtain. The Linux agent runs with:

```bash
python -m agents.linux.agent --help
```

Windows and macOS entrypoints are available as `netmon-agent-windows` and `netmon-agent-macos` package scripts. Platform-specific foreground application support depends on operating-system permissions and, on Linux, the active desktop session/compositor.

## Browser integrations

Chromium and Firefox extension sources are in `browser_extensions/`. Install them in developer/unpacked mode for testing, review their permissions, and configure the local agent endpoint before enabling domain reporting.

Private/incognito windows, page URLs, query strings, form values, cookies, page content, and private browsing history are not collected.

## Tests

```bash
pytest
```

Run UI smoke tests with an offscreen Qt platform where supported:

```bash
QT_QPA_PLATFORM=offscreen pytest
```

## Packaging

- Windows: `packaging/windows/build_windows.ps1`
- macOS: `packaging/macos/build_macos.sh`
- Debian: `packaging/debian/build_deb.sh`
- Arch Linux: `packaging/aur/PKGBUILD`

Signing and notarization requirements are platform-specific and are not bypassed by these scripts.

## Remote desktop access

For remote use, keep the desktop API private and connect through an SSH local port forward. See [Remote access](docs/remote_access.md) for the LAN-agent/firewall setup and SSH command.

## Documentation

- [Architecture](docs/architecture.md)
- [Installation and operations](docs/install.md)
- [Security and privacy](docs/security_privacy.md)
- [Compatibility matrix](docs/compatibility.md)
- [Troubleshooting](docs/troubleshooting.md)
- [PyQt5 licensing](docs/licensing.md)
