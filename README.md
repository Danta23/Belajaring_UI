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
- Administrator-approved web-first device pairing with short-lived QR/code invitations, device-specific Ed25519 keys, RBAC, audit logs, and retention controls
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

The scripts store PID files and logs in the ignored `.run/` directory and use the `.venv` interpreter when available. The backend loads settings from the ignored `.env` file, with already-exported environment variables taking precedence. Copy `.env.example` to `.env` and configure required integrations such as GitHub OAuth there; never commit `.env` or paste its secrets into chat.

The API listens on `127.0.0.1:8745` by default. Open `http://127.0.0.1:8745/docs` for the authenticated API documentation.

## Web device pairing

In the desktop app, choose **Pair Device** to open the local pairing portal. The portal creates a one-time invitation with a browser QR and manual code fallback, shows pending requests, requires an administrator decision, and supports rename and revocation. Scan the browser QR with a phone or tablet camera, or open the `/join` page and type the code. No camera permission, terminal, or dedicated app is required. The request remains pending until approved.

Browser pairing registers the browser device in **network-only** mode and issues it a unique, revocable credential. The server observes the browser's LAN address; the device name, category, and OS supplied by the browser are user-reported. MAC addresses and manufacturer details are enriched from the server's LAN neighbor table when available; browsers cannot expose a device's MAC, and randomized MACs may prevent identifying its manufacturer. Network-only devices do not send hardware specifications, installed software, foreground application activity, or browser activity. A compatible Netmon Agent is optional for agent-provided features and continues to require explicit permission and approval. The page uses lightweight HTML, CSS, XMLHttpRequest, and standard form controls for older browsers; QR scanning is an optional shortcut, never a requirement.

CLI pairing remains available without putting the code in shell history or process arguments:

```bash
python -m agents.linux.agent --server http://192.168.1.10:8745 --pair
```

The agent asks for the server fingerprint shown in the portal and reads the one-time pairing code through a hidden prompt. Use the optional Agent QR shown beside the browser QR with `--pair-qr`, or enter the code manually. Use `--resume-pairing` to resume a request after restarting the agent. Agents store their Ed25519 private key and temporary polling state in a local state file with mode `0600` on POSIX. Browser-only credentials are unique per device, stored hashed by the server, and revoked immediately by an administrator. The desktop-issued portal grant and web session expire after 60 seconds and five minutes respectively.

The portal is intentionally plain HTTP on the local network. HTTP does not encrypt traffic and cannot prevent an active LAN attacker from observing or interfering with pairing. Do not use it on an untrusted network, do not forward the service publicly, and never enter an account or SUDO password in the portal. The CLI's out-of-band server fingerprint check and administrator approval reduce pairing risk but do not make HTTP confidential.

The default `NETMON_HOST=127.0.0.1` is local-computer only; a phone or tablet cannot reach it. For LAN pairing, set `NETMON_HOST` to the server's actual private IPv4 address, restrict `NETMON_PAIRING_ALLOWED_CIDRS` to the authorized LAN subnet, and set `NETMON_PAIRING_PUBLIC_URL` to the matching address and API port (default `8745`). Restart the backend after changing these values. The desktop defaults to loopback, which keeps local sign-in callbacks and the pairing portal on the same machine; set `NETMON_SERVER_URL` explicitly when the desktop connects to a different computer. Export it in the shell that launches the desktop. For Docker, keep the host port bound to loopback unless LAN access is required; when needed, set `NETMON_BIND_IP` to the backend host's private LAN address. The container listens on its internal interface, while Docker's host port binding controls exposure. For example:

```text
NETMON_HOST=192.168.1.10
NETMON_PAIRING_ALLOWED_CIDRS=192.168.1.0/24
NETMON_PAIRING_PUBLIC_URL=http://192.168.1.10:8745
NETMON_BIND_IP=192.168.1.10
```

Pairing is limited to loopback or the configured/detected private LAN scope. Network discovery does not automatically pair or trust devices.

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

TShark capture is disabled by default. After an administrator enables it and saves a specific interface and authorized private subnet scope, Netmon_UI takes a four-second metadata sample every 60 seconds; the operating system requests authorization for each sample. The optional BPF filter can be blank, but the authorized subnet filter is always enforced. A root-owned, command-restricted helper runs `dumpcap` for at most 20 seconds and 1,000 packets, pipes the capture directly to TShark, and returns metadata only. Netmon_UI never asks for or stores a sudo password. Install the platform helper using the OS package/installer; if it is absent or authorization is canceled, capture fails closed. Docker runs the Arch-based API as an unprivileged user with all capabilities dropped; it does not attempt host authorization or packet capture.

Switched LAN visibility is limited to traffic visible at the monitoring interface. Monitoring traffic from multiple hosts may require router flow export, a managed switch mirror/SPAN port, or a properly positioned gateway collector.

## Endpoint agents

Agents provide information that network discovery cannot reliably obtain. The Linux agent runs with:

```bash
python -m agents.linux.agent --help
```

Windows and macOS entrypoints are available as `netmon-agent-windows` and `netmon-agent-macos` package scripts. Platform-specific foreground application support depends on operating-system permissions and, on Linux, the active desktop session/compositor.

The desktop Application and Website Analytics views show live foreground apps and active browser domains from paired, consent-enabled agents. Updates follow agent syncs (normally every five seconds) and are coalesced in the UI; activity history remains available below. Browser records contain the domain only. Packet-derived DNS rows are estimates and are not labeled as foreground applications or confirmed browser visits.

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
