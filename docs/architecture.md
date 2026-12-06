# Netmon_UI Architecture

## 1. System Overview

Netmon_UI follows a strict decoupled three-tier architecture designed around transparent, permission-based local network observability:

```
+-----------------------------------------------------------------------------+
|                         Netmon_UI Desktop (PyQt5)                           |
|  - Theme Engine (Liquid Glass / macOS / Fluent inspired, Dark & Light)     |
|  - 12 Navigation Views + 9-Tab Device Details + Interactive Topology Map   |
|  - QPainter Vector Charts (Line, Bar, Donut, Heatmap, Latency)             |
|  - Non-blocking QThread/QRunnable Workers -> Authenticated REST + WebSocket|
+--------------------------------------+--------------------------------------+
                                       | HTTPS/TLS + Bearer + WSS
                                       v
+-----------------------------------------------------------------------------+
|                      Netmon_UI Backend (Arch Linux / FastAPI)               |
|  - REST API + WebSocket Event Hub + Optional MQTT Telemetry Subscriber     |
|  - Security: scrypt Passwords, HMAC-SHA256 Sessions, Device Pairing, Audit  |
|  - Persistence: SQLAlchemy ORM (SQLite WAL default / PostgreSQL optional)   |
|  - Engines:                                                                 |
|    * Discovery: Nmap, ARP, ICMP, DNS, mDNS, SSDP, MAC OUI, MAC Randomization|
|    * Traffic: TShark metadata-only capture (explicit opt-in scope required) |
|    * Stability: gping / ICMP latency & jitter, speedtest-cli runner         |
|    * Analytics: App foreground & domain-only usage rollups + CSV/JSON export|
|    * Host Telemetry: Glances API + psutil fallback                          |
+----------------------+-------------------------------+----------------------+
                       ^                               ^
                       | HTTPS + Pairing Token         | Localhost HTTP (opt-in)
                       | or Optional MQTT/TLS          |
+----------------------+---------------+   +-----------+----------------------+
|  Authorized Endpoint Agents          |   |  Authorized Browser Extensions   |
|  (Windows 11, macOS 27, Arch, Debian)|   |  (Chromium MV3 & Firefox)        |
|  - Hardware & OS inventory (psutil)  |   |  - Domain-only active tab timer  |
|  - Transparent foreground app timer  |   |  - Excludes incognito/private     |
|  - Visible status, pause & opt-out   |   |  - No URL paths, queries, cookies|
+--------------------------------------+   +----------------------------------+
```

## 2. Module Boundaries

### `backend/`
- `config.py`: Typed environment configuration, database URL selection, authorized CIDR validation, interface bind defaults (`127.0.0.1` unless explicitly configured for LAN), and retention windows.
- `database/`: SQLAlchemy engine setup (SQLite WAL with foreign keys enabled, or PostgreSQL), versioned schema migration runner (`schema_migrations`), and consistent backup/restore utilities.
- `models/`: SQLAlchemy ORM tables (`orm.py`) and Pydantic v2 validation contracts (`schemas.py`).
- `security/`: Password hashing (`hashlib.scrypt` with per-password random salts), HMAC-SHA256 bearer session tokens, hashed API tokens, single-use web pairing grants/codes, device-specific Ed25519 request signatures with replay nonces, private-LAN scope checks, role enforcement, and append-only audit logging.
- `discovery/`:
  - `mac_vendor.py`: Parses Nmap's `nmap-mac-prefixes` database (with built-in fallback prefixes) and detects locally administered (randomized) MAC addresses (`(first_octet & 0x02) != 0`).
  - `engine.py`: Runs ARP table parsing, ICMP reachability, reverse DNS, mDNS/DNS-SD discovery, SSDP M-SEARCH discovery, Nmap XML scan parsing, router API adapter hooks, device categorization with confidence levels, and randomized-MAC correlation. LAN observations enrich browser-paired devices by IP; randomized MACs are reported as private rather than assigned a guessed manufacturer.
- `traffic/`:
  - `tshark_service.py`: Metadata-only capture wrapper around `tshark` (`-T fields` limited to timestamps, L3/L4 addresses, protocol, frame length, and DNS query hostnames — never payloads, cookies, HTTP bodies, or TLS interception). Disabled by default until an administrator explicitly configures an interface and enables scope.
  - `latency_service.py`: Latency and packet-loss sampler using `gping` / system `ping` statistics; refreshes MAC/vendor metadata from the local neighbor table after probes.
  - `speedtest_service.py`: Server internet WAN speed runner wrapping `speedtest-cli --json` (kept strictly separated from per-device LAN traffic).
- `analytics/`: Aggregates foreground application sessions and domain-only browser visits into daily, weekly, monthly, trend, browser-breakdown, and category statistics with CSV/JSON export.
- `integrations/`: Glances v4 API client with local `psutil` fallback and optional `paho-mqtt` subscriber for authorized agent telemetry.
- `websocket/`: Thread-safe real-time event broadcaster pushing device status changes, discovery events, live traffic snapshots, and server health alerts to authenticated desktop clients.

### `desktop/`
- `settings/`: Persisted JSON + `QSettings` preferences (theme mode, accent hex, transparency intensity, interface density, typography family/size/weight/monospace/UI scaling, reduced motion, high contrast, larger text, focus indicators, server URL).
- `themes/`: Dynamic QSS generator and palette engine supporting Dark Mode (default), Light Mode, System preference detection, High Contrast overlay, and live theme hot-swapping.
- `client/`: Non-blocking REST & WebSocket API client plus `QRunnable` / `QThread` worker pool so no network call or scan ever blocks the Qt GUI thread.
- `components/`: Custom `QPainter` widgets (GlassCard, MetricRing, LineChart, BarChart, DonutChart, HeatmapChart, TopologyCanvas, SidebarNav, SortableDataTable).
- `views/` & `windows/`: 12 primary navigation views plus a 9-tab Device Details inspector and global search bar.

### `agents/` & `browser_extensions/`
- `agents/common/`: Hardware/OS collector, consent & pause state manager, local loopback ingestion server (`127.0.0.1:8746`) receiving domain-only summaries from browser extensions, and authenticated HTTPS/MQTT sync client.
- Platform-specific foreground window adapters for Windows 11, macOS 27, and Linux (X11 + Wayland transparency checks).
- Paired agents report the local OS release and machine model identifier where the operating system exposes them; network-only devices never receive a fabricated hardware model.
- Chromium MV3 and Firefox WebExtensions capturing active domain durations only (explicitly stripping paths, queries, fragments, form values, and skipping private/incognito windows).

## 3. Data Provenance & Confidence Model

Every device attribute and telemetry series records its provenance (`source`) and confidence (`confidence` in `0.0..1.0`):
1. `agent_reported` (0.95–1.00): Directly verified by an authorized, paired endpoint agent on the device.
2. `router_reported` (0.85–0.95): Supplied by an explicitly configured local router/DHCP API.
3. `network_inferred` (0.35–0.80): Observed via Nmap OS/service probes, mDNS/SSDP banners, OUI lookup, or DNS metadata.
4. `unavailable` (0.00): Explicitly represented as unsupported/unavailable rather than simulated.

## 4. Network Visibility Boundaries

Observing traffic across an entire LAN requires a suitable observation point:
- **Linux Host**: Native packet capture uses a restricted, per-operation Polkit helper. The helper is installed separately and does not keep a privileged session.
- **Switched LANs**: Unicast traffic between two other LAN hosts is isolated by switch ports unless the operator configures a managed switch SPAN/mirror port, router NetFlow/sFlow export, or gateway bridge.
- **Docker Desktop**: Containers run behind virtual networking and cannot use the host's Polkit/UAC/macOS authorization dialog. The Arch API container drops all Linux capabilities; run the backend natively for user-authorized packet capture.
