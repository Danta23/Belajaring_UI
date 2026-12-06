# Installation and Operations

## Native desktop

Install Python 3.11 or newer and PyQt5 dependencies. From the project directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m desktop.main
```

On Linux, Wayland and desktop-session restrictions can limit foreground-window identification. The agent reports unavailable window telemetry rather than guessing.

## Backend

```bash
python -m backend.main
```

The backend writes SQLite data beneath `NETMON_DATA_DIR` and creates the initial admin account on first use. Configure `NETMON_SECRET_KEY`, `NETMON_ADMIN_USERNAME`, `NETMON_ADMIN_PASSWORD`, and `NETMON_AUTHORIZED_SUBNETS` before exposing the API beyond loopback.

## Docker

```bash
docker compose -f docker/docker-compose.yml up --build -d
```

Stop and remove containers while preserving volumes:

```bash
docker compose -f docker/docker-compose.yml down
```

Remove all application data only when you intentionally want to erase the database:

```bash
docker compose -f docker/docker-compose.yml down -v
```

## Backup and restore

With SQLite, stop the backend and copy `netmon.db` plus the secret-key file from the data directory. With Docker, use an equivalent backup of the `netmon_data` volume or the administrative backup API.

Restore a SQLite database only while the backend is stopped, then verify ownership and permissions before restarting.

## Privileged capture helper

The desktop and backend run as the signed-in user. Captures require the separate, root-owned helper and a fresh OS authorization for each sample:

- Arch/Debian: install the package with Polkit and a Polkit authentication agent available in the active desktop session.
- macOS: run `Install-Netmon-Privileged-Helper.pkg` from the generated DMG; install Wireshark in `/Applications`.
- Windows: use the machine-wide installer; install Wireshark under Program Files. UAC prompts for each sample.

The helper only runs a bounded metadata capture using `dumpcap` and TShark. It rejects arbitrary commands. If the helper or native authorization service is unavailable, the operation fails closed. Docker deployments do not support privileged capture.

## Removal

- Virtual environment: remove `.venv`
- Native package: use the platform installer or package manager
- Docker: `docker compose down`; optionally remove `netmon_data` and `netmon_pgdata`
- Agent: stop it before uninstalling and remove only the local agent configuration/data it created
