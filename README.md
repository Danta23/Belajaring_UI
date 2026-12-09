# Belajaring UI

Belajaring UI (*Belajar Jaringan*) is a host-native desktop learning lab for understanding networking through guided exercises. It uses Python and PyQt5, with optional local networking utilities and an Ollama tutor.

## Features

- GitHub OAuth Device Flow sign-in, with session tokens stored in the operating system keychain.
- Circular GitHub avatar, username, and lesson progress.
- Guided exercises for routing, DNS, and private lab scanning; progress is stored locally in `~/.belajaring_ui/progress.json`.
- Non-blocking `QProcess` wrappers for Nmap, TShark, gping, and speedtest-cli.
- Optional progressive hints through a local Ollama endpoint.
- SSH and VNC shortcuts for private lab computers; credentials stay with the system client.
- Exam mode that hides GUI helpers and tutor controls and provides an interactive terminal.

## Set up

Python 3.10 or later is required. In this workspace:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
```

Create a GitHub OAuth App, enable **Device Flow** in the app settings, and put its client ID in `.env`:

```dotenv
GITHUB_CLIENT_ID=your_client_id
OLLAMA_URL=http://127.0.0.1:11434
OLLAMA_MODEL=llama3.2
```

No OAuth client secret is needed for Device Flow. Start the desktop app with:

```sh
python main.py
```

The OAuth verification page opens and the app displays a one-time code. Approving it signs you in. The token stays in the OS keychain; `.env` is local configuration and should not be committed.

## Optional tools

Install the tools you want to use and make sure they are on `PATH`:

- `nmap` for host and service discovery
- `tshark` (Wireshark CLI) for a bounded 15-second packet capture
- `gping` for a live ping graph
- `speedtest-cli` for link testing
- `ssh` and a VNC client that accepts `vnc://` links for remote access

TShark may require the operating system’s capture permissions. Belajaring UI never elevates itself or bypasses them. A VNC client must already be installed and registered with the OS.

Ollama is optional. Start it locally and download a model compatible with your computer. The tutor sends only the lesson context you enter to the configured local Ollama endpoint.

## Authorized lab use

Use discovery, capture, SSH, and VNC only on devices and networks you own or have permission to access. The UI asks for a permission confirmation before scanning/capturing, restricts IP targets to RFC1918 private ranges, IPv6 ULA, or loopback, and caps Nmap scans at 4,096 addresses. Exam mode uses your normal user shell; it is not a security sandbox.

The project is flat by design: Python modules and configuration files live at the workspace root. There is no Docker setup or runtime service.
