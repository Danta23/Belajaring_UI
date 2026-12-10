# Belajaring UI

Belajaring UI (*Belajar Jaringan*) is a host-native desktop learning lab for understanding networking through guided exercises. It uses Python and PyQt5, with optional local networking utilities and an Ollama tutor.

## Features

- GitHub OAuth Device Flow sign-in, with automatic session restore and token refresh through the operating system credential store.
- Circular GitHub avatar, username, and lesson progress.
- Guided exercises for routing, DNS, and private lab scanning; progress is stored locally in `~/.belajaring_ui/progress.json`.
- Non-blocking `QProcess` wrappers for Nmap, TShark, gping, and speedtest-cli.
- Optional progressive hints through a local Ollama endpoint.
- SSH and VNC shortcuts for private lab computers; credentials stay with the system client.
- Exam mode that hides GUI helpers and tutor controls and provides an interactive terminal.

## Supported desktop systems

The app targets Windows 11, Arch Linux, Debian, and macOS 27. It uses Python 3.10 or later and PyQt5. Create the virtual environment in the project root so the project stays self-contained; the commands below use only the `.venv` directory.

### Windows 11 (PowerShell)

Install Python 3 and Git, then open PowerShell in the project folder:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
.\.venv\Scripts\python.exe main.py
```

The practice terminal uses PowerShell when available and falls back to Command Prompt.

### Arch Linux

```sh
sudo pacman -S --needed python python-pip git
python -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
.venv/bin/python main.py
```

### Debian

Install the system Python and virtual environment support first:

```sh
sudo apt update
sudo apt install python3 python3-venv python3-pip git
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
.venv/bin/python main.py
```

### macOS 27

Use Python 3.10 or later (the python.org installer or Homebrew Python both work), then run these commands from the project folder:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
.venv/bin/python main.py
```

If your shell says `python3` is missing, install Python 3 first and reopen Terminal.

## GitHub sign-in setup

Create a GitHub OAuth App, enable **Device Flow** in its settings, and put the app's **Client ID** in `.env`:

```dotenv
GITHUB_CLIENT_ID=your_client_id
OLLAMA_URL=http://127.0.0.1:11434
OLLAMA_MODEL=llama3.2
```

Device Flow uses only the Client ID; this app never reads or sends a client secret. If GitHub returns HTTP 400, check that `.env` contains the Client ID (not a secret) and that Device Flow is enabled for the same app. Start the desktop app with:

```sh
.venv/bin/python main.py
```

On Windows, use `\.venv\Scripts\python.exe main.py` instead.

The verification page opens and the app displays a one-time code. Approving it saves the access token and rotating refresh token in the operating system's secure credential store. Belajaring UI restores the session at startup and refreshes expiring tokens automatically; you may need to sign in again if the refresh token expires or you revoke access. On macOS this uses Keychain, on Windows Credential Locker, and on Linux a Secret Service or KWallet backend. `.env` is local configuration and should not be committed.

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

The project is flat by design: Python modules and configuration files live at the workspace root. There is no Docker setup or runtime service. Optional tools such as Nmap, TShark, gping, SSH, and a VNC viewer need to be installed separately; availability and capture permissions depend on the operating system.
