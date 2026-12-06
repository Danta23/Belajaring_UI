# PyQt5 Licensing Evaluation & Distribution Guide

## 1. Framework & Package Verification

Verified locally on macOS 27.3 (`arm64`) with Python 3.14.10 and in Arch Linux (`x86_64`) via Docker:

| Component | Version (macOS `.venv`) | Version (Arch Linux `extra`) | License |
|---|---|---|---|
| `PyQt5` | `5.15.11` | `5.15.11-7` | **GPL-3.0-only** |
| `PyQt5-Qt5` / `qt5-base` | `5.15.19` (Qt `5.15.14`) | `5.15.19` | **LGPL-3.0-only** / GPL |
| `PyQt5-sip` | `12.20.1` | `12.20.x` | BSD-2-Clause |

## 2. Licensing Implications

1. **PyQt5 is licensed under GPL v3** (unlike Qt itself or PySide6, which are available under LGPL v3).
2. Distributing compiled bundles (Windows `.exe`/installer, macOS `.app`/`.dmg`, Arch AUR package, Debian `.deb`) that include or dynamically link `PyQt5` requires the complete corresponding source code of `Netmon_UI` to be distributed under a **GPL-3.0-compatible license** (`GPL-3.0-or-later`), unless a commercial Riverbank Computing PyQt5 license is obtained for every commercial developer seat.
3. All third-party dependencies bundled with the desktop client (`psutil` BSD-3-Clause, `httpx` BSD-3-Clause, `websockets` BSD-3-Clause, `pydantic` MIT, `cryptography` Apache-2.0/BSD) are GPLv3-compatible.

## 3. Distribution Model Chosen

- **Netmon_UI License**: `GPL-3.0-or-later` (declared in `LICENSE` and `pyproject.toml`).
- This cleanly satisfies PyQt5's GPLv3 obligations across all four distribution targets (Windows installer, macOS DMG, Arch AUR PKGBUILD, Debian `.deb`) without silently replacing PyQt5.
- **Alternative if proprietary distribution is ever required in a downstream fork**: Purchase a commercial PyQt5 license from Riverbank Computing, or port the thin GUI binding layer (`PyQt5` -> `PySide6`, LGPL-3.0-only) while retaining LGPL dynamic-linking compliance. Note also that Homebrew marked `pyqt@5` deprecated (`2027-05-19` disable target) because upstream Qt 5 is EOL; on macOS, installing `PyQt5` + `PyQt5-Qt5` via PyPI binary wheels (`cp38-abi3-macosx_11_0_arm64`) remains self-contained inside `.venv` and PyInstaller `.app` bundles.
