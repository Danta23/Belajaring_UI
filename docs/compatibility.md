# Platform Compatibility

| Component | Windows 11 | macOS | Arch Linux | Debian/Linux |
|---|---|---|---|---|
| PyQt5 desktop | Supported target | Supported target | Supported | Supported |
| Native agent | psutil inventory and foreground adapter | psutil inventory; foreground/permission limits documented | X11 foreground support; Wayland limited | X11 foreground support; Wayland limited |
| Nmap discovery | If installed and allowed | Native or dedicated collector | Supported | Supported |
| TShark metadata capture | If installed and capture scope authorized | Native or dedicated collector | Supported | Supported |
| Docker backend | Docker Desktop limitations apply | Docker Desktop cannot expose host L2 directly | Supported | Supported |
| PostgreSQL | Optional | Optional | Optional | Optional |

Netmon_UI's server container is Arch Linux-based. The desktop UI is not required to run in Docker.

macOS Docker Desktop cannot directly observe the host physical LAN through the container network stack. Run the backend natively or use a native host collector/agent for local host visibility.

Windows and macOS packaging scripts provide executable and installer/DMG configuration, but signing, notarization, and OS-specific permission approval remain host-release steps.
