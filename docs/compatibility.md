# Platform Compatibility

| Component | Windows 11 | macOS | Arch Linux | Debian/Linux |
|---|---|---|---|---|
| PyQt5 desktop | Supported target | Supported target | Supported | Supported |
| Native agent | psutil inventory and foreground adapter | psutil inventory; foreground/permission limits documented | X11 foreground support; Wayland limited | X11 foreground support; Wayland limited |
| Nmap discovery | Manual, confirmed, private authorized scope; unprivileged | Manual, confirmed, private authorized scope; unprivileged | Manual, confirmed, private authorized scope; unprivileged | Manual, confirmed, private authorized scope; unprivileged |
| TShark metadata capture | Per-sample UAC authorization; automatic 4-second samples every 60 seconds when enabled; Wireshark CLI required | Per-sample macOS authorization; automatic 4-second samples every 60 seconds when enabled; system Wireshark install required | Per-sample Polkit authorization; automatic 4-second samples every 60 seconds when enabled; package and Polkit agent required | Per-sample Polkit authorization; automatic 4-second samples every 60 seconds when enabled; package and Polkit agent required |
| Docker backend | Docker Desktop limitations apply; privileged capture disabled | Docker Desktop cannot expose host L2 directly; privileged capture disabled | Arch API container runs unprivileged; privileged capture disabled | Arch API container runs unprivileged; privileged capture disabled |
| PostgreSQL | Optional | Optional | Optional | Optional |

Netmon_UI's server container is Arch Linux-based. The desktop UI is not required to run in Docker.
The official Arch base image is x86_64, so Compose uses `linux/amd64`; ARM hosts need Docker's amd64 emulation, which can run more slowly than a native image.

Docker containers cannot invoke the host's native authorization dialog. For per-operation packet capture, run the backend natively with its installed OS helper. The Docker API remains unprivileged and does not include a network-capable collector.

The macOS DMG contains a separate privileged-helper installer package. The Windows installer places the restricted helper under Program Files; the desktop itself runs unelevated. Production releases should sign and notarize the helper and installers.
