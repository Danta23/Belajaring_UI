# Security and Privacy

## Collection boundaries

Netmon_UI is designed for authorized network observability. Discovery is limited to explicitly confirmed private LAN subnets. TShark capture is disabled until configured through the monitoring scope and requires fresh OS authorization for each sample. Endpoint agents require pairing and expose pause/disable controls. Browser integrations collect domains and session durations only.

The system does not implement:

- keylogging
- screenshots or screen recording
- credential or cookie collection
- private-message collection
- URL path/query collection
- HTTPS interception or certificate installation
- covert process hiding
- unauthorized access to devices

Live foreground-app and active-domain snapshots are sent only with the corresponding device monitoring consent and are delivered through owner-scoped authenticated WebSocket events. They are not stored as separate activity records; history continues to use the existing consented session records. Browser snapshots contain only the active domain, browser name, start time, and duration. The GUI refreshes on agent updates instead of attempting a zero-interval polling loop.

## Authentication

The backend uses scrypt password hashes, signed short-lived session tokens, hashed API tokens, role checks, one-time email verification tokens, device ownership, hashed single-use pairing codes, signed device-specific Ed25519 requests, replay nonces, and append-only audit events. Set a persistent high-entropy `NETMON_SECRET_KEY`; rotating it invalidates existing sessions and the derived server-signing key.

Change the initial admin password immediately after deployment. New member accounts require SMTP-backed email verification. The first-run administrator is configured locally and does not require an email address. Members see network-level aggregate summaries and only devices paired to their own account; administrators can view all devices. Application and domain telemetry is collected only with explicit endpoint consent.

Bind the API to loopback unless LAN agent connections are required. For remote desktop access, use an SSH local port forward instead of exposing the API to the public internet. If the API must be reachable on the LAN, bind it to a private interface, restrict the port with the host firewall, and configure TLS for non-loopback HTTP connections. See [Remote access](remote_access.md).

The web pairing portal uses plain HTTP by design. Pairing codes, browser device credentials, and the five-minute pairing-only web session are visible to LAN observers; signatures do not provide transport confidentiality and cannot prevent an active on-path attacker from intercepting the initial code. Use only a trusted private LAN, verify the server fingerprint out of band in the CLI, approve each request explicitly, and never enter an account or SUDO password in the portal. The portal does not grant administrator or host privileges to a paired device. Configure `NETMON_PAIRING_ALLOWED_CIDRS` to restrict the pairing endpoints to the intended private subnet.

The desktop creates a 60-second, single-use portal grant only through a loopback request. The grant exchanges for a five-minute session limited to pairing management; it cannot be used as an API or desktop login token. Pairing codes are stored as hashes and consumed atomically. New devices remain pending until an administrator explicitly approves them. Endpoint agents generate and retain private keys locally, sign each API request with a fresh timestamp and nonce, and verify nonce-bound signed server responses. Agent state files are created with mode `0600` on POSIX. Browser-based devices receive a unique opaque network-only credential whose hash is stored by the server; revocation invalidates it. This mode reports no hardware specifications, installed software, foreground apps, or browser activity. Previously paired bearer-based agents must be revoked and re-paired; bearer authentication is no longer accepted by agent endpoints.

The desktop's optional “Remember this device” option stores only the expiring session token in a native OS credential manager. It never stores the account password and refuses non-native or plaintext keyring backends. Signing out revokes the session and removes the saved token.

## Network capabilities

The Arch-based Docker API runs as an unprivileged account with all Linux capabilities dropped and background workers disabled. It cannot invoke the host's Polkit, UAC, or macOS authorization dialog, so packet capture is disabled in Docker. Manual Nmap discovery is restricted to confirmed private subnets, but Docker network isolation may limit visibility.

Native packet capture uses a root-owned helper that accepts only a selected interface, a 2–20 second duration, a bounded packet count, an authorized private subnet, and an optional validated BPF filter. It runs `dumpcap` and TShark as a short-lived child process; decoded metadata is returned to the unprivileged backend and raw packet data is not persisted. When an administrator enables traffic capture, the backend takes a four-second sample every 60 seconds and relies on Polkit, macOS authorization, or Windows UAC for each sample. Cancellation and missing helpers fail closed. No sudo password is requested, stored, or logged by Netmon_UI.

## Retention and deletion

Configure:

- `NETMON_DATA_RETENTION_DAYS`
- `NETMON_AUDIT_LOG_RETENTION_DAYS`

Use the retention and purge administration endpoints to enforce removal of telemetry and obsolete history. The database backup/restore process is operator-controlled and should follow local data-handling policy.

## Platform permissions

- macOS: Accessibility and other OS permissions must be granted explicitly
- Windows: foreground and network-information access depends on local security policy
- Linux: Wayland compositors restrict foreground-window APIs
- Browser: extensions require explicit installation and can be excluded or disabled by the operator
