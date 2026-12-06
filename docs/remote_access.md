# Remote Access and Account Setup

## GitHub member accounts

The initial administrator account is configured with `NETMON_ADMIN_USERNAME` and `NETMON_ADMIN_PASSWORD`. On macOS and Linux, the desktop supports both local Netmon username/password sign-in and **Continue with GitHub**. Local sign-in uses the Netmon account password, never the operating-system sudo password. On Windows, sign-in is GitHub-only. **Switch Account / Sign Out** revokes the active session before opening sign-in; canceling the switch closes the signed-out desktop session. A desktop session holds one account at a time, while the server may have multiple separately authorized accounts.

Create a GitHub OAuth App in **Settings → Developer settings → OAuth Apps**. For a local backend, use `http://127.0.0.1:8745` as the application homepage and `http://127.0.0.1:8745/api/auth/github/callback` as the callback URL. Configure these values on the backend:

```text
NETMON_GITHUB_CLIENT_ID=your-oauth-app-client-id
NETMON_GITHUB_CLIENT_SECRET=
NETMON_GITHUB_CALLBACK_URL=http://127.0.0.1:8745/api/auth/github/callback
NETMON_GITHUB_ADMIN_IDS=
```

The backend loads `.env` from the repository root when it starts; exported environment variables take precedence. Copy `.env.example` to `.env` and fill in the OAuth client ID and secret locally. Both are required for GitHub sign-in. `.env` is ignored by Git and must never be committed or shared.

When the native backend binds to a specific LAN address, it also listens on `127.0.0.1` for local callbacks such as this GitHub OAuth return. It does not bind to a wildcard interface.

GitHub accounts are members by default. To grant admin privileges to specific accounts, set `NETMON_GITHUB_ADMIN_IDS` to a comma-separated list of their immutable numeric GitHub user IDs; do not use usernames or make every OAuth user an administrator. Switching accounts never grants administrator privileges automatically. Retrieve an account's public numeric ID with `gh api users/<username> --jq .id`. Existing GitHub accounts are reconciled to this allowlist on backend startup and GitHub sign-in, and role changes are audited. The backend exchanges GitHub's authorization code and requests only the `read:user` scope. It stores the GitHub account ID, not the OAuth access token. Keep the client secret only on the backend. Container deployments should pass secrets through their protected environment configuration. Never commit the client secret.

For a remote backend, set the callback URL to the backend's reachable HTTPS address and enter that exact URL in the GitHub OAuth App settings. The browser must be able to reach the callback, and the desktop client must be able to reach the backend API.

## SSH tunnel for the desktop client

SSH forwarding lets a remote desktop client reach the backend without publishing the API port to the internet. Install/enable SSH on the backend host and use an SSH account with key-based authentication.

When agents run on other computers on the home LAN, bind the backend to the backend host's private LAN address (for example, `192.168.1.10`) so those agents can connect. Restrict inbound TCP port `8745` in the host firewall to the trusted LAN subnet only. Use TLS for LAN HTTP connections where feasible; remote desktop traffic is additionally encrypted inside SSH.

On the backend host:

```text
NETMON_HOST=192.168.1.10
NETMON_PORT=8745
NETMON_PAIRING_ALLOWED_CIDRS=192.168.1.0/24
NETMON_PAIRING_PUBLIC_URL=http://192.168.1.10:8745
```

Point authorized endpoint agents at `http://192.168.1.10:8745`. Do not create a public router port-forward for TCP `8745`.

On the remote desktop computer, open a terminal and keep this tunnel running:

```bash
ssh -N -o ExitOnForwardFailure=yes -L 8745:192.168.1.10:8745 account@server-ssh-address
```

Replace the example LAN address and SSH account/host with the backend host's actual values. In Netmon_UI, connect to:

```text
http://127.0.0.1:8745
```

The API and WebSocket traffic use the tunnel. Stop it with `Ctrl-C`. If local port `8745` is already in use, choose another local port (for example `-L 8877:192.168.1.10:8745`) and connect the desktop client to `http://127.0.0.1:8877`.

If the backend and desktop run on the same machine, the default loopback binding needs no tunnel. If connecting over a VPN, keep the API restricted to the private interface and apply firewall rules there as well. Do not expose the API or OAuth client secret to untrusted networks.

The desktop's **Pair Device** action mints its one-time portal grant over the loopback connection only. A remote desktop can use the SSH tunnel above; open the portal through the forwarded `127.0.0.1` URL while endpoint agents and browser-only devices use the separately configured private `NETMON_PAIRING_PUBLIC_URL`. Browser-only devices can scan the browser QR or enter the temporary code manually, then wait for administrator approval. Their network-only mode does not provide hardware or application telemetry. The pairing portal itself is plain HTTP and is not suitable for untrusted LANs or public exposure.

## Device privacy

Network-level aggregate summaries are shared across accounts. Device details, endpoint telemetry, and the corresponding real-time refresh events are visible only to the account that paired the device and to administrators. Members do not see unpaired or other users' device inventory. Each endpoint agent still requires an explicit one-time pairing token; application and browser-domain collection remain opt-in on that endpoint. Devices paired from a browser are registered as network-only and do not claim access to unsupported capabilities.
