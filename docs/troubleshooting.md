# Troubleshooting

## API health

```bash
curl -fsS http://127.0.0.1:8745/api/health
```

If it fails, inspect environment variables, database permissions, and logs.

## Docker logs

```bash
docker compose -f docker/docker-compose.yml logs --tail=200 netmon-api
```

## Discovery returns no devices

- Confirm `NETMON_AUTHORIZED_SUBNETS` contains the intended CIDR
- Confirm Nmap is installed and executable
- Confirm the requested private subnet is inside `NETMON_AUTHORIZED_SUBNETS`
- Docker discovery is limited by the container's network namespace and has no elevated capabilities
- Remember that Docker Desktop and switched LANs can prevent L2 visibility

## TShark capture is unavailable

- Confirm Wireshark's `dumpcap` and TShark are installed in the expected system location
- Choose a real interface returned by the capture API
- Explicitly enable the monitoring scope
- Install the platform privileged-helper package and its Polkit/UAC/macOS authorization support
- Confirm the helper is installed in its trusted system location; Docker capture is intentionally disabled
- Configure a mirror/SPAN port or flow exporter for traffic not visible at the monitor host

## Login fails

Verify the username/password environment variables, or change the password through the settings page after authenticating. If `NETMON_SECRET_KEY` changes, existing sessions are invalid and must log in again.

## Desktop Qt startup fails

Install PyQt5 and the Qt platform plugin for the current operating system. For headless tests:

```bash
QT_QPA_PLATFORM=offscreen python -m desktop.main --skip-login
```
