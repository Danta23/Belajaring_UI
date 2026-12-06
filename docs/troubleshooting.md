# Troubleshooting

## API health

```bash
curl -fsS http://127.0.0.1:8745/api/health
```

If it fails, inspect environment variables, database permissions, and logs.

## Docker logs

```bash
docker compose -f docker/docker-compose.yml logs --tail=200 netmon-api
docker compose -f docker/docker-compose.yml logs --tail=200 netmon-collector
```

## Discovery returns no devices

- Confirm `NETMON_AUTHORIZED_SUBNETS` contains the intended CIDR
- Confirm Nmap is installed and executable
- Confirm the process has network discovery permission
- Confirm the Docker collector is on a network-visible host interface
- Remember that Docker Desktop and switched LANs can prevent L2 visibility

## TShark capture is unavailable

- Confirm `tshark` is installed
- Choose a real interface returned by the capture API
- Explicitly enable the monitoring scope
- Confirm packet-capture permissions
- Configure a mirror/SPAN port or flow exporter for traffic not visible at the monitor host

## Login fails

Verify the username/password environment variables, or change the password through the settings page after authenticating. If `NETMON_SECRET_KEY` changes, existing sessions are invalid and must log in again.

## Desktop Qt startup fails

Install PyQt5 and the Qt platform plugin for the current operating system. For headless tests:

```bash
QT_QPA_PLATFORM=offscreen python -m desktop.main --skip-login
```
