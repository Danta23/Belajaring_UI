"""WAN internet speedtest runner using speedtest-cli (or Ookla speedtest)."""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy.orm import Session

from backend.models.orm import SpeedtestRun


def run_speedtest(db: Session) -> Dict[str, Any]:
    """Execute speedtest-cli --json and persist result (server WAN link only)."""
    cli = shutil.which("speedtest-cli")
    ookla = shutil.which("speedtest")
    now = datetime.now(timezone.utc)

    if not cli and not ookla:
        run = SpeedtestRun(
            is_error=True,
            error_message="Neither speedtest-cli nor speedtest binary is installed.",
            executed_at=now,
        )
        db.add(run)
        db.commit()
        db.refresh(run)
        return _serialize_run(run)

    last_err = ""
    if cli:
        try:
            proc = subprocess.run([cli, "--json"], capture_output=True, text=True, timeout=90)
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                srv = data.get("server") or {}
                client = data.get("client") or {}
                run = SpeedtestRun(
                    download_mbps=round(float(data.get("download", 0.0)) / 1_000_000.0, 2),
                    upload_mbps=round(float(data.get("upload", 0.0)) / 1_000_000.0, 2),
                    ping_ms=round(float(data.get("ping", 0.0)), 2),
                    jitter_ms=None,
                    server_name=str(srv.get("sponsor") or srv.get("name") or ""),
                    server_location=", ".join(
                        p for p in [srv.get("name"), srv.get("country")] if p
                    ),
                    isp=str(client.get("isp") or ""),
                    client_ip=str(client.get("ip") or ""),
                    is_error=False,
                    executed_at=now,
                )
                db.add(run)
                db.commit()
                db.refresh(run)
                return _serialize_run(run)
            last_err = (proc.stderr or proc.stdout or f"speedtest-cli exited {proc.returncode}").strip()
        except Exception as exc:
            last_err = str(exc)

    if ookla:
        try:
            proc = subprocess.run(
                [ookla, "--format=json", "--accept-license", "--accept-gdpr"],
                capture_output=True,
                text=True,
                timeout=90,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                dl_bps = float((data.get("download") or {}).get("bandwidth", 0.0)) * 8.0
                ul_bps = float((data.get("upload") or {}).get("bandwidth", 0.0)) * 8.0
                ping_obj = data.get("ping") or {}
                srv = data.get("server") or {}
                iface = data.get("interface") or {}
                run = SpeedtestRun(
                    download_mbps=round(dl_bps / 1_000_000.0, 2),
                    upload_mbps=round(ul_bps / 1_000_000.0, 2),
                    ping_ms=round(float(ping_obj.get("latency", 0.0)), 2),
                    jitter_ms=round(float(ping_obj.get("jitter", 0.0)), 2)
                    if ping_obj.get("jitter") is not None
                    else None,
                    server_name=str(srv.get("name") or ""),
                    server_location=", ".join(
                        p for p in [srv.get("location"), srv.get("country")] if p
                    ),
                    isp=str(data.get("isp") or ""),
                    client_ip=str(iface.get("externalIp") or ""),
                    is_error=False,
                    executed_at=now,
                )
                db.add(run)
                db.commit()
                db.refresh(run)
                return _serialize_run(run)
            last_err = (proc.stderr or last_err).strip()
        except Exception as exc:
            last_err = str(exc)

    run = SpeedtestRun(
        is_error=True,
        error_message=last_err[:1000] or "Speedtest failed",
        executed_at=now,
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return _serialize_run(run)


def _serialize_run(run: SpeedtestRun) -> Dict[str, Any]:
    return {
        "id": run.id,
        "download_mbps": run.download_mbps,
        "upload_mbps": run.upload_mbps,
        "ping_ms": run.ping_ms,
        "jitter_ms": run.jitter_ms,
        "server_name": run.server_name,
        "server_location": run.server_location,
        "isp": run.isp,
        "client_ip": run.client_ip,
        "is_error": run.is_error,
        "error_message": run.error_message,
        "executed_at": run.executed_at.isoformat() if run.executed_at else None,
        "scope_note": "Monitoring server WAN internet bandwidth (not individual LAN device usage).",
    }
