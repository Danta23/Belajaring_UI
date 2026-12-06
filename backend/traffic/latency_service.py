"""Network latency, jitter, packet-loss, and gping integration."""

from __future__ import annotations

import json
import platform
import re
import shutil
import socket
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from backend.discovery.engine import discover_arp_cache
from backend.discovery.mac_vendor import MacVendorLookup, is_randomized_mac, normalize_mac
from backend.models.orm import Device, EventLog, LatencySample


_RTT_LINE_RE = re.compile(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", re.IGNORECASE)
_LOSS_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)%\s*(?:packet\s*)?loss", re.IGNORECASE)
_MAC_VENDOR_LOOKUP = MacVendorLookup()


def gping_status() -> Dict[str, Any]:
    """Report installed gping binary availability and version."""
    path = shutil.which("gping")
    version = None
    if path:
        try:
            version = subprocess.check_output([path, "--version"], text=True, timeout=3).strip()
        except Exception:
            version = "installed"
    return {"available": path is not None, "path": path, "version": version}


def parse_ping_output(raw: str) -> Dict[str, Optional[float]]:
    """Extract RTT samples, min/max, jitter (mean sequential diff), and loss %."""
    rtts = [float(m.group(1)) for m in _RTT_LINE_RE.finditer(raw)]
    loss_match = _LOSS_RE.search(raw)
    packet_loss = float(loss_match.group(1)) if loss_match else (0.0 if rtts else 100.0)

    if not rtts:
        return {
            "rtt_ms": None,
            "min_ms": None,
            "max_ms": None,
            "jitter_ms": None,
            "packet_loss_pct": packet_loss,
        }

    avg_rtt = round(sum(rtts) / len(rtts), 2)
    min_rtt = round(min(rtts), 2)
    max_rtt = round(max(rtts), 2)
    if len(rtts) >= 2:
        diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
        jitter = round(sum(diffs) / len(diffs), 2)
    else:
        jitter = 0.0
    return {
        "rtt_ms": avg_rtt,
        "min_ms": min_rtt,
        "max_ms": max_rtt,
        "jitter_ms": jitter,
        "packet_loss_pct": round(packet_loss, 2),
    }


def measure_host_latency(target_host: str, count: int = 3) -> Dict[str, Any]:
    """Measure RTT/jitter/loss using OS ping, with TCP connect RTT fallback."""
    ping_bin = shutil.which("ping")
    system = platform.system().lower()
    if ping_bin:
        if system == "windows":
            cmd = [ping_bin, "-n", str(count), "-w", "1000", target_host]
        elif system == "darwin":
            cmd = [ping_bin, "-c", str(count), "-W", "1000", target_host]
        else:
            cmd = [ping_bin, "-c", str(count), "-W", "1", target_host]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=count + 4)
            parsed = parse_ping_output(proc.stdout + "\n" + proc.stderr)
            if parsed["rtt_ms"] is not None or proc.returncode != 0:
                parsed["tool"] = "gping/icmp" if shutil.which("gping") else "icmp_ping"
                return parsed
        except Exception:
            pass

    # Fallback: TCP connect timing on common ports (80, 443, 22)
    samples: List[float] = []
    for port in (80, 443, 22):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.0)
        start = time.perf_counter()
        try:
            err = sock.connect_ex((target_host, port))
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            if err in (0, 61, 111):  # connected or TCP RST proves host reachable
                samples.append(round(elapsed_ms, 2))
                break
        except OSError:
            pass
        finally:
            sock.close()

    if samples:
        return {
            "rtt_ms": samples[0],
            "min_ms": samples[0],
            "max_ms": samples[0],
            "jitter_ms": 0.0,
            "packet_loss_pct": 0.0,
            "tool": "tcp_probe",
        }
    return {
        "rtt_ms": None,
        "min_ms": None,
        "max_ms": None,
        "jitter_ms": None,
        "packet_loss_pct": 100.0,
        "tool": "icmp_ping",
    }


def sample_devices_latency(db: Session, gateway_ip: Optional[str] = None) -> List[Dict[str, Any]]:
    """Probe online devices, unknown network-only devices, and gateway."""
    devices = (
        db.query(Device)
        .filter(
            Device.ipv4.isnot(None),
            or_(
                Device.status == "online",
                and_(
                    Device.pairing_mode == "network_only",
                    Device.status == "unknown",
                ),
            ),
        )
        .limit(32)
        .all()
    )
    targets: Dict[str, Optional[Device]] = {}
    for dev in devices:
        if dev.ipv4:
            targets[dev.ipv4] = dev
    if gateway_ip and gateway_ip not in targets:
        gw_dev = db.query(Device).filter(Device.ipv4 == gateway_ip).first()
        targets[gateway_ip] = gw_dev

    now = datetime.now(timezone.utc)
    results: List[Dict[str, Any]] = []
    for host, dev in targets.items():
        stats = measure_host_latency(host, count=2)
        is_gw = bool(gateway_ip and host == gateway_ip) or bool(dev and dev.is_gateway)
        sample = LatencySample(
            device_id=dev.id if dev else None,
            target_host=host,
            is_gateway=is_gw,
            rtt_ms=stats["rtt_ms"],
            min_ms=stats["min_ms"],
            max_ms=stats["max_ms"],
            jitter_ms=stats["jitter_ms"],
            packet_loss_pct=stats["packet_loss_pct"] or 0.0,
            tool=str(stats["tool"]),
            sampled_at=now,
        )
        db.add(sample)
        if dev:
            if stats["rtt_ms"] is not None:
                dev.latency_ms = stats["rtt_ms"]
                dev.status = "online"
                dev.last_seen = now
            dev.packet_loss_pct = stats["packet_loss_pct"]
        if is_gw and ((stats["packet_loss_pct"] or 0.0) >= 25.0 or (stats["rtt_ms"] or 0.0) >= 150.0):
            db.add(
                EventLog(
                    event_type="network_degradation",
                    severity="warning",
                    device_id=dev.id if dev else None,
                    title=f"Gateway latency degradation ({host})",
                    message=f"RTT={stats['rtt_ms']} ms, Loss={stats['packet_loss_pct']}%",
                )
            )
        results.append(
            {
                "target_host": host,
                "device_id": dev.id if dev else None,
                "is_gateway": is_gw,
                **stats,
            }
        )

    discovered_macs = {
        host.ipv4: normalize_mac(host.mac_address)
        for host in discover_arp_cache()
        if host.ipv4 and host.mac_address
    }
    for dev in devices:
        mac = discovered_macs.get(dev.ipv4)
        if not mac or mac == "00:00:00:00:00:00":
            continue
        if dev.mac_address and dev.mac_address != mac:
            previous_macs = json.loads(dev.previous_macs_json or "[]")
            if dev.mac_address not in previous_macs:
                previous_macs.append(dev.mac_address)
            dev.previous_macs_json = json.dumps(previous_macs[-20:])
        dev.mac_address = mac
        dev.mac_randomized = is_randomized_mac(mac)
        manufacturer = _MAC_VENDOR_LOOKUP.lookup(mac)
        if manufacturer:
            dev.manufacturer = manufacturer

    db.commit()
    return results
