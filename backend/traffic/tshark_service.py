"""TShark metadata-only traffic analysis service (strictly opt-in)."""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import psutil
from fastapi import HTTPException
from sqlalchemy.orm import Session

from backend.models.orm import Device, DnsStat, MonitoringScope, TrafficFlow
from backend.discovery.engine import detect_network_context
from backend.security.network_scope import validate_private_lan_subnets
from backend.security.privileged_ops import (
    AuthorizationCancelled,
    PrivilegedOperationError,
    capture_metadata,
    capture_supported,
)


_IFACE_LINE_RE = re.compile(r"^\s*\d+\.\s+([^\s(]+)(?:\s+\((.+)\))?")


def list_capture_interfaces() -> List[Dict[str, str]]:
    """List network interfaces via `tshark -D`, falling back to psutil."""
    tshark = shutil.which("tshark")
    interfaces: List[Dict[str, str]] = []
    if tshark:
        try:
            proc = subprocess.run([tshark, "-D"], capture_output=True, text=True, timeout=5)
            for line in proc.stdout.splitlines():
                m = _IFACE_LINE_RE.match(line)
                if m:
                    interfaces.append(
                        {"name": m.group(1), "description": m.group(2) or m.group(1)}
                    )
            if interfaces:
                return interfaces
        except Exception:
            pass

    for name in sorted(psutil.net_if_addrs().keys()):
        interfaces.append({"name": name, "description": name})
    return interfaces


def get_or_create_scope(db: Session, default_subnets: Optional[List[str]] = None) -> MonitoringScope:
    import json

    scope = db.query(MonitoringScope).first()
    if scope is None:
        scope = MonitoringScope(
            traffic_enabled=False,
            interface_name="",
            capture_filter="",
            authorized_subnets_json=json.dumps(default_subnets or []),
            tshark_metadata_only=True,
            updated_by="system",
        )
        db.add(scope)
        db.commit()
        db.refresh(scope)
    return scope


def parse_tshark_fields_output(
    tsv_output: str,
    interface_name: str,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Aggregate TShark tab-separated metadata lines into flow summaries and DNS stats.
    Expected fields:
    0: frame.time_epoch
    1: ip.src
    2: ipv6.src
    3: ip.dst
    4: ipv6.dst
    5: _ws.col.Protocol
    6: tcp.srcport
    7: udp.srcport
    8: tcp.dstport
    9: udp.dstport
    10: frame.len
    11: dns.qry.name
    12: dns.qry.type
    """
    flows: Dict[Tuple[str, str, str, Optional[int], Optional[int]], Dict[str, Any]] = {}
    dns_counts: Dict[Tuple[str, str, str], int] = defaultdict(int)

    for line in tsv_output.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        while len(cols) < 13:
            cols.append("")

        src_ip = (cols[1] or cols[2]).strip()
        dst_ip = (cols[3] or cols[4]).strip()
        proto = (cols[5] or "OTHER").strip()[:32]
        src_port_s = (cols[6] or cols[7]).strip()
        dst_port_s = (cols[8] or cols[9]).strip()
        frame_len_s = cols[10].strip()
        dns_name = cols[11].strip().rstrip(".").lower()
        dns_qtype = cols[12].strip() or "A"

        if not src_ip or not dst_ip:
            continue

        try:
            src_port = int(src_port_s) if src_port_s else None
        except ValueError:
            src_port = None
        try:
            dst_port = int(dst_port_s) if dst_port_s else None
        except ValueError:
            dst_port = None
        try:
            frame_len = max(0, int(frame_len_s)) if frame_len_s else 0
        except ValueError:
            frame_len = 0

        key = (src_ip, dst_ip, proto, src_port, dst_port)
        bucket = flows.get(key)
        if bucket is None:
            flows[key] = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": proto,
                "src_port": src_port,
                "dst_port": dst_port,
                "bytes_count": frame_len,
                "packets_count": 1,
                "interface_name": interface_name,
            }
        else:
            bucket["bytes_count"] += frame_len
            bucket["packets_count"] += 1

        if dns_name:
            dns_counts[(src_ip, dns_name[:255], dns_qtype[:16])] += 1

    dns_rows = [
        {"src_ip": src_ip, "domain": domain, "query_type": qtype, "query_count": count}
        for (src_ip, domain, qtype), count in dns_counts.items()
    ]
    return list(flows.values()), dns_rows


def _ip_in_authorized_subnets(ip_str: str, subnets: List[str]) -> bool:
    if not subnets:
        return True
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for raw in subnets:
        try:
            if ip_obj in ipaddress.ip_network(raw, strict=False):
                return True
        except ValueError:
            continue
    return False


class TSharkService:
    """Explicitly opt-in, metadata-only TShark capture runner."""

    def __init__(self) -> None:
        self.last_error: Optional[str] = None
        self.last_capture_at: Optional[datetime] = None
        self._capture_lock = threading.Lock()

    def available(self) -> bool:
        return shutil.which("tshark") is not None

    def capture_support(self) -> Tuple[bool, str]:
        supported, reason = capture_supported()
        if not self.available():
            if supported:
                return supported, reason
            return False, "tshark is not installed."
        return supported, reason

    def capture_once(
        self,
        db: Session,
        duration_seconds: int = 5,
        authorized_subnets: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        with self._capture_lock:
            return self._capture_once(db, duration_seconds, authorized_subnets)

    def _capture_once(
        self,
        db: Session,
        duration_seconds: int,
        authorized_subnets: Optional[List[str]],
    ) -> Dict[str, Any]:
        import json

        scope = get_or_create_scope(db)
        if not scope.traffic_enabled:
            return {"status": "disabled", "flows_recorded": 0, "dns_recorded": 0}
        if not scope.interface_name:
            return {"status": "unconfigured_interface", "flows_recorded": 0, "dns_recorded": 0}
        try:
            authorized_subnets = validate_private_lan_subnets(
                json.loads(scope.authorized_subnets_json or "[]"),
                authorized_subnets or [],
                detect_network_context().get("subnets", []),
            )
            network_filter = " or ".join(
                f"net {subnet}" for subnet in authorized_subnets
            )
            user_filter = scope.capture_filter.strip()
            capture_filter = f"({network_filter})"
            if user_filter:
                capture_filter = f"{capture_filter} and ({user_filter})"
            output = capture_metadata(
                scope.interface_name,
                max(2, min(20, duration_seconds)),
                capture_filter,
            )
        except AuthorizationCancelled as exc:
            self.last_error = str(exc)
            return {
                "status": "authorization_cancelled",
                "error": self.last_error,
                "flows_recorded": 0,
                "dns_recorded": 0,
            }
        except (HTTPException, PrivilegedOperationError, ValueError) as exc:
            self.last_error = str(getattr(exc, "detail", exc))
            return {
                "status": "error",
                "error": self.last_error,
                "flows_recorded": 0,
                "dns_recorded": 0,
            }

        self.last_error = None
        self.last_capture_at = datetime.now(timezone.utc)
        flows, dns_rows = parse_tshark_fields_output(output, scope.interface_name)
        ip_device_map = {
            d.ipv4: d.id for d in db.query(Device.id, Device.ipv4).filter(Device.ipv4.isnot(None)).all()
        }

        now = datetime.now(timezone.utc)
        flow_count = 0
        for f in flows:
            if authorized_subnets and not (
                _ip_in_authorized_subnets(f["src_ip"], authorized_subnets)
                or _ip_in_authorized_subnets(f["dst_ip"], authorized_subnets)
            ):
                continue
            db.add(
                TrafficFlow(
                    timestamp=now,
                    src_ip=f["src_ip"],
                    dst_ip=f["dst_ip"],
                    src_device_id=ip_device_map.get(f["src_ip"]),
                    dst_device_id=ip_device_map.get(f["dst_ip"]),
                    protocol=f["protocol"],
                    src_port=f["src_port"],
                    dst_port=f["dst_port"],
                    bytes_count=f["bytes_count"],
                    packets_count=f["packets_count"],
                    interface_name=f["interface_name"],
                    source="tshark_metadata",
                )
            )
            flow_count += 1

        dns_count = 0
        for d in dns_rows:
            if authorized_subnets and not _ip_in_authorized_subnets(d["src_ip"], authorized_subnets):
                continue
            db.add(
                DnsStat(
                    timestamp=now,
                    device_id=ip_device_map.get(d["src_ip"]),
                    src_ip=d["src_ip"],
                    domain=d["domain"],
                    query_type=d["query_type"],
                    query_count=d["query_count"],
                    source="network_inferred",
                    confidence=0.55,
                )
            )
            dns_count += 1

        db.commit()
        self.last_error = None
        self.last_capture_at = now
        return {
            "status": "ok",
            "flows_recorded": flow_count,
            "dns_recorded": dns_count,
        }
