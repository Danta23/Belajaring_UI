"""Multi-protocol LAN device discovery and identity correlation engine."""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

import psutil
from sqlalchemy.orm import Session

from backend.discovery.categorizer import categorize_device
from backend.discovery.mac_vendor import MacVendorLookup, is_randomized_mac, normalize_mac
from backend.models.orm import Device, DiscoveryObservation, EventLog


@dataclass
class DiscoveredHost:
    ipv4: Optional[str] = None
    ipv6: Optional[str] = None
    mac_address: Optional[str] = None
    hostname: Optional[str] = None
    vendor: Optional[str] = None
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    os_confidence: float = 0.0
    latency_ms: Optional[float] = None
    open_ports: List[int] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    methods: set[str] = field(default_factory=set)
    network_interface: Optional[str] = None
    connection_type: str = "unknown"
    is_gateway: bool = False
    gateway_ip: Optional[str] = None
    segment: Optional[str] = None
    data_source: str = "network_inferred"


class RouterApiAdapter:
    """Base extension point for optional authorized local router/DHCP APIs."""

    name: str = "unconfigured"
    configured: bool = False

    def fetch_leases(self) -> List[DiscoveredHost]:
        return []


def detect_network_context() -> Dict[str, Any]:
    """Inspect active local interfaces, CIDR subnets, and default gateway."""
    interfaces: List[Dict[str, str]] = []
    subnets: List[str] = []
    primary_ip: Optional[str] = None
    primary_iface: Optional[str] = None

    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    for iface, addr_list in addrs.items():
        if iface.startswith(("lo", "utun", "awdl", "llw", "gif", "stf", "anpi", "bridge")):
            continue
        iface_stat = stats.get(iface)
        if iface_stat and not iface_stat.isup:
            continue
        for addr in addr_list:
            if addr.family == socket.AF_INET and addr.address and not addr.address.startswith("127."):
                netmask = addr.netmask or "255.255.255.0"
                try:
                    network = ipaddress.IPv4Network(f"{addr.address}/{netmask}", strict=False)
                    cidr = str(network)
                    if cidr not in subnets:
                        subnets.append(cidr)
                    interfaces.append(
                        {"interface": iface, "ipv4": addr.address, "netmask": netmask, "cidr": cidr}
                    )
                    if primary_ip is None:
                        primary_ip = addr.address
                        primary_iface = iface
                except ValueError:
                    continue

    gateway_ip = _detect_default_gateway()
    return {
        "interfaces": interfaces,
        "subnets": subnets,
        "primary_ip": primary_ip,
        "primary_interface": primary_iface,
        "gateway_ip": gateway_ip,
    }


def _detect_default_gateway() -> Optional[str]:
    system = platform.system().lower()
    try:
        if system == "darwin":
            out = subprocess.check_output(
                ["route", "-n", "get", "default"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            match = re.search(r"gateway:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out)
            if match:
                return match.group(1)
        elif system == "linux":
            if os.path.exists("/proc/net/route"):
                with open("/proc/net/route", "r", encoding="utf-8") as handle:
                    next(handle, None)
                    for line in handle:
                        cols = line.strip().split()
                        if len(cols) >= 3 and cols[1] == "00000000":
                            gw_hex = cols[2]
                            octets = [str(int(gw_hex[i : i + 2], 16)) for i in (6, 4, 2, 0)]
                            return ".".join(octets)
            out = subprocess.check_output(
                ["ip", "route", "show", "default"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            match = re.search(r"default via ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out)
            if match:
                return match.group(1)
        elif system == "windows":
            out = subprocess.check_output(
                ["route", "print", "0.0.0.0"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            for line in out.splitlines():
                if "0.0.0.0" in line:
                    parts = line.split()
                    if len(parts) >= 3 and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[2]):
                        return parts[2]
    except Exception:
        pass
    return None


def parse_arp_output(raw: str) -> List[Tuple[str, str, Optional[str]]]:
    """Parse macOS/BSD/Windows/Linux ARP command output into (ip, mac, iface)."""
    entries: List[Tuple[str, str, Optional[str]]] = []
    # macOS/BSD style: ? (10.23.0.1) at 02:00:00:00:00:01 on en0 ...
    bsd_re = re.compile(
        r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:.-]+)(?:\s+on\s+(\S+))?"
    )
    # Linux `ip neigh` style: 192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
    ip_neigh_re = re.compile(
        r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-fA-F:.-]+)"
    )
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        m_bsd = bsd_re.search(line)
        if m_bsd:
            ip, mac, iface = m_bsd.group(1), normalize_mac(m_bsd.group(2)), m_bsd.group(3)
            if mac and not _is_multicast_ip(ip):
                entries.append((ip, mac, iface))
            continue
        m_neigh = ip_neigh_re.search(line)
        if m_neigh:
            ip, iface, mac = m_neigh.group(1), m_neigh.group(2), normalize_mac(m_neigh.group(3))
            if mac and not _is_multicast_ip(ip):
                entries.append((ip, mac, iface))
    return entries


def _is_multicast_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_multicast or addr.is_unspecified or ip.endswith(".255")
    except ValueError:
        return True


def discover_arp_cache() -> List[DiscoveredHost]:
    """Read local OS ARP/neighbor cache without raw packet privileges."""
    results: List[DiscoveredHost] = []
    if os.path.exists("/proc/net/arp"):
        try:
            with open("/proc/net/arp", "r", encoding="utf-8") as handle:
                next(handle, None)
                for line in handle:
                    cols = line.split()
                    if len(cols) >= 6:
                        ip, mac, iface = cols[0], normalize_mac(cols[3]), cols[5]
                        if mac and mac != "00:00:00:00:00:00" and not _is_multicast_ip(ip):
                            results.append(
                                DiscoveredHost(
                                    ipv4=ip,
                                    mac_address=mac,
                                    network_interface=iface,
                                    methods={"arp"},
                                )
                            )
            if results:
                return results
        except OSError:
            pass

    for cmd in (["ip", "neigh", "show"], ["arp", "-an"], ["arp", "-a"]):
        exe = shutil.which(cmd[0])
        if not exe:
            continue
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=4)
            parsed = parse_arp_output(out)
            if parsed:
                for ip, mac, iface in parsed:
                    results.append(
                        DiscoveredHost(
                            ipv4=ip,
                            mac_address=mac,
                            network_interface=iface,
                            methods={"arp"},
                        )
                    )
                return results
        except Exception:
            continue
    return results


def parse_nmap_xml(xml_text: str) -> List[DiscoveredHost]:
    """Parse Nmap XML (-oX -) output into structured DiscoveredHost records."""
    hosts: List[DiscoveredHost] = []
    if not xml_text.strip():
        return hosts
    root = ET.fromstring(xml_text)
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is not None and status_el.attrib.get("state") != "up":
            continue
        item = DiscoveredHost(methods={"nmap"})
        for addr_el in host_el.findall("address"):
            atype = addr_el.attrib.get("addrtype", "")
            addr = addr_el.attrib.get("addr", "")
            if atype == "ipv4":
                item.ipv4 = addr
            elif atype == "ipv6":
                item.ipv6 = addr
            elif atype == "mac":
                item.mac_address = normalize_mac(addr)
                if addr_el.attrib.get("vendor"):
                    item.vendor = addr_el.attrib["vendor"]

        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn = hostnames_el.find("hostname")
            if hn is not None:
                item.hostname = hn.attrib.get("name")

        times_el = host_el.find("times")
        if times_el is not None and "srtt" in times_el.attrib:
            try:
                item.latency_ms = round(int(times_el.attrib["srtt"]) / 1000.0, 2)
            except ValueError:
                pass

        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if state_el is not None and state_el.attrib.get("state") == "open":
                    try:
                        item.open_ports.append(int(port_el.attrib.get("portid", "0")))
                    except ValueError:
                        pass
                    svc_el = port_el.find("service")
                    if svc_el is not None and svc_el.attrib.get("name"):
                        item.services.append(svc_el.attrib["name"])

        os_el = host_el.find("os")
        if os_el is not None:
            best = None
            best_acc = -1
            for match in os_el.findall("osmatch"):
                try:
                    acc = int(match.attrib.get("accuracy", "0"))
                except ValueError:
                    acc = 0
                if acc > best_acc:
                    best_acc = acc
                    best = match.attrib.get("name")
            if best:
                item.os_name = best
                item.os_confidence = round(max(0.0, min(1.0, best_acc / 100.0)), 2)

        if item.ipv4 or item.ipv6 or item.mac_address:
            hosts.append(item)
    return hosts


def discover_nmap(subnets: Iterable[str], enable_os_detection: bool = False) -> Tuple[List[DiscoveredHost], Optional[str]]:
    """Run conservative Nmap discovery on explicitly authorized subnets."""
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        return [], "nmap binary not installed"

    valid_nets: List[str] = []
    for raw in subnets:
        try:
            net = ipaddress.ip_network(raw, strict=False)
            # Guard against accidentally scanning huge non-LAN ranges automatically
            if net.num_addresses <= 4096:
                valid_nets.append(str(net))
        except ValueError:
            continue

    if not valid_nets:
        return [], "No valid authorized LAN subnets (<= /20) configured"

    args = [nmap_bin, "-T3", "--max-rtt-timeout", "500ms", "-oX", "-"]
    if enable_os_detection:
        args.extend(["-F", "-O", "--osscan-guess"])
    else:
        args.append("-sn")
    args.extend(valid_nets)

    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=60)
        if proc.returncode != 0 and enable_os_detection:
            # Fallback to unprivileged ping sweep if OS fingerprinting requires root
            fallback = [nmap_bin, "-sn", "-T3", "--max-rtt-timeout", "500ms", "-oX", "-", *valid_nets]
            proc = subprocess.run(fallback, capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            return [], (proc.stderr or "nmap scan failed").strip()
        return parse_nmap_xml(proc.stdout), None
    except subprocess.TimeoutExpired:
        return [], "nmap scan timed out"
    except Exception as exc:
        return [], str(exc)


def discover_ssdp(timeout: float = 1.5) -> List[DiscoveredHost]:
    """Perform a lightweight SSDP M-SEARCH UDP multicast discovery on the LAN."""
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")

    discovered: Dict[str, DiscoveredHost] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(timeout)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.sendto(msg, ("239.255.255.250", 1900))
        while True:
            try:
                data, (ip, _port) = sock.recvfrom(4096)
            except socket.timeout:
                break
            text = data.decode("utf-8", errors="ignore")
            server = ""
            st = ""
            for line in text.splitlines():
                low = line.lower()
                if low.startswith("server:"):
                    server = line.split(":", 1)[1].strip()
                elif low.startswith("st:"):
                    st = line.split(":", 1)[1].strip()
            entry = discovered.setdefault(ip, DiscoveredHost(ipv4=ip, methods={"ssdp"}))
            entry.methods.add("ssdp")
            for token in (server, st):
                if token and token not in entry.services:
                    entry.services.append(token[:120])
    except OSError:
        pass
    finally:
        sock.close()
    return list(discovered.values())


def discover_mdns(timeout: float = 1.5) -> List[DiscoveredHost]:
    """Query mDNS services via Avahi/dns-sd when available."""
    discovered: Dict[str, DiscoveredHost] = {}
    avahi = shutil.which("avahi-browse")
    if avahi:
        try:
            proc = subprocess.run(
                [avahi, "-atrp", "--resolve"],
                capture_output=True,
                text=True,
                timeout=max(2.0, timeout + 1.0),
            )
            for line in proc.stdout.splitlines():
                if not line.startswith("="):
                    continue
                parts = line.split(";")
                if len(parts) >= 8:
                    service_type, host_fqdn, addr = parts[4], parts[6], parts[7]
                    if re.match(r"^\d+\.\d+\.\d+\.\d+$", addr):
                        entry = discovered.setdefault(addr, DiscoveredHost(ipv4=addr, methods={"mdns"}))
                        entry.methods.add("mdns")
                        if host_fqdn and not entry.hostname:
                            entry.hostname = host_fqdn.rstrip(".")
                        if service_type and service_type not in entry.services:
                            entry.services.append(service_type)
        except Exception:
            pass
    return list(discovered.values())


def resolve_reverse_dns(ips: Iterable[str]) -> Dict[str, str]:
    """Resolve hostnames concurrently for discovered LAN IPs."""
    unique_ips = [ip for ip in set(ips) if ip]
    results: Dict[str, str] = {}
    if not unique_ips:
        return results

    def _lookup(ip: str) -> Tuple[str, Optional[str]]:
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return ip, host
        except Exception:
            return ip, None

    with ThreadPoolExecutor(max_workers=min(16, max(1, len(unique_ips)))) as pool:
        for ip, host in pool.map(_lookup, unique_ips):
            if host:
                results[ip] = host
    return results


class DiscoveryEngine:
    """Coordinates discovery probes, correlates devices, and persists observations."""

    def __init__(
        self,
        mac_lookup: Optional[MacVendorLookup] = None,
        router_adapter: Optional[RouterApiAdapter] = None,
    ) -> None:
        self.mac_lookup = mac_lookup or MacVendorLookup()
        self.router_adapter = router_adapter or RouterApiAdapter()

    def merge_observations(
        self,
        batches: Iterable[List[DiscoveredHost]],
        gateway_ip: Optional[str],
        default_segment: Optional[str],
        local_ip: Optional[str] = None,
    ) -> List[DiscoveredHost]:
        """Merge multi-method discovery results keyed by IP/MAC."""
        merged: Dict[str, DiscoveredHost] = {}

        def _find_key(obs: DiscoveredHost) -> str:
            if obs.ipv4:
                return f"ip:{obs.ipv4}"
            if obs.mac_address:
                return f"mac:{obs.mac_address}"
            return f"host:{obs.hostname or 'unknown'}"

        for batch in batches:
            for obs in batch:
                key = _find_key(obs)
                cur = merged.get(key)
                if cur is None:
                    merged[key] = obs
                else:
                    cur.ipv4 = cur.ipv4 or obs.ipv4
                    cur.ipv6 = cur.ipv6 or obs.ipv6
                    cur.mac_address = cur.mac_address or obs.mac_address
                    cur.hostname = cur.hostname or obs.hostname
                    cur.vendor = cur.vendor or obs.vendor
                    if obs.os_confidence > cur.os_confidence and obs.os_name:
                        cur.os_name = obs.os_name
                        cur.os_version = obs.os_version or cur.os_version
                        cur.os_confidence = obs.os_confidence
                    if cur.latency_ms is None and obs.latency_ms is not None:
                        cur.latency_ms = obs.latency_ms
                    cur.network_interface = cur.network_interface or obs.network_interface
                    cur.methods.update(obs.methods)
                    for port in obs.open_ports:
                        if port not in cur.open_ports:
                            cur.open_ports.append(port)
                    for svc in obs.services:
                        if svc not in cur.services:
                            cur.services.append(svc)

        for obs in merged.values():
            if obs.mac_address and not obs.vendor:
                obs.vendor = self.mac_lookup.lookup(obs.mac_address)
            obs.gateway_ip = obs.gateway_ip or gateway_ip
            obs.segment = obs.segment or default_segment
            if gateway_ip and obs.ipv4 == gateway_ip:
                obs.is_gateway = True
            if local_ip and obs.ipv4 == local_ip and not obs.hostname:
                obs.hostname = socket.gethostname()
        return list(merged.values())

    def run_scan(
        self,
        db: Session,
        authorized_subnets: List[str],
        methods: Optional[List[str]] = None,
        enable_os_detection: bool = False,
        offline_grace_seconds: int = 360,
    ) -> Dict[str, Any]:
        """Execute enabled discovery probes and reconcile results into DB."""
        ctx = detect_network_context()
        target_subnets = authorized_subnets or ctx["subnets"]
        active_methods = set(methods or ["arp", "icmp", "dns", "mdns", "ssdp", "nmap"])
        gateway_ip = ctx.get("gateway_ip")
        default_segment = target_subnets[0] if target_subnets else None

        batches: List[List[DiscoveredHost]] = []
        diagnostics: Dict[str, str] = {}

        if "arp" in active_methods:
            batches.append(discover_arp_cache())
        if "nmap" in active_methods or "icmp" in active_methods:
            nmap_hosts, nmap_err = discover_nmap(target_subnets, enable_os_detection=enable_os_detection)
            batches.append(nmap_hosts)
            if nmap_err:
                diagnostics["nmap"] = nmap_err
        if "ssdp" in active_methods:
            batches.append(discover_ssdp())
        if "mdns" in active_methods:
            batches.append(discover_mdns())
        if self.router_adapter.configured:
            router_hosts = self.router_adapter.fetch_leases()
            for rh in router_hosts:
                rh.data_source = "router_reported"
                rh.methods.add("router_api")
            batches.append(router_hosts)

        # Include local monitoring host interface record accurately
        if ctx.get("primary_ip"):
            local_mac = self._get_local_interface_mac(ctx.get("primary_interface"))
            batches.append(
                [
                    DiscoveredHost(
                        ipv4=ctx["primary_ip"],
                        mac_address=local_mac,
                        hostname=socket.gethostname(),
                        os_name=platform.system(),
                        os_version=platform.release(),
                        os_confidence=0.95,
                        network_interface=ctx.get("primary_interface"),
                        methods={"local_interface"},
                    )
                ]
            )

        merged = self.merge_observations(
            batches,
            gateway_ip=gateway_ip,
            default_segment=default_segment,
            local_ip=ctx.get("primary_ip"),
        )

        if "dns" in active_methods:
            dns_map = resolve_reverse_dns(h.ipv4 for h in merged if h.ipv4 and not h.hostname)
            for host in merged:
                if host.ipv4 and not host.hostname and host.ipv4 in dns_map:
                    host.hostname = dns_map[host.ipv4]
                    host.methods.add("dns")

        now = datetime.now(timezone.utc)
        created_count = 0
        updated_count = 0
        events: List[Dict[str, Any]] = []

        for obs in merged:
            device, was_created, evt = self._reconcile_device(db, obs, now)
            if was_created:
                created_count += 1
            else:
                updated_count += 1
            if evt:
                events.append(evt)
            self._record_observation(db, device, obs, now)

        # Mark stale devices offline
        cutoff = now - timedelta(seconds=offline_grace_seconds)
        online_devices = db.query(Device).filter(Device.status == "online").all()
        for dev in online_devices:
            last_seen = dev.last_seen
            if last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=timezone.utc)
            if last_seen < cutoff:
                dev.status = "offline"
                ev = EventLog(
                    event_type="device_disconnected",
                    severity="info",
                    device_id=dev.id,
                    title=f"Device offline: {dev.custom_name or dev.name}",
                    message=f"{dev.ipv4 or dev.mac_address or dev.logical_key} stopped responding to discovery.",
                )
                db.add(ev)
                events.append({"event_type": "device_disconnected", "device_id": dev.id, "title": ev.title})

        db.commit()
        return {
            "discovered_total": len(merged),
            "created": created_count,
            "updated": updated_count,
            "subnets": target_subnets,
            "gateway_ip": gateway_ip,
            "diagnostics": diagnostics,
            "events": events,
        }

    def _get_local_interface_mac(self, iface: Optional[str]) -> Optional[str]:
        if not iface:
            return None
        for addr in psutil.net_if_addrs().get(iface, []):
            if hasattr(psutil, "AF_LINK") and addr.family == psutil.AF_LINK:
                return normalize_mac(addr.address)
        return None

    def _reconcile_device(
        self,
        db: Session,
        obs: DiscoveredHost,
        now: datetime,
    ) -> Tuple[Device, bool, Optional[Dict[str, Any]]]:
        norm_mac = normalize_mac(obs.mac_address)
        randomized = is_randomized_mac(norm_mac)
        device: Optional[Device] = None
        event_info: Optional[Dict[str, Any]] = None

        # Prefer the explicitly paired network-only record over a duplicate discovery row.
        if obs.ipv4:
            device = (
                db.query(Device)
                .filter(
                    Device.ipv4 == obs.ipv4,
                    Device.pairing_mode == "network_only",
                    Device.browser_token_hash.isnot(None),
                    Device.agent_revoked_at.is_(None),
                )
                .first()
            )

        # 1. Exact MAC match
        if device is None and norm_mac:
            device = db.query(Device).filter(Device.mac_address == norm_mac).first()

        # 2. Match against previous MAC history (supports MAC randomization continuity)
        if device is None and norm_mac:
            candidates = db.query(Device).filter(Device.previous_macs_json.contains(norm_mac)).all()
            if candidates:
                device = candidates[0]

        # 3. Correlate randomized MAC by verified hostname + segment or recent IPv4
        if device is None and obs.hostname:
            device = (
                db.query(Device)
                .filter(Device.hostname == obs.hostname, Device.segment == obs.segment)
                .first()
            )
        if device is None and obs.ipv4:
            device = db.query(Device).filter(Device.ipv4 == obs.ipv4).first()

        category, cat_conf, _reason = categorize_device(
            hostname=obs.hostname,
            vendor=obs.vendor,
            os_name=obs.os_name,
            services=obs.services,
            open_ports=obs.open_ports,
            is_gateway=obs.is_gateway,
        )
        method_str = ",".join(sorted(obs.methods)) if obs.methods else "network"
        overall_conf = round(max(cat_conf, obs.os_confidence or 0.45), 2)
        friendly_name = (
            obs.hostname
            or (f"{obs.vendor} Device" if obs.vendor and "Randomized" not in obs.vendor else None)
            or (f"Gateway ({obs.ipv4})" if obs.is_gateway and obs.ipv4 else None)
            or obs.ipv4
            or norm_mac
            or "Unknown Device"
        )

        if device is None:
            logical_key = f"mac:{norm_mac}" if (norm_mac and not randomized) else f"ip:{obs.ipv4 or norm_mac}"
            # Ensure logical_key uniqueness
            if db.query(Device).filter(Device.logical_key == logical_key).first():
                logical_key = f"{logical_key}:{int(now.timestamp())}"
            device = Device(
                logical_key=logical_key,
                name=friendly_name[:128],
                hostname=obs.hostname,
                ipv4=obs.ipv4,
                ipv6=obs.ipv6,
                mac_address=norm_mac,
                mac_randomized=randomized,
                manufacturer=obs.vendor,
                category=category,
                os_name=obs.os_name,
                os_version=obs.os_version,
                os_confidence=obs.os_confidence,
                network_interface=obs.network_interface,
                connection_type=obs.connection_type,
                gateway_ip=obs.gateway_ip,
                segment=obs.segment,
                first_seen=now,
                last_seen=now,
                status="online",
                latency_ms=obs.latency_ms,
                discovery_method=method_str,
                identification_confidence=overall_conf,
                data_source=obs.data_source,
                is_gateway=obs.is_gateway,
                is_new=True,
            )
            db.add(device)
            db.flush()
            ev = EventLog(
                event_type="device_discovered",
                severity="info",
                device_id=device.id,
                title=f"Discovered {device.name}",
                message=f"IP {obs.ipv4 or 'N/A'}, MAC {norm_mac or 'N/A'} via {method_str}",
            )
            db.add(ev)
            return device, True, {"event_type": "device_discovered", "device_id": device.id, "title": ev.title}

        # Existing device update
        was_offline = device.status == "offline"
        old_mac = device.mac_address
        if norm_mac and norm_mac != old_mac:
            if old_mac:
                prev_macs = json.loads(device.previous_macs_json or "[]")
                if old_mac not in prev_macs:
                    prev_macs.append(old_mac)
                device.previous_macs_json = json.dumps(prev_macs[-20:])
            device.mac_address = norm_mac
            device.mac_randomized = randomized
            if old_mac:
                ev = EventLog(
                    event_type="device_identity_changed",
                    severity="info",
                    device_id=device.id,
                    title=f"MAC updated for {device.custom_name or device.name}",
                    message=(
                        "Observed locally administered / randomized MAC address change; "
                        "correlated cleanly without flagging as unauthorized."
                        if randomized
                        else f"MAC address updated to {norm_mac}."
                    ),
                )
                db.add(ev)
                event_info = {"event_type": "device_identity_changed", "device_id": device.id, "title": ev.title}

        device.ipv4 = obs.ipv4 or device.ipv4
        device.ipv6 = obs.ipv6 or device.ipv6
        device.hostname = obs.hostname or device.hostname
        if not device.custom_name and obs.hostname:
            device.name = obs.hostname[:128]
        device.manufacturer = obs.vendor or device.manufacturer
        if not device.custom_category and category != "other":
            device.category = category
        if not device.agent_paired and obs.os_name and obs.os_confidence >= device.os_confidence:
            device.os_name = obs.os_name
            device.os_version = obs.os_version or device.os_version
            device.os_confidence = obs.os_confidence
        device.network_interface = obs.network_interface or device.network_interface
        device.gateway_ip = obs.gateway_ip or device.gateway_ip
        device.segment = obs.segment or device.segment
        device.is_gateway = device.is_gateway or obs.is_gateway
        device.latency_ms = obs.latency_ms if obs.latency_ms is not None else device.latency_ms
        device.discovery_method = method_str
        device.identification_confidence = max(device.identification_confidence, overall_conf)
        device.last_seen = now
        device.status = "online"

        if was_offline:
            ev = EventLog(
                event_type="device_reconnected",
                severity="info",
                device_id=device.id,
                title=f"Device reconnected: {device.custom_name or device.name}",
                message=f"Online at {device.ipv4 or device.mac_address}.",
            )
            db.add(ev)
            event_info = {"event_type": "device_reconnected", "device_id": device.id, "title": ev.title}

        return device, False, event_info

    def _record_observation(
        self,
        db: Session,
        device: Device,
        obs: DiscoveredHost,
        now: datetime,
    ) -> None:
        record = DiscoveryObservation(
            device_id=device.id,
            method=",".join(sorted(obs.methods)) if obs.methods else "network",
            observed_ip=obs.ipv4,
            observed_mac=obs.mac_address,
            hostname=obs.hostname,
            os_guess=obs.os_name,
            open_ports_json=json.dumps(obs.open_ports),
            services_json=json.dumps(obs.services),
            confidence=obs.os_confidence or 0.5,
            raw_summary_json=json.dumps({"vendor": obs.vendor, "gateway": obs.gateway_ip}),
            observed_at=now,
        )
        db.add(record)
