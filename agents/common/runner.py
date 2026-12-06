"""Common Netmon_UI authorized endpoint agent runner and state persistence."""

from __future__ import annotations

import argparse
import json
import os
import socket
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

import httpx
import psutil

from agents.common.browser_receiver import BrowserVisitBuffer, start_browser_receiver
from agents.common.foreground import ForegroundSessionTracker
from agents.common.hardware import collect_hardware_inventory, detect_os_details


def default_agent_state_path() -> Path:
    override = os.getenv("NETMON_AGENT_STATE")
    if override:
        return Path(override).expanduser().resolve()
    if os.name == "nt":
        base = Path(os.getenv("APPDATA", Path.home() / "AppData" / "Roaming"))
    elif os.uname().sysname.lower() == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.getenv("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "Netmon_Agent" / "state.json"


@dataclass
class AgentState:
    server_url: str = "http://127.0.0.1:8745"
    agent_id: str = ""
    agent_token: str = ""
    device_id: int = 0
    paused: bool = False
    verify_tls: bool = True
    consent_app_tracking: bool = False
    consent_web_tracking: bool = False
    consent_software_inventory: bool = False

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "AgentState":
        target = path or default_agent_state_path()
        if not target.exists():
            return cls(agent_id=f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}")
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
            known = {f for f in cls.__dataclass_fields__}
            return cls(**{k: v for k, v in raw.items() if k in known})
        except Exception:
            return cls(agent_id=f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}")

    def save(self, path: Optional[Path] = None) -> Path:
        target = path or default_agent_state_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return target


def _primary_ip_and_mac() -> Tuple[Optional[str], Optional[str]]:
    ip = None
    mac = None
    for iface, addrs in psutil.net_if_addrs().items():
        if iface.startswith(("lo", "utun", "awdl")):
            continue
        cur_ip = None
        cur_mac = None
        for a in addrs:
            if a.family == socket.AF_INET and not a.address.startswith("127."):
                cur_ip = a.address
            elif hasattr(psutil, "AF_LINK") and a.family == psutil.AF_LINK:
                cur_mac = a.address
        if cur_ip:
            return cur_ip, cur_mac
        ip = ip or cur_ip
        mac = mac or cur_mac
    return ip, mac


class NetmonAgentRunner:
    """Executes pairing, periodic hardware/metrics sync, and opt-in foreground tracking."""

    def __init__(
        self,
        *,
        os_label: str,
        category: str,
        foreground_fn: Callable[[], Optional[Tuple[str, str]]],
        idle_fn: Optional[Callable[[], float]] = None,
        limitation_note: str = "",
        state_path: Optional[Path] = None,
    ) -> None:
        self.os_label = os_label
        self.category = category
        self.state_path = state_path
        self.state = AgentState.load(state_path)
        self.limitation_note = limitation_note
        self.tracker = ForegroundSessionTracker(foreground_fn=foreground_fn, idle_fn=idle_fn)
        self.browser_buffer = BrowserVisitBuffer()
        self._last_net = self._safe_net()
        self._last_net_ts = time.monotonic()

    @staticmethod
    def _safe_net():
        try:
            return psutil.net_io_counters()
        except Exception:
            return None

    def pair(
        self,
        server_url: str,
        pairing_token: str,
        *,
        consent_app: bool = False,
        consent_web: bool = False,
        consent_sw: bool = False,
        verify_tls: bool = True,
    ) -> AgentState:
        ip, mac = _primary_ip_and_mac()
        os_name, os_version = detect_os_details(self.os_label)
        if not self.state.agent_id:
            self.state.agent_id = f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
        payload = {
            "pairing_token": pairing_token,
            "agent_id": self.state.agent_id,
            "hostname": socket.gethostname(),
            "mac_address": mac,
            "ipv4": ip,
            "os_name": os_name,
            "os_version": os_version,
            "category": self.category,
            "agent_version": "1.0.0",
            "consent_app_tracking": consent_app,
            "consent_web_tracking": consent_web,
            "consent_software_inventory": consent_sw,
        }
        with httpx.Client(verify=verify_tls, timeout=15.0) as client:
            resp = client.post(f"{server_url.rstrip('/')}/api/agents/pair", json=payload)
            resp.raise_for_status()
            data = resp.json()

        self.state.server_url = server_url.rstrip("/")
        self.state.agent_token = data["agent_token"]
        self.state.device_id = int(data["device_id"])
        self.state.verify_tls = verify_tls
        self.state.consent_app_tracking = bool(data.get("monitoring_app_enabled"))
        self.state.consent_web_tracking = bool(data.get("monitoring_web_enabled"))
        self.state.consent_software_inventory = bool(data.get("software_inventory_enabled"))
        self.state.save(self.state_path)
        return self.state

    def sync_once(self, include_hardware: bool = True) -> Dict[str, Any]:
        if not self.state.agent_token:
            raise RuntimeError("Agent is not paired. Run with --pair <TOKEN> --server <URL> first.")

        headers = {"Authorization": f"Bearer {self.state.agent_token}"}
        base = self.state.server_url.rstrip("/")

        with httpx.Client(verify=self.state.verify_tls, timeout=15.0) as client:
            cfg_resp = client.get(f"{base}/api/agents/{self.state.agent_id}/config", headers=headers)
            if cfg_resp.status_code == 200:
                cfg = cfg_resp.json()
                self.state.consent_app_tracking = bool(cfg.get("monitoring_app_enabled"))
                self.state.consent_web_tracking = bool(cfg.get("monitoring_web_enabled"))
                self.state.consent_software_inventory = bool(cfg.get("software_inventory_enabled"))
                if cfg.get("agent_paused"):
                    self.state.paused = True
                self.browser_buffer.enabled = self.state.consent_web_tracking and not self.state.paused

            self.tracker.poll(paused=self.state.paused or not self.state.consent_app_tracking)
            app_sessions = (
                self.tracker.flush()
                if (not self.state.paused and self.state.consent_app_tracking)
                else []
            )
            web_visits = (
                self.browser_buffer.drain()
                if (not self.state.paused and self.state.consent_web_tracking)
                else []
            )

            now_m = time.monotonic()
            elapsed = max(0.25, now_m - self._last_net_ts)
            cur_net = self._safe_net()
            if cur_net and self._last_net:
                rx_bps = max(0.0, (cur_net.bytes_recv - self._last_net.bytes_recv) / elapsed)
                tx_bps = max(0.0, (cur_net.bytes_sent - self._last_net.bytes_sent) / elapsed)
                self._last_net = cur_net
            else:
                rx_bps = tx_bps = 0.0
            self._last_net_ts = now_m

            ip, mac = _primary_ip_and_mac()
            os_name, os_version = detect_os_details(self.os_label)
            vm = psutil.virtual_memory()
            disk = psutil.disk_usage("/")
            try:
                conns = len(psutil.net_connections(kind="inet"))
            except Exception:
                conns = None

            payload: Dict[str, Any] = {
                "hostname": socket.gethostname(),
                "ipv4": ip,
                "mac_address": mac,
                "os_name": os_name,
                "os_version": os_version,
                "agent_version": "1.0.0",
                "agent_paused": self.state.paused,
                "cpu_percent": round(psutil.cpu_percent(interval=None), 1),
                "ram_percent": round(vm.percent, 1),
                "disk_percent": round(disk.percent, 1),
                "rx_bytes_per_sec": round(rx_bps, 1),
                "tx_bytes_per_sec": round(tx_bps, 1),
                "active_connections": conns,
                "hardware": collect_hardware_inventory(
                    include_software=self.state.consent_software_inventory and not self.state.paused
                )
                if include_hardware
                else None,
                "app_sessions": app_sessions,
                "website_visits": web_visits,
            }
            resp = client.post(
                f"{base}/api/agents/{self.state.agent_id}/telemetry",
                headers=headers,
                json=payload,
            )
            resp.raise_for_status()
            return resp.json()

    def run_cli(self, argv: Optional[list[str]] = None) -> int:
        parser = argparse.ArgumentParser(description=f"Netmon_UI Authorized Endpoint Agent ({self.os_label})")
        parser.add_argument("--server", help="Netmon_UI backend URL")
        parser.add_argument("--pair", help="One-time pairing token from Netmon_UI dashboard")
        parser.add_argument("--consent-apps", action="store_true", help="Opt in to foreground application tracking")
        parser.add_argument("--consent-web", action="store_true", help="Opt in to domain-only browser tracking")
        parser.add_argument("--consent-software", action="store_true", help="Opt in to installed software inventory")
        parser.add_argument("--insecure", action="store_true", help="Skip TLS verification for self-signed LAN cert")
        parser.add_argument("--pause", action="store_true", help="Pause activity tracking")
        parser.add_argument("--resume", action="store_true", help="Resume activity tracking")
        parser.add_argument("--status", action="store_true", help="Show transparent agent consent & sync state")
        parser.add_argument("--uninstall", action="store_true", help="Remove local agent credentials cleanly")
        parser.add_argument("--once", action="store_true", help="Perform one sync cycle and exit")
        parser.add_argument("--interval", type=int, default=30, help="Sync interval seconds (default: 30)")
        args = parser.parse_args(argv)

        if args.uninstall:
            p = default_agent_state_path()
            if p.exists():
                p.unlink()
            print("Netmon_UI agent local pairing state removed.")
            return 0

        if args.pause:
            self.state.paused = True
            self.state.save(self.state_path)
            print("[PAUSED] Activity monitoring paused by operator.")
            return 0

        if args.resume:
            self.state.paused = False
            self.state.save(self.state_path)
            print("[ACTIVE] Activity monitoring resumed.")
            return 0

        if args.pair:
            srv = args.server or self.state.server_url
            self.pair(
                srv,
                args.pair,
                consent_app=args.consent_apps,
                consent_web=args.consent_web,
                consent_sw=args.consent_software,
                verify_tls=not args.insecure,
            )
            print(f"Paired device #{self.state.device_id} ({self.state.agent_id}) with {self.state.server_url}")
            if not args.once:
                return 0

        if args.status:
            status_word = "PAUSED" if self.state.paused else ("ACTIVE" if self.state.agent_token else "UNPAIRED")
            print(f"Netmon_UI Agent [{status_word}] — Device ID: {self.state.device_id}, Server: {self.state.server_url}")
            print(f"  Consent -> Apps: {self.state.consent_app_tracking}, Web (domain-only): {self.state.consent_web_tracking}, Software: {self.state.consent_software_inventory}")
            if self.limitation_note:
                print(f"  Platform Note: {self.limitation_note}")
            return 0

        if not self.state.agent_token:
            print("Agent not paired. Pair transparently with --server <URL> --pair <TOKEN>.")
            return 1

        browser_srv = start_browser_receiver(self.browser_buffer)
        print(f"Netmon_UI Agent running ({'PAUSED' if self.state.paused else 'ACTIVE'}) -> {self.state.server_url}")
        if self.limitation_note:
            print(f"Platform notice: {self.limitation_note}")

        try:
            cycle = 0
            while True:
                self.tracker.poll(paused=self.state.paused or not self.state.consent_app_tracking)
                if cycle % max(1, args.interval // 5) == 0:
                    try:
                        res = self.sync_once(include_hardware=(cycle % 10 == 0))
                        print(f"[SYNC] device={res['device_id']} apps={res['apps_stored']} web={res['websites_stored']}")
                    except Exception as exc:
                        print(f"[WARN] Sync retry pending: {exc}")
                if args.once:
                    break
                cycle += 1
                time.sleep(5)
        except KeyboardInterrupt:
            print("Netmon_UI Agent stopped.")
        finally:
            if browser_srv:
                browser_srv.shutdown()
        return 0
