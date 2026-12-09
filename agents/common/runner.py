"""Common Netmon_UI authorized endpoint agent runner and state persistence."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import socket
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import urlsplit

import httpx
import psutil

from agents.common.browser_receiver import BrowserVisitBuffer, start_browser_receiver
from agents.common.foreground import ForegroundSessionTracker
from agents.common.hardware import collect_hardware_inventory, detect_os_details
from backend.security.pairing_crypto import (
    generate_agent_keypair,
    sign_agent_request,
    verify_server_payload,
)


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
    agent_private_key: str = ""
    agent_public_key: str = ""
    server_public_key: str = ""
    device_id: int = 0
    pending_pair_request_id: int = 0
    pending_pair_poll_token: str = ""
    pending_pair_expires_at: str = ""
    paused: bool = False
    server_paused: bool = False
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
            if not isinstance(raw, dict):
                raise ValueError("Agent state must be a JSON object.")
            known = {f for f in cls.__dataclass_fields__}
            state = cls(**{k: v for k, v in raw.items() if k in known})
            if "agent_token" in raw:
                state.save(target)
            return state
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"Could not safely read the Netmon agent state at {target}: {exc}"
            ) from exc

    def save(self, path: Optional[Path] = None) -> Path:
        target = path or default_agent_state_path()
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temporary = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as state_file:
                json.dump(asdict(self), state_file, indent=2)
                state_file.flush()
                os.fsync(state_file.fileno())
            os.replace(temporary, target)
            if os.name != "nt":
                os.chmod(target, 0o600)
        except OSError:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
            raise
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
        expected_server_fingerprint: str,
        *,
        expected_server_public_key: str = "",
        consent_app: bool = False,
        consent_web: bool = False,
        consent_sw: bool = False,
        verify_tls: bool = True,
    ) -> AgentState:
        if not isinstance(server_url, str) or not isinstance(pairing_token, str):
            raise ValueError("A server URL and one-time pairing code are required.")
        if not isinstance(expected_server_fingerprint, str):
            raise ValueError("The server fingerprint shown in the pairing portal is required.")
        if not isinstance(expected_server_public_key, str):
            raise ValueError("Invalid server public key.")
        server_url = server_url.strip()
        parsed_url = urlsplit(server_url)
        if (
            parsed_url.scheme not in {"http", "https"}
            or not parsed_url.hostname
            or parsed_url.username
            or parsed_url.password
            or parsed_url.query
            or parsed_url.fragment
        ):
            raise ValueError("Enter a valid server URL without credentials, query, or fragment.")
        server_url = server_url.rstrip("/")
        if not (16 <= len(pairing_token) <= 128) or not pairing_token.startswith("nmp_"):
            raise ValueError("Pairing code is incomplete.")
        expected_fingerprint = expected_server_fingerprint.strip().lower().replace("-", ":")
        if not expected_fingerprint:
            raise ValueError("The server fingerprint shown in the pairing portal is required.")

        ip, mac = _primary_ip_and_mac()
        os_name, os_version = detect_os_details(self.os_label)
        if not self.state.agent_id:
            self.state.agent_id = f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
        if not self.state.agent_private_key or not self.state.agent_public_key:
            self.state.agent_private_key, self.state.agent_public_key = generate_agent_keypair()
        self.state.server_url = server_url
        self.state.server_public_key = ""
        self.state.save(self.state_path)

        with httpx.Client(verify=verify_tls, timeout=15.0) as client:
            key_response = client.get(f"{server_url}/api/pairing/public-key")
            key_response.raise_for_status()
            server_key_data = key_response.json()
            if not isinstance(server_key_data, dict):
                raise ValueError("The server returned an invalid identity response.")
            server_key = server_key_data.get("server_public_key", "")
            fingerprint_value = server_key_data.get("fingerprint", "")
            if not isinstance(server_key, str) or not isinstance(fingerprint_value, str):
                raise ValueError("The server returned an invalid identity response.")
            actual_fingerprint = fingerprint_value.lower()
            if not secrets.compare_digest(actual_fingerprint, expected_fingerprint):
                raise ValueError(
                    "Server fingerprint mismatch. Check the portal fingerprint and server address."
                )
            if (
                expected_server_public_key
                and not secrets.compare_digest(server_key, expected_server_public_key)
            ):
                raise ValueError("The QR server public key does not match the Netmon server.")
            self.state.server_public_key = server_key

        payload = {
            "pairing_token": pairing_token,
            "agent_id": self.state.agent_id,
            "agent_public_key": self.state.agent_public_key,
            "server_public_key": self.state.server_public_key,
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
        request_body = json.dumps(
            payload, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        request_path = "/api/pairing/requests"
        timestamp = str(int(time.time()))
        nonce = secrets.token_urlsafe(24)
        signature = sign_agent_request(
            self.state.agent_private_key,
            "POST",
            request_path,
            timestamp,
            nonce,
            request_body,
        )
        headers = {
            "Content-Type": "application/json",
            "X-Netmon-Agent-Timestamp": timestamp,
            "X-Netmon-Agent-Nonce": nonce,
            "X-Netmon-Agent-Signature": signature,
        }
        with httpx.Client(verify=verify_tls, timeout=15.0) as client:
            resp = client.post(
                f"{server_url}{request_path}",
                content=request_body,
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()
        signed = {key: value for key, value in data.items() if key != "signature"}
        if not verify_server_payload(
            self.state.server_public_key, signed, data.get("signature", "")
        ):
            raise ValueError("The server pairing response signature is invalid.")
        if data.get("request_nonce") != nonce:
            raise ValueError("The server response does not match this pairing request.")
        if data.get("server_public_key") != self.state.server_public_key:
            raise ValueError("The server identity changed during pairing.")

        self.state.pending_pair_request_id = int(data["request_id"])
        self.state.pending_pair_poll_token = data["poll_token"]
        self.state.pending_pair_expires_at = data["expires_at"]
        self.state.verify_tls = verify_tls
        self.state.save(self.state_path)
        return self._wait_for_pairing_approval()

    def _wait_for_pairing_approval(self) -> AgentState:
        request_id = self.state.pending_pair_request_id
        poll_token = self.state.pending_pair_poll_token
        if not request_id or not poll_token or not self.state.server_public_key:
            raise RuntimeError("No pending device pairing request is available to resume.")
        expiry = datetime.fromisoformat(self.state.pending_pair_expires_at)
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        print("Pairing request submitted. Approve this device in the Netmon pairing portal.")
        with httpx.Client(verify=self.state.verify_tls, timeout=15.0) as client:
            while datetime.now(timezone.utc) < expiry:
                request_nonce = secrets.token_urlsafe(24)
                response = client.post(
                    f"{self.state.server_url}/api/pairing/requests/{request_id}/poll",
                    json={
                        "poll_token": poll_token,
                        "request_nonce": request_nonce,
                    },
                )
                response.raise_for_status()
                data = response.json()
                signed = {key: value for key, value in data.items() if key != "signature"}
                if not verify_server_payload(
                    self.state.server_public_key, signed, data.get("signature", "")
                ):
                    raise ValueError("The server pairing status signature is invalid.")
                if data.get("request_nonce") != request_nonce:
                    raise ValueError("The server response does not match this pairing poll.")
                pair_status = data.get("status")
                if pair_status == "approved":
                    if data.get("agent_public_key") != self.state.agent_public_key:
                        raise ValueError("The approved device key does not match this agent.")
                    self.state.device_id = int(data["device_id"])
                    self.state.consent_app_tracking = bool(data.get("allow_app_tracking"))
                    self.state.consent_web_tracking = bool(data.get("allow_web_tracking"))
                    self.state.consent_software_inventory = bool(
                        data.get("allow_software_inventory")
                    )
                    self.state.pending_pair_request_id = 0
                    self.state.pending_pair_poll_token = ""
                    self.state.pending_pair_expires_at = ""
                    self.state.save(self.state_path)
                    print(f"Device pairing approved (device #{self.state.device_id}).")
                    return self.state
                if pair_status in {"rejected", "expired"}:
                    self.state.pending_pair_request_id = 0
                    self.state.pending_pair_poll_token = ""
                    self.state.pending_pair_expires_at = ""
                    self.state.save(self.state_path)
                    raise RuntimeError(f"Device pairing request was {pair_status}.")
                time.sleep(2)
        self.state.pending_pair_request_id = 0
        self.state.pending_pair_poll_token = ""
        self.state.pending_pair_expires_at = ""
        self.state.save(self.state_path)
        raise TimeoutError("Pairing approval timed out; generate a new one-time code.")

    def _signed_headers(self, method: str, path: str, body: bytes) -> Dict[str, str]:
        if not self.state.agent_private_key:
            raise RuntimeError("Agent private key is missing. Pair this device again.")
        timestamp = str(int(time.time()))
        nonce = secrets.token_urlsafe(24)
        return {
            "X-Netmon-Agent-Timestamp": timestamp,
            "X-Netmon-Agent-Nonce": nonce,
            "X-Netmon-Agent-Signature": sign_agent_request(
                self.state.agent_private_key,
                method,
                path,
                timestamp,
                nonce,
                body,
            ),
        }

    def _verify_server_response(
        self,
        response: httpx.Response,
        expected_nonce: str,
    ) -> Dict[str, Any]:
        try:
            data = response.json()
        except ValueError as exc:
            raise RuntimeError("The Netmon server returned an invalid response.") from exc
        signed = {key: value for key, value in data.items() if key != "signature"}
        if not verify_server_payload(
            self.state.server_public_key, signed, data.get("signature", "")
        ):
            raise RuntimeError("The Netmon server response signature is invalid.")
        if data.get("request_nonce") != expected_nonce:
            raise RuntimeError("The Netmon server response does not match this request.")
        return data.get("payload", {})

    def sync_once(self, include_hardware: bool = True) -> Dict[str, Any]:
        if not self.state.agent_private_key or not self.state.server_public_key:
            raise RuntimeError("Agent is not paired. Run an interactive --pair flow first.")
        base = self.state.server_url.rstrip("/")

        with httpx.Client(verify=self.state.verify_tls, timeout=15.0) as client:
            config_path = f"/api/agents/{self.state.agent_id}/config"
            config_headers = self._signed_headers("GET", config_path, b"")
            cfg_resp = client.get(
                f"{base}{config_path}",
                headers=config_headers,
            )
            if cfg_resp.status_code == 200:
                cfg = self._verify_server_response(
                    cfg_resp,
                    config_headers["X-Netmon-Agent-Nonce"],
                )
                self.state.consent_app_tracking = bool(cfg.get("monitoring_app_enabled"))
                self.state.consent_web_tracking = bool(cfg.get("monitoring_web_enabled"))
                self.state.consent_software_inventory = bool(cfg.get("software_inventory_enabled"))
                self.state.server_paused = bool(cfg.get("agent_paused"))
                if self.state.server_paused:
                    return {
                        "device_id": self.state.device_id,
                        "agent_paused": True,
                        "apps_stored": 0,
                        "websites_stored": 0,
                    }
                self.browser_buffer.enabled = (
                    self.state.consent_web_tracking and not self.state.paused
                )

            self.tracker.poll(
                paused=self.state.paused or not self.state.consent_app_tracking
            )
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
            active_application = (
                self.tracker.current_snapshot()
                if (
                    not self.state.paused
                    and not self.state.server_paused
                    and self.state.consent_app_tracking
                )
                else None
            )
            active_website = (
                self.browser_buffer.active_snapshot()
                if (
                    not self.state.paused
                    and not self.state.server_paused
                    and self.state.consent_web_tracking
                )
                else None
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
                "agent_paused": self.state.paused or self.state.server_paused,
                "cpu_percent": round(psutil.cpu_percent(interval=None), 1),
                "ram_percent": round(vm.percent, 1),
                "disk_percent": round(disk.percent, 1),
                "rx_bytes_per_sec": round(rx_bps, 1),
                "tx_bytes_per_sec": round(tx_bps, 1),
                "active_connections": conns,
                "hardware": collect_hardware_inventory(
                    include_software=(
                        self.state.consent_software_inventory
                        and not self.state.paused
                        and not self.state.server_paused
                    )
                )
                if include_hardware
                else None,
                "app_sessions": app_sessions,
                "website_visits": web_visits,
                "active_application": active_application,
                "active_websites": [active_website] if active_website else [],
            }
            request_path = f"/api/agents/{self.state.agent_id}/telemetry"
            request_body = json.dumps(
                payload, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            telemetry_headers = self._signed_headers(
                "POST", request_path, request_body
            )
            resp = client.post(
                f"{base}{request_path}",
                headers={
                    **telemetry_headers,
                    "Content-Type": "application/json",
                },
                content=request_body,
            )
            resp.raise_for_status()
            return self._verify_server_response(
                resp,
                telemetry_headers["X-Netmon-Agent-Nonce"],
            )

    def run_cli(self, argv: Optional[list[str]] = None) -> int:
        parser = argparse.ArgumentParser(description=f"Netmon_UI Authorized Endpoint Agent ({self.os_label})")
        parser.add_argument("--server", help="Netmon_UI backend URL")
        pair_modes = parser.add_mutually_exclusive_group()
        pair_modes.add_argument(
            "--pair",
            action="store_true",
            help="Start interactive pairing; the one-time code is entered invisibly",
        )
        pair_modes.add_argument(
            "--pair-qr",
            action="store_true",
            help="Paste a scanned Netmon pairing QR payload into a hidden prompt",
        )
        parser.add_argument(
            "--resume-pairing",
            action="store_true",
            help="Resume waiting for approval of a pending pairing request",
        )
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

        if args.pair or args.pair_qr:
            if not sys.stdin.isatty() or not sys.stderr.isatty():
                raise RuntimeError("Interactive pairing requires a terminal for hidden code entry.")
            server_key = ""
            if args.pair_qr:
                qr_text = getpass.getpass("Paste the scanned pairing QR payload: ").strip()
                try:
                    qr_data = json.loads(qr_text)
                except json.JSONDecodeError as exc:
                    raise ValueError("The scanned pairing QR payload is not valid JSON.") from exc
                if not isinstance(qr_data, dict) or qr_data.get("protocol") != "netmon-pair-v1":
                    raise ValueError("This QR code is not a Netmon pairing invitation.")
                srv = qr_data.get("server_url", "")
                fingerprint = qr_data.get("server_fingerprint", "")
                pairing_token = qr_data.get("pairing_token", "")
                server_key = qr_data.get("server_public_key", "")
                if not all(
                    isinstance(value, str)
                    for value in (srv, fingerprint, pairing_token, server_key)
                ):
                    raise ValueError("The scanned pairing QR payload is incomplete.")
                if args.server and args.server.rstrip("/") != str(srv).rstrip("/"):
                    raise ValueError("--server must match the server address encoded in the QR code.")
            else:
                srv = args.server or self.state.server_url
                fingerprint = input(
                    "Enter the server fingerprint shown in the pairing portal: "
                ).strip()
                pairing_token = getpass.getpass("Paste the one-time pairing code: ").strip()
            print(f"This device: {socket.gethostname()} ({self.os_label})")
            if input("Submit this device for administrator approval? [y/N] ").strip().lower() not in {
                "y",
                "yes",
            }:
                print("Pairing cancelled.")
                return 1
            self.pair(
                srv,
                pairing_token,
                fingerprint,
                expected_server_public_key=server_key,
                consent_app=args.consent_apps,
                consent_web=args.consent_web,
                consent_sw=args.consent_software,
                verify_tls=not args.insecure,
            )
            return 0

        if args.resume_pairing:
            self._wait_for_pairing_approval()
            return 0

        if args.status:
            paired = bool(self.state.agent_private_key and self.state.device_id)
            status_word = "PAUSED" if self.state.paused else ("ACTIVE" if paired else "UNPAIRED")
            print(f"Netmon_UI Agent [{status_word}] — Device ID: {self.state.device_id}, Server: {self.state.server_url}")
            print(f"  Consent -> Apps: {self.state.consent_app_tracking}, Web (domain-only): {self.state.consent_web_tracking}, Software: {self.state.consent_software_inventory}")
            if self.limitation_note:
                print(f"  Platform Note: {self.limitation_note}")
            return 0

        if not self.state.agent_private_key or not self.state.server_public_key:
            print("Agent not paired. Run interactively with --server <URL> --pair.")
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
