"""Localhost domain-only HTTP receiver for authorized browser extensions."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List
from urllib.parse import urlparse


def extract_clean_domain(raw_value: str) -> str:
    """Ensure only the bare domain/hostname is kept; never paths, queries, or creds."""
    val = (raw_value or "").strip().lower()
    if not val:
        return ""
    if "://" in val:
        parsed = urlparse(val)
        host = parsed.hostname or ""
    else:
        host = val.split("/")[0].split("?")[0].split("#")[0].split(":")[0]
    return host[:255]


class BrowserVisitBuffer:
    """Thread-safe queue of domain-only active browsing sessions."""

    def __init__(self, excluded_domains: Optional[List[str]] = None) -> None:
        self._lock = threading.Lock()
        self._items: List[Dict[str, Any]] = []
        self.excluded_domains = {d.lower() for d in (excluded_domains or [])}
        self.enabled: bool = False

    def push(self, payload: Dict[str, Any]) -> bool:
        if not self.enabled:
            return False
        domain = extract_clean_domain(str(payload.get("domain", "")))
        if not domain or domain in self.excluded_domains:
            return False
        with self._lock:
            self._items.append(
                {
                    "domain": domain,
                    "browser": str(payload.get("browser", "unknown"))[:64],
                    "category": str(payload.get("category", "general"))[:64],
                    "start_time": payload["start_time"],
                    "end_time": payload["end_time"],
                    "active_duration_seconds": max(0.0, float(payload.get("active_duration_seconds", 0.0))),
                    "visit_count": max(1, int(payload.get("visit_count", 1))),
                }
            )
        return True

    def drain(self) -> List[Dict[str, Any]]:
        with self._lock:
            out = list(self._items)
            self._items.clear()
            return out


from typing import Optional  # noqa: E402


def start_browser_receiver(
    buffer: BrowserVisitBuffer,
    port: int = 8746,
) -> Optional[HTTPServer]:
    """Bind strictly on loopback 127.0.0.1 to accept opt-in browser extension domain summaries."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, _fmt, *_args) -> None:
            return

        def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.end_headers()

        def do_GET(self) -> None:
            if self.path == "/v1/status":
                self._send_json(200, {"status": "ok", "web_tracking_enabled": buffer.enabled})
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path != "/v1/browser-visit":
                self._send_json(404, {"error": "not found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 65536))
            try:
                payload = json.loads(raw.decode("utf-8"))
                accepted = buffer.push(payload)
                self._send_json(200, {"accepted": accepted})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})

    try:
        server = HTTPServer(("127.0.0.1", port), _Handler)
    except OSError:
        return None
    t = threading.Thread(target=server.serve_forever, name="netmon-browser-rx", daemon=True)
    t.start()
    return server
