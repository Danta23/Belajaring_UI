"""Thread-safe REST API client for the Netmon_UI desktop interface."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

import httpx


class ApiError(RuntimeError):
    """Raised when the Netmon_UI backend returns an HTTP or network error."""

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class NetmonApiClient:
    """Synchronous HTTP client meant to be invoked from background QThread/QRunnable workers."""

    def __init__(self, base_url: str = "http://127.0.0.1:8745", verify_tls: bool = True) -> None:
        self.base_url = base_url.rstrip("/")
        self.verify_tls = verify_tls
        self.token: Optional[str] = None
        self.username: Optional[str] = None
        self.role: Optional[str] = None
        self.session_persisted = False

    def configure(self, base_url: str, verify_tls: bool = True) -> None:
        self.base_url = base_url.rstrip("/")
        self.verify_tls = verify_tls

    def _headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _request(self, method: str, path: str, **kwargs) -> Any:
        timeout = kwargs.pop("timeout", 20.0)
        url = f"{self.base_url}{path}"
        try:
            with httpx.Client(verify=self.verify_tls, timeout=timeout) as client:
                resp = client.request(method, url, headers=self._headers(), **kwargs)
        except httpx.HTTPError as exc:
            raise ApiError(f"Connection failed: {exc}") from exc

        if resp.status_code >= 400:
            detail = resp.text
            try:
                detail = resp.json().get("detail", detail)
            except Exception:
                pass
            raise ApiError(f"HTTP {resp.status_code}: {detail}", status_code=resp.status_code)

        if resp.headers.get("content-type", "").startswith("application/json"):
            return resp.json()
        return resp.text

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/api/health", timeout=5.0)

    def login(self, username: str, password: str) -> Dict[str, Any]:
        data = self._request(
            "POST",
            "/api/auth/login",
            json={"username": username, "password": password, "client_info": "Netmon_UI Desktop"},
        )
        self.token = data["access_token"]
        self.username = data["username"]
        self.role = data["role"]
        return data

    def start_github_login(self) -> Dict[str, Any]:
        return self._request("POST", "/api/auth/github/start")

    def poll_github_login(self, poll_token: str) -> Dict[str, Any]:
        data = self._request(
            "POST",
            "/api/auth/github/poll",
            json={"poll_token": poll_token},
        )
        if data.get("status") == "complete":
            self.token = data["access_token"]
            self.username = data["username"]
            self.role = data["role"]
        return data

    def get_current_user(self) -> Dict[str, Any]:
        data = self._request("GET", "/api/auth/me", timeout=5.0)
        self.username = data["username"]
        self.role = data["role"]
        return data

    def logout(self) -> None:
        if self.token:
            try:
                self._request("POST", "/api/auth/logout", timeout=3.0)
            except Exception:
                pass
        self.token = None

    def change_password(self, current_password: str, new_password: str) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/api/auth/change-password",
            json={"current_password": current_password, "new_password": new_password},
        )

    def list_api_tokens(self) -> List[Dict[str, Any]]:
        return self._request("GET", "/api/auth/tokens")

    def create_api_token(self, name: str, scope: str = "read_write") -> Dict[str, Any]:
        return self._request("POST", "/api/auth/tokens", json={"name": name, "scope": scope})

    def revoke_api_token(self, token_id: int) -> Dict[str, Any]:
        return self._request("DELETE", f"/api/auth/tokens/{token_id}")

    def create_pairing_token(self, device_label: str = "", ttl_minutes: int = 30) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/api/auth/pairing-tokens",
            json={"device_label": device_label, "ttl_minutes": ttl_minutes},
        )

    def get_overview(self) -> Dict[str, Any]:
        return self._request("GET", "/api/overview")

    def list_devices(self, **params) -> Dict[str, Any]:
        clean = {k: v for k, v in params.items() if v is not None and v != ""}
        qs = f"?{urlencode(clean)}" if clean else ""
        return self._request("GET", f"/api/devices{qs}")

    def create_device(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", "/api/devices", json=payload)

    def get_device_detail(self, device_id: int) -> Dict[str, Any]:
        return self._request("GET", f"/api/devices/{device_id}")

    def update_device(self, device_id: int, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("PATCH", f"/api/devices/{device_id}", json=payload)

    def delete_device(self, device_id: int) -> Dict[str, Any]:
        return self._request("DELETE", f"/api/devices/{device_id}")

    def get_device_timeline(self, device_id: int) -> Dict[str, Any]:
        return self._request("GET", f"/api/devices/{device_id}/timeline")

    def trigger_discovery(self, subnets: List[str], enable_os_detection: bool = False, methods: Optional[List[str]] = None) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/api/discovery/scan",
            json={
                "subnets": subnets,
                "enable_os_detection": enable_os_detection,
                "methods": methods or ["arp", "icmp", "dns", "mdns", "ssdp", "nmap"],
            },
            timeout=65.0,
        )

    def get_traffic_scope(self) -> Dict[str, Any]:
        return self._request("GET", "/api/traffic/scope")

    def update_traffic_scope(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("PUT", "/api/traffic/scope", json=payload)

    def capture_traffic_once(self, duration_seconds: int = 4) -> Dict[str, Any]:
        return self._request(
            "POST",
            f"/api/traffic/capture-once?duration_seconds={duration_seconds}",
            timeout=25.0,
        )

    def get_live_traffic(self, minutes: int = 60) -> Dict[str, Any]:
        return self._request("GET", f"/api/traffic/live?minutes={minutes}")

    def get_latency(self, device_id: Optional[int] = None) -> Dict[str, Any]:
        qs = f"?device_id={device_id}" if device_id else ""
        return self._request("GET", f"/api/latency{qs}")

    def sample_latency(self) -> Dict[str, Any]:
        return self._request("POST", "/api/latency/sample", timeout=25.0)

    def get_speedtest_history(self) -> Dict[str, Any]:
        return self._request("GET", "/api/speedtest")

    def run_speedtest(self) -> Dict[str, Any]:
        return self._request("POST", "/api/speedtest/run", timeout=100.0)

    def get_topology(self) -> Dict[str, Any]:
        return self._request("GET", "/api/topology")

    def get_application_analytics(self, **params) -> Dict[str, Any]:
        clean = {k: v for k, v in params.items() if v is not None and v != ""}
        qs = f"?{urlencode(clean)}" if clean else ""
        return self._request("GET", f"/api/analytics/applications{qs}")

    def get_website_analytics(self, **params) -> Dict[str, Any]:
        clean = {k: v for k, v in params.items() if v is not None and v != ""}
        qs = f"?{urlencode(clean)}" if clean else ""
        return self._request("GET", f"/api/analytics/websites{qs}")

    def export_dataset(self, dataset: str, fmt: str = "csv", device_id: Optional[int] = None, period: str = "week") -> str:
        params = {"dataset": dataset, "fmt": fmt, "period": period}
        if device_id is not None:
            params["device_id"] = str(device_id)
        return self._request("GET", f"/api/analytics/export?{urlencode(params)}")

    def global_search(self, query: str) -> Dict[str, Any]:
        return self._request("GET", f"/api/search?{urlencode({'q': query})}")

    def get_server_metrics(self) -> Dict[str, Any]:
        return self._request("GET", "/api/server/metrics")

    def collect_server_metrics(self) -> Dict[str, Any]:
        return self._request("POST", "/api/server/metrics/collect")

    def list_events(self, **params) -> Dict[str, Any]:
        clean = {k: v for k, v in params.items() if v is not None and v != ""}
        qs = f"?{urlencode(clean)}" if clean else ""
        return self._request("GET", f"/api/events{qs}")

    def list_audit_logs(self) -> Dict[str, Any]:
        return self._request("GET", "/api/audit-logs")

    def create_backup(self) -> Dict[str, Any]:
        return self._request("POST", "/api/admin/backup")

    def run_retention(self) -> Dict[str, Any]:
        return self._request("POST", "/api/admin/retention/run")

    def purge_telemetry(self, scope: str) -> Dict[str, Any]:
        return self._request("DELETE", f"/api/admin/telemetry?scope={scope}")

    def websocket_url(self) -> str:
        ws_base = self.base_url.replace("https://", "wss://").replace("http://", "ws://")
        return f"{ws_base}/ws/events?token={self.token or ''}"
