"""Monitoring server host telemetry via Glances API + psutil fallback."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx
import psutil
from sqlalchemy.orm import Session

from backend.models.orm import EventLog, ServerMetric


class HostMetricsCollector:
    """Collects server CPU, memory, swap, disk, load, network, and container metrics."""

    def __init__(self, glances_url: str = "http://127.0.0.1:61208/api/4") -> None:
        self.glances_url = glances_url.rstrip("/")
        self._last_net = self._safe_net_io()
        self._last_disk = self._safe_disk_io()
        self._last_ts = time.monotonic()

    @staticmethod
    def _safe_net_io():
        try:
            return psutil.net_io_counters()
        except Exception:
            return None

    @staticmethod
    def _safe_disk_io():
        try:
            return psutil.disk_io_counters()
        except Exception:
            return None

    def tool_availability(self) -> Dict[str, Any]:
        return {
            "glances_cli": shutil.which("glances") is not None,
            "htop": shutil.which("htop") is not None,
            "btop": shutil.which("btop") is not None,
            "glances_api_url": self.glances_url,
        }

    def _try_glances(self) -> Optional[Dict[str, Any]]:
        if not self.glances_url:
            return None
        try:
            with httpx.Client(timeout=1.5) as client:
                resp = client.get(f"{self.glances_url}/all")
                if resp.status_code != 200:
                    return None
                data = resp.json()
        except Exception:
            return None

        cpu = data.get("cpu") or {}
        mem = data.get("mem") or {}
        memswap = data.get("memswap") or {}
        load = data.get("load") or {}
        fs_list = data.get("fs") or []
        root_fs = next((f for f in fs_list if f.get("mnt_point") == "/"), fs_list[0] if fs_list else {})
        net_list = data.get("network") or []
        rx_bps = sum(float(n.get("bytes_recv_rate_per_sec", 0.0)) for n in net_list)
        tx_bps = sum(float(n.get("bytes_sent_rate_per_sec", 0.0)) for n in net_list)
        disk_list = data.get("diskio") or []
        read_bps = sum(float(d.get("read_bytes_rate_per_sec", 0.0)) for d in disk_list)
        write_bps = sum(float(d.get("write_bytes_rate_per_sec", 0.0)) for d in disk_list)
        containers = data.get("containers") or []
        proc_count_obj = data.get("processcount") or {}

        return {
            "cpu_percent": float(cpu.get("total", 0.0)),
            "ram_percent": float(mem.get("percent", 0.0)),
            "ram_used_bytes": int(mem.get("used", 0)),
            "ram_total_bytes": int(mem.get("total", 0)),
            "swap_percent": float(memswap.get("percent", 0.0)),
            "disk_percent": float(root_fs.get("percent", 0.0)),
            "disk_read_bps": round(read_bps, 1),
            "disk_write_bps": round(write_bps, 1),
            "load_1m": float(load.get("min1", 0.0)),
            "load_5m": float(load.get("min5", 0.0)),
            "load_15m": float(load.get("min15", 0.0)),
            "process_count": int(proc_count_obj.get("total", len(psutil.pids()))),
            "net_rx_bps": round(rx_bps, 1),
            "net_tx_bps": round(tx_bps, 1),
            "docker_containers": containers[:20],
            "source": "glances",
        }

    def _collect_psutil(self) -> Dict[str, Any]:
        now = time.monotonic()
        elapsed = max(0.25, now - self._last_ts)

        cur_net = self._safe_net_io()
        if cur_net and self._last_net:
            net_rx_bps = max(0.0, (cur_net.bytes_recv - self._last_net.bytes_recv) / elapsed)
            net_tx_bps = max(0.0, (cur_net.bytes_sent - self._last_net.bytes_sent) / elapsed)
            self._last_net = cur_net
        else:
            net_rx_bps = 0.0
            net_tx_bps = 0.0

        cur_disk = self._safe_disk_io()
        if cur_disk and self._last_disk:
            disk_read_bps = max(0.0, (cur_disk.read_bytes - self._last_disk.read_bytes) / elapsed)
            disk_write_bps = max(0.0, (cur_disk.write_bytes - self._last_disk.write_bytes) / elapsed)
            self._last_disk = cur_disk
        else:
            disk_read_bps = 0.0
            disk_write_bps = 0.0
        self._last_ts = now

        vm = psutil.virtual_memory()
        swap = psutil.swap_memory()
        disk = psutil.disk_usage("/")
        try:
            load1, load5, load15 = os.getloadavg()
        except (AttributeError, OSError):
            load1 = load5 = load15 = 0.0

        containers = self._list_docker_containers()
        return {
            "cpu_percent": round(psutil.cpu_percent(interval=None), 1),
            "ram_percent": round(vm.percent, 1),
            "ram_used_bytes": int(vm.used),
            "ram_total_bytes": int(vm.total),
            "swap_percent": round(swap.percent, 1),
            "disk_percent": round(disk.percent, 1),
            "disk_read_bps": round(disk_read_bps, 1),
            "disk_write_bps": round(disk_write_bps, 1),
            "load_1m": round(load1, 2),
            "load_5m": round(load5, 2),
            "load_15m": round(load15, 2),
            "process_count": len(psutil.pids()),
            "net_rx_bps": round(net_rx_bps, 1),
            "net_tx_bps": round(net_tx_bps, 1),
            "docker_containers": containers,
            "source": "psutil",
        }

    def _list_docker_containers(self) -> List[Dict[str, Any]]:
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return []
        try:
            proc = subprocess.run(
                [docker_bin, "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}"],
                capture_output=True,
                text=True,
                timeout=2,
            )
            if proc.returncode != 0:
                return []
            items: List[Dict[str, Any]] = []
            for line in proc.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) == 3:
                    items.append({"name": parts[0], "image": parts[1], "status": parts[2]})
            return items
        except Exception:
            return []

    def collect_and_store(self, db: Session) -> Dict[str, Any]:
        snapshot = self._try_glances() or self._collect_psutil()
        now = datetime.now(timezone.utc)
        row = ServerMetric(
            cpu_percent=snapshot["cpu_percent"],
            ram_percent=snapshot["ram_percent"],
            ram_used_bytes=snapshot["ram_used_bytes"],
            ram_total_bytes=snapshot["ram_total_bytes"],
            swap_percent=snapshot["swap_percent"],
            disk_percent=snapshot["disk_percent"],
            disk_read_bps=snapshot["disk_read_bps"],
            disk_write_bps=snapshot["disk_write_bps"],
            load_1m=snapshot["load_1m"],
            load_5m=snapshot["load_5m"],
            load_15m=snapshot["load_15m"],
            process_count=snapshot["process_count"],
            net_rx_bps=snapshot["net_rx_bps"],
            net_tx_bps=snapshot["net_tx_bps"],
            docker_containers_json=json.dumps(snapshot["docker_containers"]),
            source=snapshot["source"],
            collected_at=now,
        )
        db.add(row)
        if snapshot["cpu_percent"] >= 90.0 or snapshot["ram_percent"] >= 92.0 or snapshot["disk_percent"] >= 92.0:
            db.add(
                EventLog(
                    event_type="server_resource_warning",
                    severity="warning",
                    title="Monitoring server resource pressure",
                    message=(
                        f"CPU={snapshot['cpu_percent']}%, "
                        f"RAM={snapshot['ram_percent']}%, "
                        f"Disk={snapshot['disk_percent']}%"
                    ),
                )
            )
        db.commit()
        snapshot["collected_at"] = now.isoformat()
        return snapshot
