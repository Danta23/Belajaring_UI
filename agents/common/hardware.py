"""Cross-platform authorized hardware, OS, and optional software inventory collector."""

from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
import time
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

import psutil


@lru_cache(maxsize=1)
def detect_os_details(fallback_name: str) -> tuple[str, Optional[str]]:
    """Return a human-readable OS name and version reported by the local OS."""
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macOS", platform.mac_ver()[0] or None
    if sys_name == "windows":
        command = (
            "Get-CimInstance Win32_OperatingSystem | "
            "Select-Object Caption, Version, BuildNumber | ConvertTo-Json -Compress"
        )
        try:
            data = json.loads(
                subprocess.check_output(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=4,
                )
            )
            name = data.get("Caption") or "Windows"
            version = data.get("Version")
            build = data.get("BuildNumber")
            version_text = f"{version} (build {build})" if version and build else version
            return str(name), str(version_text) if version_text else None
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            return "Windows", platform.version() or None
    if sys_name == "linux":
        try:
            release = platform.freedesktop_os_release()
        except OSError:
            return "Linux", None
        return release.get("NAME") or "Linux", release.get("VERSION_ID") or None
    return fallback_name or platform.system(), None


def _clean_model_value(value: str) -> Optional[str]:
    cleaned = value.strip().strip("\x00")
    if not cleaned or cleaned.lower() in {
        "default string",
        "not specified",
        "to be filled by o.e.m.",
    }:
        return None
    return cleaned


def _parse_system_profiler_hardware(output: str) -> Dict[str, Optional[str]]:
    values: Dict[str, str] = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        key, value = line.strip().split(":", 1)
        if key in {"Model Name", "Model Identifier"}:
            values[key] = value.strip()
    model_identifier = _clean_model_value(values.get("Model Identifier", ""))
    return {
        "system_manufacturer": "Apple Inc." if model_identifier else None,
        "system_model": _clean_model_value(values.get("Model Name", "")),
        "model_identifier": model_identifier,
    }


def _read_model_file(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


@lru_cache(maxsize=1)
def _detect_system_model() -> Dict[str, Optional[str]]:
    """Read system model identifiers locally; do not collect serials or unique IDs."""
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        try:
            output = subprocess.check_output(
                ["system_profiler", "SPHardwareDataType"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=6,
            )
            model = _parse_system_profiler_hardware(output)
        except (OSError, subprocess.SubprocessError):
            model = {
                "system_manufacturer": None,
                "system_model": None,
                "model_identifier": None,
            }
        if not model["model_identifier"]:
            try:
                identifier = subprocess.check_output(
                    ["sysctl", "-n", "hw.model"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=2,
                ).strip()
            except (OSError, subprocess.SubprocessError):
                identifier = ""
            model["model_identifier"] = _clean_model_value(identifier)
            if model["model_identifier"]:
                model["system_manufacturer"] = "Apple Inc."
        return model
    if sys_name == "windows":
        command = (
            "Get-CimInstance Win32_ComputerSystem | "
            "Select-Object Manufacturer, Model | ConvertTo-Json -Compress"
        )
        try:
            data = json.loads(
                subprocess.check_output(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=4,
                )
            )
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            data = {}
        return {
            "system_manufacturer": _clean_model_value(str(data.get("Manufacturer") or "")),
            "system_model": _clean_model_value(str(data.get("Model") or "")),
            "model_identifier": None,
        }
    if sys_name == "linux":
        dmi = Path("/sys/class/dmi/id")
        manufacturer = _clean_model_value(_read_model_file(dmi / "sys_vendor"))
        model = _clean_model_value(_read_model_file(dmi / "product_name"))
        identifier = _clean_model_value(_read_model_file(dmi / "product_version"))
        if model:
            return {
                "system_manufacturer": manufacturer,
                "system_model": model,
                "model_identifier": identifier,
            }
        board_model = _read_model_file(Path("/proc/device-tree/model"))
        return {
            "system_manufacturer": manufacturer,
            "system_model": _clean_model_value(board_model),
            "model_identifier": identifier,
        }
    return {
        "system_manufacturer": None,
        "system_model": None,
        "model_identifier": None,
    }


def _detect_cpu_model() -> tuple[Optional[str], Optional[str]]:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        try:
            brand = subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=2,
            ).strip()
            vendor = "Apple" if "apple" in brand.lower() else ("Intel" if "intel" in brand.lower() else None)
            return vendor, brand or None
        except Exception:
            pass
    elif sys_name == "linux" and os.path.exists("/proc/cpuinfo"):
        try:
            vendor = None
            model = None
            with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    if ":" not in line:
                        continue
                    k, v = [p.strip() for p in line.split(":", 1)]
                    if k == "vendor_id" and not vendor:
                        vendor = v
                    elif k in ("model name", "Model") and not model:
                        model = v
                    if vendor and model:
                        break
            return vendor, model
        except OSError:
            pass
    proc_str = platform.processor() or None
    return None, proc_str


def _detect_gpu_model() -> Optional[str]:
    sys_name = platform.system().lower()
    try:
        if sys_name == "darwin":
            out = subprocess.check_output(
                ["system_profiler", "SPDisplaysDataType"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=4,
            )
            for line in out.splitlines():
                if "Chipset Model:" in line:
                    return line.split(":", 1)[1].strip()
        elif sys_name == "linux" and shutil.which("lspci"):
            out = subprocess.check_output(["lspci"], text=True, stderr=subprocess.DEVNULL, timeout=3)
            for line in out.splitlines():
                if any(k in line for k in ("VGA compatible controller", "3D controller", "Display controller")):
                    return line.split(":", 2)[-1].strip()
        elif sys_name == "windows":
            out = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_VideoController | Select-Object -First 1 -ExpandProperty Name)"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=4,
            ).strip()
            return out or None
    except Exception:
        pass
    return None


def _detect_kernel_details() -> tuple[Optional[str], Optional[str]]:
    """Return the kernel family and release reported by the running operating system."""
    sys_name = platform.system()
    if sys_name == "Darwin":
        return "Darwin", platform.release() or None
    if sys_name == "Windows":
        return "Windows NT", platform.version() or platform.release() or None
    if sys_name == "Linux":
        return "Linux", platform.release() or None
    return sys_name or None, platform.release() or None


def _collect_installed_software() -> List[Dict[str, str]]:
    """Collect installed software names ONLY when explicitly consented by user."""
    sys_name = platform.system().lower()
    items: List[Dict[str, str]] = []
    try:
        if sys_name == "darwin" and os.path.isdir("/Applications"):
            for name in sorted(os.listdir("/Applications")):
                if name.endswith(".app"):
                    items.append({"name": name[:-4], "source": "Applications"})
        elif sys_name == "linux":
            if shutil.which("pacman"):
                out = subprocess.check_output(["pacman", "-Q"], text=True, stderr=subprocess.DEVNULL, timeout=4)
                for line in out.splitlines()[:250]:
                    parts = line.split(None, 1)
                    if parts:
                        items.append({"name": parts[0], "version": parts[1] if len(parts) > 1 else ""})
            elif shutil.which("dpkg-query"):
                out = subprocess.check_output(
                    ["dpkg-query", "-W", "-f=${Package}\t${Version}\n"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=4,
                )
                for line in out.splitlines()[:250]:
                    parts = line.split("\t", 1)
                    if parts:
                        items.append({"name": parts[0], "version": parts[1] if len(parts) > 1 else ""})
    except Exception:
        pass
    return items[:250]


def collect_hardware_inventory(include_software: bool = False) -> Dict[str, Any]:
    """Collect genuine endpoint hardware & OS details without fabricating missing metrics."""
    cpu_vendor, cpu_model = _detect_cpu_model()
    kernel_name, kernel_version = _detect_kernel_details()
    vm = psutil.virtual_memory()
    boot_ts = psutil.boot_time()
    uptime_sec = max(0, int(time.time() - boot_ts))

    disks: List[Dict[str, Any]] = []
    for part in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(part.mountpoint)
            disks.append(
                {
                    "device": part.device,
                    "mountpoint": part.mountpoint,
                    "fstype": part.fstype,
                    "total_bytes": int(usage.total),
                    "free_bytes": int(usage.free),
                    "percent": float(usage.percent),
                }
            )
        except Exception:
            continue

    interfaces: List[Dict[str, Any]] = []
    stats = psutil.net_if_stats()
    for iface, addrs in psutil.net_if_addrs().items():
        if iface.startswith("lo"):
            continue
        st = stats.get(iface)
        if_entry: Dict[str, Any] = {
            "name": iface,
            "is_up": bool(st.isup) if st else True,
            "speed_mbps": int(st.speed) if st and st.speed else None,
            "addresses": [],
        }
        for a in addrs:
            if a.family == socket.AF_INET:
                if_entry["addresses"].append({"family": "IPv4", "address": a.address})
            elif a.family == socket.AF_INET6:
                if_entry["addresses"].append({"family": "IPv6", "address": a.address})
            elif hasattr(psutil, "AF_LINK") and a.family == psutil.AF_LINK:
                if_entry["mac"] = a.address
        interfaces.append(if_entry)

    battery_data: Dict[str, Any] = {}
    try:
        bat = psutil.sensors_battery()
        if bat is not None:
            battery_data = {
                "percent": round(float(bat.percent), 1),
                "power_plugged": bool(bat.power_plugged),
                "secs_left": None if bat.secsleft < 0 else int(bat.secsleft),
            }
    except Exception:
        pass

    temps_data: Dict[str, Any] = {}
    if hasattr(psutil, "sensors_temperatures"):
        try:
            raw_temps = psutil.sensors_temperatures() or {}
            for sensor_name, entries in raw_temps.items():
                if entries:
                    temps_data[sensor_name] = [
                        {"label": e.label or sensor_name, "current_c": float(e.current)}
                        for e in entries[:4]
                    ]
        except Exception:
            pass

    return {
        **_detect_system_model(),
        "cpu_vendor": cpu_vendor,
        "cpu_model": cpu_model,
        "cpu_arch": platform.machine() or None,
        "cpu_cores": psutil.cpu_count(logical=False),
        "cpu_logical": psutil.cpu_count(logical=True),
        "ram_total_bytes": int(vm.total),
        "ram_available_bytes": int(vm.available),
        "gpu_model": _detect_gpu_model(),
        "disks": disks,
        "interfaces": interfaces,
        "battery": battery_data,
        "temperatures": temps_data,
        "uptime_seconds": uptime_sec,
        "kernel_name": kernel_name,
        "kernel_version": kernel_version,
        "boot_time": datetime.fromtimestamp(boot_ts, tz=timezone.utc).isoformat(),
        "process_count": len(psutil.pids()),
        "installed_software": _collect_installed_software() if include_software else [],
    }
