"""Heuristic device categorization with transparent confidence scoring."""

from __future__ import annotations

from typing import Iterable, Optional, Tuple


SUPPORTED_CATEGORIES = (
    "smartphone",
    "tablet",
    "laptop",
    "desktop",
    "mac",
    "windows",
    "linux",
    "smart_tv",
    "playstation",
    "router",
    "switch",
    "printer",
    "iot",
    "other",
)


def categorize_device(
    *,
    hostname: Optional[str] = None,
    vendor: Optional[str] = None,
    os_name: Optional[str] = None,
    services: Iterable[str] = (),
    open_ports: Iterable[int] = (),
    is_gateway: bool = False,
) -> Tuple[str, float, str]:
    """Return (category, confidence, reason) using observable network signals."""
    host_l = (hostname or "").lower()
    vend_l = (vendor or "").lower()
    os_l = (os_name or "").lower()
    svc_l = " ".join(s.lower() for s in services)
    ports = set(open_ports)

    if is_gateway:
        return ("router", 0.95, "Default gateway interface")

    if any(k in svc_l or k in host_l for k in ("playstation", "ps5", "ps4")) or (
        "sony interactive" in vend_l
    ):
        return ("playstation", 0.90, "PlayStation / Sony Interactive signature")

    if any(k in host_l or k in svc_l for k in ("bravia", "webos", "tizen", "roku", "appletv", "chromecast", "smarttv", "_googlecast")) or (
        8008 in ports or 8009 in ports
    ):
        return ("smart_tv", 0.82, "Media casting / smart TV service detected")

    if 631 in ports or 9100 in ports or any(
        k in svc_l or k in host_l or k in vend_l
        for k in ("_ipp._tcp", "_printer", "laserjet", "deskjet", "epson", "brother", "canon")
    ):
        return ("printer", 0.88, "IPP/JetDirect printing service or printer vendor")

    if any(k in vend_l for k in ("cisco", "juniper", "mikrotik", "ubiquiti", "netgear", "tp-link", "asus", "linksys", "huawei", "aruba")):
        if any(k in host_l or k in svc_l for k in ("switch", "sw-")):
            return ("switch", 0.78, "Networking switch vendor/hostname")
        if any(k in host_l or k in svc_l for k in ("router", "gateway", "rt-", "unifi", "openwrt")):
            return ("router", 0.85, "Router vendor/hostname")

    if any(k in host_l for k in ("iphone", "pixel", "galaxy", "android", "oneplus", "xiaomi")):
        return ("smartphone", 0.80, "Mobile phone hostname pattern")

    if any(k in host_l for k in ("ipad", "tab-", "galaxy-tab", "surface-go")):
        return ("tablet", 0.80, "Tablet hostname pattern")

    if "macos" in os_l or "darwin" in os_l or any(k in host_l for k in ("macbook", "imac", "mac-mini", "macbook-air", "macbook-pro")):
        if "macbook" in host_l:
            return ("laptop", 0.86, "MacBook hostname pattern")
        return ("mac", 0.84, "macOS/Apple desktop pattern")

    if "windows" in os_l or 3389 in ports or 445 in ports:
        if any(k in host_l for k in ("laptop", "thinkpad", "xps", "zenbook", "surface")):
            return ("laptop", 0.75, "Windows laptop hostname/ports")
        return ("windows", 0.78, "Windows OS or SMB/RDP ports")

    if "linux" in os_l or any(k in vend_l for k in ("raspberry pi",)):
        return ("linux", 0.76, "Linux OS or SBC vendor")

    if "apple" in vend_l:
        if "_companion-link" in svc_l or 62078 in ports:
            return ("smartphone", 0.65, "Apple mobile/companion service")
        return ("mac", 0.60, "Apple OUI vendor")

    if any(k in svc_l or k in host_l or k in vend_l for k in ("esp", "tuya", "shelly", "philips", "hue", "sonos", "ring", "nest", "homekit", "_hap._tcp", "mqtt")):
        return ("iot", 0.80, "IoT/Smart-home protocol or vendor")

    if any(k in host_l for k in ("laptop", "notebook", "thinkpad", "elitebook")):
        return ("laptop", 0.72, "Laptop hostname pattern")
    if any(k in host_l for k in ("desktop", "workstation", "pc-")):
        return ("desktop", 0.72, "Desktop hostname pattern")

    return ("other", 0.35, "Insufficient classification signals")
