"""MAC address normalization, randomization detection, and OUI vendor lookup."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Optional


_MAC_RE = re.compile(r"^[0-9a-fA-F]{12}$")

_CANDIDATE_OUI_PATHS = [
    Path("/usr/share/nmap/nmap-mac-prefixes"),
    Path("/opt/homebrew/share/nmap/nmap-mac-prefixes"),
    Path("/usr/local/share/nmap/nmap-mac-prefixes"),
]

_BUILTIN_FALLBACK_OUIS: Dict[str, str] = {
    "001788": "Philips Lighting",
    "001B63": "Apple",
    "005056": "VMware",
    "080027": "Oracle VirtualBox",
    "186590": "Apple",
    "28CFE9": "Apple",
    "3C22FB": "Apple",
    "40B076": "ASUSTek Computer",
    "50E549": "Giga-Byte Technology",
    "58EF68": "Belkin International",
    "68F543": "Huawei Technologies",
    "70886B": "Apple",
    "88665A": "Apple",
    "98F170": "Murata Manufacturing",
    "A483E7": "Apple",
    "B827EB": "Raspberry Pi Foundation",
    "BC5FF4": "ASRock Incorporation",
    "D83ADD": "Raspberry Pi Trading",
    "DC4A3E": "Hewlett Packard",
    "E45F01": "Raspberry Pi Trading",
    "F01898": "Apple",
    "F4F5D8": "Google",
}


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    """Normalize MAC strings into uppercase colon-separated AA:BB:CC:DD:EE:FF."""
    if not mac:
        return None
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac.strip())
    if not _MAC_RE.match(cleaned):
        return None
    parts = [cleaned[i : i + 2].upper() for i in range(0, 12, 2)]
    return ":".join(parts)


def is_randomized_mac(mac: Optional[str]) -> bool:
    """Return True when the MAC uses the IEEE 802 locally-administered unicast bit."""
    norm = normalize_mac(mac)
    if not norm:
        return False
    first_octet = int(norm.split(":")[0], 16)
    is_laa = (first_octet & 0x02) != 0
    is_unicast = (first_octet & 0x01) == 0
    return is_laa and is_unicast


class MacVendorLookup:
    """Loads Nmap's nmap-mac-prefixes database with built-in fallback OUIs."""

    def __init__(self, extra_path: Optional[Path] = None) -> None:
        self._table: Dict[str, str] = dict(_BUILTIN_FALLBACK_OUIS)
        paths = ([extra_path] if extra_path else []) + _CANDIDATE_OUI_PATHS
        for path in paths:
            if path and path.is_file():
                self._load_nmap_prefixes(path)
                break

    def _load_nmap_prefixes(self, path: Path) -> None:
        try:
            with path.open("r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(None, 1)
                    if len(parts) == 2 and len(parts[0]) == 6:
                        self._table[parts[0].upper()] = parts[1].strip()
        except OSError:
            pass

    def lookup(self, mac: Optional[str]) -> Optional[str]:
        """Resolve vendor name for a MAC address, or None if randomized/unknown."""
        norm = normalize_mac(mac)
        if not norm:
            return None
        prefix = norm.replace(":", "")[:6]
        vendor = self._table.get(prefix)
        if vendor:
            return vendor
        if is_randomized_mac(norm):
            return "Private / Randomized MAC"
        return None
