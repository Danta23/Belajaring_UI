"""Generate a self-signed local LAN TLS certificate for Netmon_UI."""

from __future__ import annotations

import argparse
from pathlib import Path

from backend.security.tls import ensure_self_signed_cert


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate local LAN TLS cert/key for Netmon_UI")
    parser.add_argument("--out-dir", type=Path, default=Path("./certs"))
    parser.add_argument("--ip", action="append", default=["127.0.0.1"])
    parser.add_argument("--dns", action="append", default=["localhost", "netmon.local"])
    args = parser.parse_args()

    cert, key = ensure_self_signed_cert(
        args.out_dir / "server.crt",
        args.out_dir / "server.key",
        san_ips=args.ip,
        san_dns=args.dns,
    )
    print(f"TLS certificate: {cert}")
    print(f"TLS private key: {key}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
