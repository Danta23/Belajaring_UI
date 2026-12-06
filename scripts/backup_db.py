"""CLI utility for consistent Netmon_UI database backup and restore."""

from __future__ import annotations

import argparse
from pathlib import Path

from backend.config import load_settings
from backend.database.backup import backup_database, restore_database


def main() -> int:
    parser = argparse.ArgumentParser(description="Netmon_UI Database Backup & Restore")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bak = sub.add_parser("backup", help="Create database backup")
    p_bak.add_argument("destination", type=Path, help="Output backup file path")

    p_res = sub.add_parser("restore", help="Restore database from backup")
    p_res.add_argument("source", type=Path, help="Input backup file path")

    args = parser.parse_args()
    cfg = load_settings()
    if args.cmd == "backup":
        out = backup_database(cfg.database_url, args.destination)
        print(f"Backup written to {out}")
    elif args.cmd == "restore":
        restore_database(cfg.database_url, args.source)
        print(f"Database restored from {args.source}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
