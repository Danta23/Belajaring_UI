"""Hot database backup and restoration helpers."""

from __future__ import annotations

import shutil
import sqlite3
import subprocess
from pathlib import Path
from urllib.parse import urlparse


def _sqlite_path_from_url(database_url: str) -> Path:
    if not database_url.startswith("sqlite:///"):
        raise ValueError("Not a file-backed SQLite URL")
    raw = database_url[len("sqlite:///") :]
    return Path(raw).resolve()


def backup_database(database_url: str, destination: Path) -> Path:
    """Create a consistent backup of SQLite or PostgreSQL database."""
    destination = destination.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)

    if database_url.startswith("sqlite:///"):
        src_path = _sqlite_path_from_url(database_url)
        if not src_path.exists():
            raise FileNotFoundError(f"SQLite database not found: {src_path}")
        src_conn = sqlite3.connect(str(src_path))
        dst_conn = sqlite3.connect(str(destination))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
        return destination

    if database_url.startswith("postgresql"):
        pg_dump = shutil.which("pg_dump")
        if not pg_dump:
            raise RuntimeError("pg_dump binary is required for PostgreSQL backups")
        clean_url = database_url.replace("+psycopg", "")
        subprocess.run(
            [pg_dump, "--format=custom", f"--file={destination}", clean_url],
            check=True,
            capture_output=True,
            text=True,
        )
        return destination

    raise ValueError(f"Unsupported database URL scheme: {urlparse(database_url).scheme}")


def restore_database(database_url: str, backup_file: Path) -> None:
    """Restore a SQLite or PostgreSQL database from a backup artifact."""
    backup_file = backup_file.resolve()
    if not backup_file.exists():
        raise FileNotFoundError(f"Backup file not found: {backup_file}")

    if database_url.startswith("sqlite:///"):
        dst_path = _sqlite_path_from_url(database_url)
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        src_conn = sqlite3.connect(str(backup_file))
        dst_conn = sqlite3.connect(str(dst_path))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
        return

    if database_url.startswith("postgresql"):
        pg_restore = shutil.which("pg_restore")
        if not pg_restore:
            raise RuntimeError("pg_restore binary is required for PostgreSQL restores")
        clean_url = database_url.replace("+psycopg", "")
        subprocess.run(
            [pg_restore, "--clean", "--if-exists", f"--dbname={clean_url}", str(backup_file)],
            check=True,
            capture_output=True,
            text=True,
        )
        return

    raise ValueError(f"Unsupported database URL scheme: {urlparse(database_url).scheme}")
