"""Versioned database schema initialization and migration runner."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable, List, Tuple

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

from backend.database.engine import Base
from backend.models import orm  # noqa: F401 - ensures all ORM tables register on Base


MigrationFn = Callable[[Engine], None]


def _migration_0001_initial_schema(engine: Engine) -> None:
    Base.metadata.create_all(bind=engine)


def _migration_0002_indexes_and_scope(engine: Engine) -> None:
    statements = [
        "CREATE INDEX IF NOT EXISTS ix_devices_status_last_seen ON devices (status, last_seen)",
        "CREATE INDEX IF NOT EXISTS ix_app_sessions_device_start ON application_sessions (device_id, start_time)",
        "CREATE INDEX IF NOT EXISTS ix_website_visits_device_start ON website_visits (device_id, start_time)",
        "CREATE INDEX IF NOT EXISTS ix_traffic_flows_ts_src_dst ON traffic_flows (timestamp, src_ip, dst_ip)",
        "CREATE INDEX IF NOT EXISTS ix_event_logs_created_type ON event_logs (created_at, event_type)",
    ]
    with engine.begin() as conn:
        for stmt in statements:
            conn.execute(text(stmt))


def _migration_0003_device_model_fields(engine: Engine) -> None:
    columns_to_add = {
        "system_manufacturer": "VARCHAR(128)",
        "system_model": "VARCHAR(256)",
        "model_identifier": "VARCHAR(128)",
    }
    existing = {
        column["name"]
        for column in inspect(engine).get_columns("device_specifications")
    }
    with engine.begin() as conn:
        for name, sql_type in columns_to_add.items():
            if name not in existing:
                conn.execute(
                    text(
                        f"ALTER TABLE device_specifications "
                        f"ADD COLUMN {name} {sql_type}"
                    )
                )


def _migration_0004_kernel_name(engine: Engine) -> None:
    existing = {
        column["name"]
        for column in inspect(engine).get_columns("device_specifications")
    }
    if "kernel_name" not in existing:
        with engine.begin() as conn:
            conn.execute(
                text("ALTER TABLE device_specifications ADD COLUMN kernel_name VARCHAR(128)")
            )


def _migration_0005_accounts_and_device_ownership(engine: Engine) -> None:
    user_columns = {column["name"] for column in inspect(engine).get_columns("users")}
    device_columns = {column["name"] for column in inspect(engine).get_columns("devices")}
    with engine.begin() as conn:
        if "email" not in user_columns:
            conn.execute(text("ALTER TABLE users ADD COLUMN email VARCHAR(254)"))
        if "email_verified" not in user_columns:
            conn.execute(
                text("ALTER TABLE users ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT TRUE")
            )
        if "owner_user_id" not in device_columns:
            conn.execute(
                text(
                    "ALTER TABLE devices ADD COLUMN owner_user_id INTEGER "
                    "REFERENCES users(id) ON DELETE SET NULL"
                )
            )
        conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_email ON users (email)"))
        conn.execute(
            text("CREATE INDEX IF NOT EXISTS ix_devices_owner_user_id ON devices (owner_user_id)")
        )
        conn.execute(
            text(
                "UPDATE devices SET owner_user_id = ("
                "SELECT created_by_user_id FROM pairing_tokens "
                "WHERE pairing_tokens.used_by_device_id = devices.id "
                "AND pairing_tokens.created_by_user_id IS NOT NULL "
                "ORDER BY pairing_tokens.used_at DESC LIMIT 1"
                ") WHERE owner_user_id IS NULL AND agent_paired = TRUE"
            )
        )
    Base.metadata.create_all(bind=engine)


def _migration_0006_github_oauth(engine: Engine) -> None:
    user_columns = {column["name"] for column in inspect(engine).get_columns("users")}
    with engine.begin() as conn:
        if "auth_provider" not in user_columns:
            conn.execute(
                text("ALTER TABLE users ADD COLUMN auth_provider VARCHAR(32) NOT NULL DEFAULT 'local'")
            )
        if "provider_subject" not in user_columns:
            conn.execute(text("ALTER TABLE users ADD COLUMN provider_subject VARCHAR(128)"))
        conn.execute(
            text(
                "CREATE UNIQUE INDEX IF NOT EXISTS ix_users_provider_identity "
                "ON users (auth_provider, provider_subject)"
            )
        )
    Base.metadata.create_all(bind=engine)


def _migration_0007_approved_device_pairing(engine: Engine) -> None:
    device_columns = {column["name"] for column in inspect(engine).get_columns("devices")}
    additions = {
        "agent_public_key": "VARCHAR(128)",
        "agent_paired_at": "DATETIME",
        "agent_revoked_at": "DATETIME",
        "agent_consent_app_enabled": "BOOLEAN NOT NULL DEFAULT FALSE",
        "agent_consent_web_enabled": "BOOLEAN NOT NULL DEFAULT FALSE",
        "agent_consent_software_enabled": "BOOLEAN NOT NULL DEFAULT FALSE",
    }
    with engine.begin() as conn:
        for name, sql_type in additions.items():
            if name not in device_columns:
                conn.execute(
                    text(f"ALTER TABLE devices ADD COLUMN {name} {sql_type}")
                )
        conn.execute(
            text(
                "UPDATE devices SET "
                "agent_consent_app_enabled = monitoring_app_enabled, "
                "agent_consent_web_enabled = monitoring_web_enabled, "
                "agent_consent_software_enabled = software_inventory_enabled "
                "WHERE agent_paired = TRUE"
            )
        )
        conn.execute(
            text(
                "UPDATE devices SET agent_token_hash = NULL "
                "WHERE agent_paired = TRUE AND agent_public_key IS NULL"
            )
        )
    Base.metadata.create_all(bind=engine)


def _migration_0008_browser_network_pairing(engine: Engine) -> None:
    device_columns = {column["name"] for column in inspect(engine).get_columns("devices")}
    request_columns = {
        column["name"] for column in inspect(engine).get_columns("pairing_requests")
    }
    with engine.begin() as conn:
        if "pairing_mode" not in device_columns:
            conn.execute(
                text(
                    "ALTER TABLE devices ADD COLUMN pairing_mode "
                    "VARCHAR(24) NOT NULL DEFAULT 'agent'"
                )
            )
        if "browser_token_hash" not in device_columns:
            conn.execute(
                text("ALTER TABLE devices ADD COLUMN browser_token_hash VARCHAR(128)")
            )
        if "pairing_mode" not in request_columns:
            conn.execute(
                text(
                    "ALTER TABLE pairing_requests ADD COLUMN pairing_mode "
                    "VARCHAR(24) NOT NULL DEFAULT 'agent'"
                )
            )
        conn.execute(
            text(
                "CREATE UNIQUE INDEX IF NOT EXISTS ix_devices_browser_token_hash "
                "ON devices (browser_token_hash)"
            )
        )
    Base.metadata.create_all(bind=engine)


MIGRATIONS: List[Tuple[str, str, MigrationFn]] = [
    ("0001", "Initial Netmon_UI schema", _migration_0001_initial_schema),
    ("0002", "Composite analytics and telemetry indexes", _migration_0002_indexes_and_scope),
    ("0003", "Agent-reported device model details", _migration_0003_device_model_fields),
    ("0004", "Agent-reported kernel name", _migration_0004_kernel_name),
    ("0005", "Verified accounts and private endpoint ownership", _migration_0005_accounts_and_device_ownership),
    ("0006", "GitHub OAuth account identities", _migration_0006_github_oauth),
    ("0007", "Approved HTTP device pairing with signed agents", _migration_0007_approved_device_pairing),
    ("0008", "Browser-based network-only device pairing", _migration_0008_browser_network_pairing),
]


def run_migrations(engine: Engine) -> List[str]:
    """Apply pending schema migrations idempotently and return newly applied IDs."""
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(32) PRIMARY KEY,
                    description VARCHAR(255) NOT NULL,
                    applied_at VARCHAR(64) NOT NULL
                )
                """
            )
        )
        existing = {
            row[0]
            for row in conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
        }

    applied: List[str] = []
    for version, description, fn in MIGRATIONS:
        if version in existing:
            continue
        fn(engine)
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO schema_migrations (version, description, applied_at) "
                    "VALUES (:version, :description, :applied_at)"
                ),
                {
                    "version": version,
                    "description": description,
                    "applied_at": datetime.now(timezone.utc).isoformat(),
                },
            )
        applied.append(version)
    return applied
