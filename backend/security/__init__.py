"""Security package exports."""

from backend.security.auth import (
    authenticate_agent,
    authenticate_bearer_token,
    create_access_token,
    decode_access_token,
    ensure_default_admin,
    generate_opaque_token,
    get_current_auth,
    get_db_from_request,
    hash_opaque_token,
    hash_password,
    record_audit_event,
    require_admin,
    require_write_access,
    verify_password,
)

__all__ = [
    "authenticate_agent",
    "authenticate_bearer_token",
    "create_access_token",
    "decode_access_token",
    "ensure_default_admin",
    "generate_opaque_token",
    "get_current_auth",
    "get_db_from_request",
    "hash_opaque_token",
    "hash_password",
    "record_audit_event",
    "require_admin",
    "require_write_access",
    "verify_password",
]
