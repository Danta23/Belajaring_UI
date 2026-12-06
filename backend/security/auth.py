"""Authentication, token management, password hashing, and audit logging."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Sequence

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Query, Session

from backend.models.orm import (
    AgentRequestNonce,
    ApiToken,
    AuditLog,
    Device,
    User,
    UserSession,
)
from backend.security.pairing_crypto import verify_agent_request
from backend.security.pairing_network import assert_pairing_network


bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    """Hash password with scrypt and a per-password 16-byte random salt."""
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    return (
        f"scrypt$16384$8$1$"
        f"{base64.urlsafe_b64encode(salt).decode('ascii')}$"
        f"{base64.urlsafe_b64encode(derived).decode('ascii')}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against its scrypt hash in constant time."""
    try:
        scheme, n_s, r_s, p_s, salt_b64, digest_b64 = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(digest_b64.encode("ascii"))
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def hash_opaque_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_opaque_token(prefix: str = "nmt") -> str:
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def create_access_token(
    user: User,
    secret_key: str,
    ttl_minutes: int,
    jti: Optional[str] = None,
) -> tuple[str, str, datetime]:
    """Create an HMAC-SHA256 signed JWT-like token."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=ttl_minutes)
    token_jti = jti or secrets.token_hex(16)
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user.username,
        "uid": user.id,
        "role": user.role,
        "jti": token_jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    signing_input = (
        f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    )
    signature = hmac.new(
        secret_key.encode("utf-8"),
        signing_input.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{signing_input}.{_b64url_encode(signature)}", token_jti, expires_at


def decode_access_token(token: str, secret_key: str) -> Dict[str, Any]:
    """Verify HMAC-SHA256 token signature and expiration."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Malformed token")
        signing_input = f"{parts[0]}.{parts[1]}"
        expected_sig = hmac.new(
            secret_key.encode("utf-8"),
            signing_input.encode("ascii"),
            hashlib.sha256,
        ).digest()
        actual_sig = _b64url_decode(parts[2])
        if not hmac.compare_digest(expected_sig, actual_sig):
            raise ValueError("Invalid signature")
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(datetime.now(timezone.utc).timestamp()):
            raise ValueError("Token expired")
        return payload
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired credentials",
        ) from exc


def record_audit_event(
    db: Session,
    actor: str,
    action: str,
    target_type: str = "",
    target_id: str = "",
    ip_address: str = "",
    details: Optional[Dict[str, Any]] = None,
) -> None:
    """Persist a security audit log entry."""
    entry = AuditLog(
        actor=actor,
        action=action,
        target_type=target_type,
        target_id=str(target_id),
        ip_address=ip_address,
        details_json=json.dumps(details or {}),
    )
    db.add(entry)
    db.commit()


def sync_github_user_role(db: Session, user: User, admin_ids: Sequence[str]) -> None:
    """Apply the configured GitHub admin allowlist to one account."""
    desired_role = "admin" if user.provider_subject in admin_ids else "user"
    if user.role == desired_role:
        return

    previous_role = user.role
    user.role = desired_role
    db.commit()
    record_audit_event(
        db,
        actor=user.username,
        action="github_role_changed",
        target_type="user",
        target_id=str(user.id),
        details={"old_role": previous_role, "new_role": desired_role},
    )


def sync_github_admin_roles(db: Session, admin_ids: Sequence[str]) -> None:
    """Reconcile existing GitHub accounts with the configured admin allowlist."""
    users = db.query(User).filter(User.auth_provider == "github").all()
    for user in users:
        sync_github_user_role(db, user, admin_ids)


def ensure_default_admin(db: Session, username: str, password: str) -> User:
    """Create initial admin account if no users exist yet."""
    existing = db.query(User).filter(User.username == username).first()
    if existing:
        return existing
    if db.query(User).count() == 0:
        user = User(
            username=username,
            password_hash=hash_password(password),
            role="admin",
            is_active=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        record_audit_event(
            db,
            actor="system",
            action="admin_user_initialized",
            target_type="user",
            target_id=str(user.id),
        )
        return user
    return db.query(User).first()  # type: ignore[return-value]


def get_db_from_request(request: Request):
    db_mgr = request.app.state.db_manager
    db = db_mgr.SessionLocal()
    try:
        yield db
    finally:
        db.close()


def authenticate_bearer_token(
    raw_token: str,
    db: Session,
    secret_key: str,
) -> Dict[str, Any]:
    """Authenticate either a session JWT or a hashed API token."""
    if raw_token.startswith("nmt_"):
        token_hash = hash_opaque_token(raw_token)
        api_tok = (
            db.query(ApiToken)
            .filter(ApiToken.token_hash == token_hash, ApiToken.revoked.is_(False))
            .first()
        )
        if not api_tok:
            raise HTTPException(status_code=401, detail="Invalid API token")
        now = datetime.now(timezone.utc)
        if api_tok.expires_at is not None:
            exp = api_tok.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp < now:
                raise HTTPException(status_code=401, detail="API token expired")
        user = db.query(User).filter(User.id == api_tok.user_id, User.is_active.is_(True)).first()
        if not user:
            raise HTTPException(status_code=401, detail="Token owner inactive")
        api_tok.last_used_at = now
        db.commit()
        return {"user": user, "scope": api_tok.scope, "auth_type": "api_token"}

    payload = decode_access_token(raw_token, secret_key)
    jti = payload.get("jti", "")
    session = (
        db.query(UserSession)
        .filter(UserSession.token_jti == jti, UserSession.revoked.is_(False))
        .first()
    )
    if not session:
        raise HTTPException(status_code=401, detail="Session revoked or missing")
    exp = session.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp < datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Session expired")
    user = db.query(User).filter(User.id == payload.get("uid"), User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=401, detail="User inactive")
    return {
        "user": user,
        "scope": "admin" if user.role == "admin" else "member",
        "auth_type": "session",
        "jti": jti,
    }


def visible_devices_query(db: Session, auth: Dict[str, Any]) -> Query:
    """Return all devices for admins and only account-owned devices for members."""
    user: User = auth["user"]
    query = db.query(Device)
    if user.role == "admin":
        return query
    return query.filter(Device.owner_user_id == user.id)


def owned_device_ids(db: Session, auth: Dict[str, Any]):
    """Return the device-id query a member may use for private telemetry."""
    user: User = auth["user"]
    return db.query(Device.id) if user.role == "admin" else db.query(Device.id).filter(
        Device.owner_user_id == user.id
    )


def get_current_auth(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db_from_request),
) -> Dict[str, Any]:
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return authenticate_bearer_token(
        credentials.credentials,
        db,
        request.app.state.settings.secret_key,
    )


def require_write_access(auth: Dict[str, Any] = Depends(get_current_auth)) -> Dict[str, Any]:
    if auth.get("scope") == "read_only":
        raise HTTPException(status_code=403, detail="Write access required")
    return auth


def require_admin(auth: Dict[str, Any] = Depends(get_current_auth)) -> Dict[str, Any]:
    user: User = auth["user"]
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required")
    return auth


async def authenticate_agent(
    request: Request,
    agent_id: str,
    db: Session = Depends(get_db_from_request),
) -> Device:
    assert_pairing_network(request)
    device = db.query(Device).filter(Device.agent_id == agent_id, Device.agent_paired.is_(True)).first()
    if not device or device.agent_revoked_at is not None:
        raise HTTPException(status_code=401, detail="Unknown or unpaired agent")
    if not device.agent_public_key:
        raise HTTPException(
            status_code=401,
            detail="This device uses legacy bearer pairing. Revoke and re-pair it for signed device authentication.",
        )

    timestamp = request.headers.get("x-netmon-agent-timestamp", "")
    nonce = request.headers.get("x-netmon-agent-nonce", "")
    signature = request.headers.get("x-netmon-agent-signature", "")
    try:
        timestamp_value = int(timestamp)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Missing or invalid agent signature timestamp.") from exc
    now_seconds = int(datetime.now(timezone.utc).timestamp())
    if abs(now_seconds - timestamp_value) > 60:
        raise HTTPException(status_code=401, detail="Agent signature timestamp expired.")
    if not (16 <= len(nonce) <= 64) or not nonce.replace("-", "").replace("_", "").isalnum():
        raise HTTPException(status_code=401, detail="Missing or invalid agent request nonce.")

    body = await request.body()
    target = request.url.path
    if request.url.query:
        target += f"?{request.url.query}"
    if not verify_agent_request(
        device.agent_public_key,
        signature,
        request.method,
        target,
        timestamp,
        nonce,
        body,
    ):
        raise HTTPException(status_code=401, detail="Agent request signature is invalid.")

    now = datetime.now(timezone.utc)
    db.query(AgentRequestNonce).filter(
        AgentRequestNonce.created_at < now - timedelta(minutes=10)
    ).delete(synchronize_session=False)
    db.add(AgentRequestNonce(device_id=device.id, nonce=nonce))
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=401, detail="Agent request nonce has already been used.") from exc
    request.state.agent_nonce = nonce
    return device
