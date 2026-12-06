"""Authentication, session, API token, and device pairing endpoints."""

from __future__ import annotations

import logging
import re
import smtplib
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.models.orm import (
    ApiToken,
    AuditLog,
    EmailVerificationToken,
    GitHubOAuthFlow,
    PairingToken,
    User,
    UserSession,
)
from backend.models.schemas import (
    ApiTokenCreate,
    ApiTokenOut,
    ChangePasswordRequest,
    GitHubPollRequest,
    LoginRequest,
    PairingTokenCreate,
    PairingTokenOut,
    RegistrationRequest,
    ResendVerificationRequest,
    TokenResponse,
)
from backend.security.auth import (
    create_access_token,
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
from backend.services.email_service import email_delivery_configured, send_verification_email

router = APIRouter(prefix="/api/auth", tags=["auth"])
logger = logging.getLogger("netmon.auth")


def _registration_response() -> Dict[str, str]:
    return {
        "status": "verification_pending",
        "message": "If registration can proceed, a verification link will be sent to that email address.",
    }


def _issue_verification_token(db: Session, user: User, ttl_minutes: int) -> str:
    raw = generate_opaque_token("nme")
    now = datetime.now(timezone.utc)
    db.query(EmailVerificationToken).filter(
        EmailVerificationToken.user_id == user.id,
        EmailVerificationToken.used_at.is_(None),
    ).update({"used_at": now}, synchronize_session=False)
    db.add(
        EmailVerificationToken(
            user_id=user.id,
            token_hash=hash_opaque_token(raw),
            expires_at=now + timedelta(minutes=ttl_minutes),
        )
    )
    return raw


def _invalidate_verification_token(db: Session, raw_token: str) -> None:
    token_row = (
        db.query(EmailVerificationToken)
        .filter(EmailVerificationToken.token_hash == hash_opaque_token(raw_token))
        .first()
    )
    if token_row:
        token_row.used_at = datetime.now(timezone.utc)
        db.commit()


def _github_oauth_error_page(status_code: int = 400) -> HTMLResponse:
    return HTMLResponse(
        "<h1>GitHub sign-in did not complete</h1>"
        "<p>Return to Netmon_UI and try again.</p>",
        status_code=status_code,
    )


def _github_user(
    db: Session,
    provider_subject: str,
    login: str,
    admin_ids: List[str],
) -> User:
    desired_role = "admin" if provider_subject in admin_ids else "user"
    user = (
        db.query(User)
        .filter(
            User.auth_provider == "github",
            User.provider_subject == provider_subject,
        )
        .first()
    )
    if user:
        if user.is_active and user.role != desired_role:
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
        return user

    base_username = f"github-{login.lower()}"
    username = base_username
    if db.query(User.id).filter(func.lower(User.username) == username).first():
        username = f"{base_username[:45]}-{provider_subject}"
        suffix = 1
        while db.query(User.id).filter(func.lower(User.username) == username).first():
            username = f"{base_username[:40]}-{provider_subject}-{suffix}"
            suffix += 1

    user = User(
        username=username,
        email=None,
        email_verified=True,
        password_hash=hash_password(generate_opaque_token("disabled")),
        auth_provider="github",
        provider_subject=provider_subject,
        role=desired_role,
        is_active=True,
    )
    db.add(user)
    db.flush()
    record_audit_event(
        db,
        actor=username,
        action="github_account_created",
        target_type="user",
        target_id=str(user.id),
    )
    return user


@router.post("/register", status_code=410)
def register(_body: RegistrationRequest):
    raise HTTPException(
        status_code=410,
        detail="Email registration is no longer available. Continue with GitHub in the desktop app.",
    )


@router.post("/github/start")
def github_oauth_start(
    request: Request,
    db: Session = Depends(get_db_from_request),
):
    settings = request.app.state.settings
    if not settings.github_oauth_client_id or not settings.github_oauth_client_secret:
        raise HTTPException(
            status_code=503,
            detail="GitHub sign-in is unavailable; configure the GitHub OAuth app on the server.",
        )

    ip_address = request.client.host if request.client else ""
    now = datetime.now(timezone.utc)
    recent_attempts = (
        db.query(AuditLog)
        .filter(
            AuditLog.action == "github_login_started",
            AuditLog.ip_address == ip_address,
            AuditLog.created_at >= now - timedelta(hours=1),
        )
        .count()
    )
    if recent_attempts >= 20:
        raise HTTPException(status_code=429, detail="GitHub sign-in rate limit reached")

    db.query(GitHubOAuthFlow).filter(GitHubOAuthFlow.expires_at < now).delete(
        synchronize_session=False
    )
    state = generate_opaque_token("ghs")
    poll_token = generate_opaque_token("ghp")
    db.add(
        GitHubOAuthFlow(
            state_hash=hash_opaque_token(state),
            poll_token_hash=hash_opaque_token(poll_token),
            expires_at=now + timedelta(minutes=5),
        )
    )
    db.commit()
    record_audit_event(
        db,
        actor="anonymous",
        action="github_login_started",
        ip_address=ip_address,
    )

    authorization_url = "https://github.com/login/oauth/authorize?" + urlencode(
        {
            "client_id": settings.github_oauth_client_id,
            "redirect_uri": settings.github_oauth_callback_url,
            "scope": "read:user",
            "state": state,
        }
    )
    return {
        "authorization_url": authorization_url,
        "poll_token": poll_token,
        "expires_in": 300,
    }


@router.get("/github/callback", response_class=HTMLResponse)
def github_oauth_callback(
    request: Request,
    code: Optional[str] = None,
    state: Optional[str] = None,
    error: Optional[str] = None,
    db: Session = Depends(get_db_from_request),
):
    if not state:
        return _github_oauth_error_page()

    now = datetime.now(timezone.utc)
    flow = (
        db.query(GitHubOAuthFlow)
        .filter(
            GitHubOAuthFlow.state_hash == hash_opaque_token(state),
            GitHubOAuthFlow.expires_at >= now,
            GitHubOAuthFlow.consumed_at.is_(None),
        )
        .first()
    )
    if not flow:
        return _github_oauth_error_page()
    if flow.user_id is not None:
        return HTMLResponse(
            "<h1>GitHub sign-in complete</h1>"
            "<p>Return to Netmon_UI. You can close this tab.</p>"
        )
    if error or not code:
        flow.error = "cancelled" if error == "access_denied" else "failed"
        db.commit()
        return _github_oauth_error_page()

    settings = request.app.state.settings
    try:
        with httpx.Client(timeout=10.0) as client:
            token_response = client.post(
                "https://github.com/login/oauth/access_token",
                data={
                    "client_id": settings.github_oauth_client_id,
                    "client_secret": settings.github_oauth_client_secret,
                    "code": code,
                    "redirect_uri": settings.github_oauth_callback_url,
                },
                headers={"Accept": "application/json"},
            )
            token_response.raise_for_status()
            token_payload = token_response.json()
            if not isinstance(token_payload, dict):
                raise ValueError("GitHub returned an invalid token response")
            access_token = token_payload.get("access_token")
            if not isinstance(access_token, str) or not access_token:
                raise ValueError("GitHub did not return an access token")

            profile_response = client.get(
                "https://api.github.com/user",
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {access_token}",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
            profile_response.raise_for_status()
            profile = profile_response.json()
            if not isinstance(profile, dict):
                raise ValueError("GitHub returned an invalid account profile")
            github_id = profile.get("id")
            login = profile.get("login")
            if (
                type(github_id) is not int
                or github_id < 1
                or not isinstance(login, str)
                or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", login)
            ):
                raise ValueError("GitHub returned an invalid account profile")
    except (httpx.HTTPError, ValueError):
        flow.error = "failed"
        db.commit()
        logger.warning("GitHub OAuth callback failed while contacting GitHub")
        return _github_oauth_error_page(status_code=502)

    user = _github_user(db, str(github_id), login, settings.github_admin_ids)
    if not user.is_active:
        flow.error = "inactive"
        db.commit()
        return _github_oauth_error_page(status_code=403)

    flow.user_id = user.id
    db.commit()
    return HTMLResponse(
        "<h1>GitHub sign-in complete</h1>"
        "<p>Return to Netmon_UI. You can close this tab.</p>"
    )


@router.post("/github/poll")
def github_oauth_poll(
    body: GitHubPollRequest,
    request: Request,
    db: Session = Depends(get_db_from_request),
):
    flow = (
        db.query(GitHubOAuthFlow)
        .filter(GitHubOAuthFlow.poll_token_hash == hash_opaque_token(body.poll_token))
        .first()
    )
    if not flow:
        raise HTTPException(status_code=401, detail="GitHub sign-in expired or already used")

    now = datetime.now(timezone.utc)
    expires_at = flow.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < now:
        db.delete(flow)
        db.commit()
        raise HTTPException(status_code=401, detail="GitHub sign-in expired; try again")
    if flow.error:
        db.delete(flow)
        db.commit()
        raise HTTPException(
            status_code=401,
            detail="GitHub authorization was cancelled or failed; try again",
        )
    if flow.user_id is None:
        return {"status": "pending"}

    user = db.query(User).filter(User.id == flow.user_id, User.is_active.is_(True)).first()
    if not user:
        db.delete(flow)
        db.commit()
        raise HTTPException(status_code=403, detail="This account is unavailable")

    claimed = (
        db.query(GitHubOAuthFlow)
        .filter(
            GitHubOAuthFlow.id == flow.id,
            GitHubOAuthFlow.consumed_at.is_(None),
        )
        .update({"consumed_at": now}, synchronize_session=False)
    )
    if claimed != 1:
        raise HTTPException(status_code=401, detail="GitHub sign-in expired or already used")

    settings = request.app.state.settings
    token, jti, token_expires_at = create_access_token(
        user,
        secret_key=settings.secret_key,
        ttl_minutes=settings.session_ttl_minutes,
    )
    user.last_login_at = now
    db.add(
        UserSession(
            user_id=user.id,
            token_jti=jti,
            issued_at=now,
            expires_at=token_expires_at,
            client_info="Netmon_UI Desktop (GitHub OAuth)",
        )
    )
    db.delete(flow)
    db.commit()
    record_audit_event(
        db,
        actor=user.username,
        action="github_login_succeeded",
        target_type="user",
        target_id=str(user.id),
    )
    return {
        "status": "complete",
        "access_token": token,
        "token_type": "bearer",
        "expires_at": token_expires_at,
        "username": user.username,
        "role": user.role,
    }


@router.post("/resend-verification", status_code=202)
def resend_verification(
    body: ResendVerificationRequest,
    request: Request,
    db: Session = Depends(get_db_from_request),
):
    settings = request.app.state.settings
    if not email_delivery_configured(settings):
        raise HTTPException(
            status_code=503,
            detail="Email verification is unavailable; configure SMTP on the server.",
        )
    if settings.smtp_ssl and settings.smtp_starttls:
        raise HTTPException(
            status_code=503,
            detail="Email verification has conflicting SMTP TLS settings.",
        )
    email = body.email.strip().lower()
    user = db.query(User).filter(User.email == email, User.email_verified.is_(False)).first()
    if user:
        now = datetime.now(timezone.utc)
        recent_token = (
            db.query(EmailVerificationToken)
            .filter(
                EmailVerificationToken.user_id == user.id,
                EmailVerificationToken.created_at >= now - timedelta(minutes=5),
                EmailVerificationToken.used_at.is_(None),
                EmailVerificationToken.expires_at >= now,
            )
            .first()
        )
        if not recent_token:
            raw_token = _issue_verification_token(
                db, user, settings.email_verification_ttl_minutes
            )
            db.commit()
            try:
                send_verification_email(settings, email, raw_token)
            except (OSError, RuntimeError, smtplib.SMTPException):
                logger.exception("Could not resend verification email to %s", email)
                _invalidate_verification_token(db, raw_token)
    record_audit_event(
        db,
        actor=email,
        action="verification_resend_requested",
        ip_address=request.client.host if request.client else "",
    )
    return _registration_response()


@router.get("/verify-email", response_class=HTMLResponse)
def verify_email(token: str, db: Session = Depends(get_db_from_request)):
    token_row = (
        db.query(EmailVerificationToken)
        .filter(
            EmailVerificationToken.token_hash == hash_opaque_token(token),
            EmailVerificationToken.used_at.is_(None),
        )
        .first()
    )
    if not token_row:
        return HTMLResponse(
            "<h1>Verification link is invalid or has already been used.</h1>",
            status_code=400,
        )
    expires_at = token_row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < datetime.now(timezone.utc):
        return HTMLResponse(
            "<h1>Verification link has expired. Request a new link in Netmon_UI.</h1>",
            status_code=400,
        )
    user = db.query(User).filter(User.id == token_row.user_id).first()
    if not user:
        return HTMLResponse("<h1>Account no longer exists.</h1>", status_code=400)

    now = datetime.now(timezone.utc)
    user.email_verified = True
    db.query(EmailVerificationToken).filter(
        EmailVerificationToken.user_id == user.id,
        EmailVerificationToken.used_at.is_(None),
    ).update({"used_at": now}, synchronize_session=False)
    db.commit()
    record_audit_event(
        db,
        actor=user.username,
        action="email_verified",
        target_type="user",
        target_id=str(user.id),
    )
    return HTMLResponse(
        "<h1>Email verified</h1><p>You can now return to Netmon_UI and sign in.</p>"
    )


@router.post("/login", response_model=TokenResponse)
def login(
    body: LoginRequest,
    request: Request,
    db: Session = Depends(get_db_from_request),
):
    identity = body.username.strip().lower()
    user = (
        db.query(User)
        .filter(
            (func.lower(User.username) == identity)
            | (func.lower(User.email) == identity),
            User.is_active.is_(True),
        )
        .first()
    )
    if (
        not user
        or user.auth_provider != "local"
        or not verify_password(body.password, user.password_hash)
    ):
        record_audit_event(
            db,
            actor=body.username,
            action="login_failed",
            ip_address=request.client.host if request.client else "",
        )
        raise HTTPException(status_code=401, detail="Invalid username or password")
    if user.email and not user.email_verified:
        raise HTTPException(status_code=403, detail="Email address has not been verified")

    settings = request.app.state.settings
    token, jti, expires_at = create_access_token(
        user,
        secret_key=settings.secret_key,
        ttl_minutes=settings.session_ttl_minutes,
    )
    now = datetime.now(timezone.utc)
    user.last_login_at = now
    db.add(
        UserSession(
            user_id=user.id,
            token_jti=jti,
            issued_at=now,
            expires_at=expires_at,
            client_info=body.client_info,
        )
    )
    db.commit()
    record_audit_event(
        db,
        actor=user.username,
        action="login_succeeded",
        target_type="user",
        target_id=str(user.id),
        ip_address=request.client.host if request.client else "",
    )
    return TokenResponse(
        access_token=token,
        expires_at=expires_at,
        username=user.username,
        role=user.role,
    )


@router.post("/logout")
def logout(
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    jti = auth.get("jti")
    if jti:
        session = db.query(UserSession).filter(UserSession.token_jti == jti).first()
        if session:
            session.revoked = True
            db.commit()
    record_audit_event(db, actor=auth["user"].username, action="logout")
    return {"status": "logged_out"}


@router.get("/me")
def me(auth: Dict = Depends(get_current_auth)):
    user: User = auth["user"]
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "auth_provider": user.auth_provider,
        "scope": auth["scope"],
        "auth_type": auth["auth_type"],
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
    }


@router.post("/change-password")
def change_password(
    body: ChangePasswordRequest,
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    user: User = auth["user"]
    if user.auth_provider != "local":
        raise HTTPException(
            status_code=400,
            detail="This account is managed by GitHub and has no Netmon_UI password.",
        )
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    user.password_hash = hash_password(body.new_password)
    db.commit()
    record_audit_event(db, actor=user.username, action="password_changed")
    return {"status": "updated"}


@router.get("/tokens", response_model=List[ApiTokenOut])
def list_api_tokens(
    auth: Dict = Depends(get_current_auth),
    db: Session = Depends(get_db_from_request),
):
    rows = (
        db.query(ApiToken)
        .filter(ApiToken.user_id == auth["user"].id)
        .order_by(ApiToken.created_at.desc())
        .all()
    )
    return [
        ApiTokenOut(
            id=r.id,
            name=r.name,
            token_prefix=r.token_prefix,
            scope=r.scope,
            expires_at=r.expires_at,
            revoked=r.revoked,
            last_used_at=r.last_used_at,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.post("/tokens")
def create_api_token(
    body: ApiTokenCreate,
    auth: Dict = Depends(require_admin),
    db: Session = Depends(get_db_from_request),
):
    raw = generate_opaque_token("nmt")
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=body.expires_days) if body.expires_days else None
    row = ApiToken(
        user_id=auth["user"].id,
        name=body.name,
        token_prefix=raw[:12],
        token_hash=hash_opaque_token(raw),
        scope=body.scope,
        expires_at=expires_at,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="api_token_created",
        target_type="api_token",
        target_id=str(row.id),
    )
    return {
        "id": row.id,
        "name": row.name,
        "token": raw,
        "token_prefix": row.token_prefix,
        "scope": row.scope,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
    }


@router.delete("/tokens/{token_id}")
def revoke_api_token(
    token_id: int,
    auth: Dict = Depends(require_admin),
    db: Session = Depends(get_db_from_request),
):
    row = db.query(ApiToken).filter(ApiToken.id == token_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Token not found")
    row.revoked = True
    db.commit()
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="api_token_revoked",
        target_type="api_token",
        target_id=str(token_id),
    )
    return {"status": "revoked"}


@router.post("/pairing-tokens", response_model=PairingTokenOut)
def create_pairing_token(
    body: PairingTokenCreate,
    auth: Dict = Depends(require_write_access),
    db: Session = Depends(get_db_from_request),
):
    raw = generate_opaque_token("nmp")
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=body.ttl_minutes)
    row = PairingToken(
        token_hash=hash_opaque_token(raw),
        created_by_user_id=auth["user"].id,
        device_label=body.device_label,
        expires_at=expires_at,
    )
    db.add(row)
    db.commit()
    record_audit_event(
        db,
        actor=auth["user"].username,
        action="pairing_token_created",
        details={"device_label": body.device_label},
    )
    return PairingTokenOut(
        pairing_token=raw,
        expires_at=expires_at,
        device_label=body.device_label,
    )
