import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

import keyring
from PyQt5.QtCore import QThread, pyqtSignal


SERVICE = "Belajaring_UI.GitHub"
SESSION_SLOT = "session"
LEGACY_TOKEN_SLOT = "access_token"


class InvalidSession(Exception):
    """The saved refresh token was rejected and a new sign-in is required."""


def _public_profile(user):
    return {key: user[key] for key in ("login", "avatar_url", "name", "html_url") if user.get(key)}


def _save_session(session):
    # Keep the bearer and rotating refresh token together in the OS keychain.
    keyring.set_password(SERVICE, SESSION_SLOT, json.dumps(session))


def _load_session():
    raw = keyring.get_password(SERVICE, SESSION_SLOT)
    if raw:
        try:
            session = json.loads(raw)
            if isinstance(session, dict) and session.get("access_token"):
                return session
        except json.JSONDecodeError:
            pass
    # Migrate sessions saved by older versions of Belajaring UI.
    token = keyring.get_password(SERVICE, LEGACY_TOKEN_SLOT)
    return {"access_token": token} if token else None


def _clear_session():
    for username in (SESSION_SLOT, LEGACY_TOKEN_SLOT):
        try:
            keyring.delete_password(SERVICE, username)
        except Exception:
            pass


def _persist_token_response(result, previous=None, profile=None):
    session = dict(previous or {})
    session["access_token"] = result["access_token"]
    if result.get("refresh_token"):
        session["refresh_token"] = result["refresh_token"]
    elif result.get("expires_in"):
        session.pop("refresh_token", None)
    if result.get("expires_in"):
        session["expires_at"] = int(time.time()) + int(result["expires_in"])
    else:
        session.pop("expires_at", None)
    if result.get("refresh_token_expires_in"):
        session["refresh_expires_at"] = int(time.time()) + int(result["refresh_token_expires_in"])
    if profile:
        session["profile"] = _public_profile(profile)
    _save_session(session)
    return session


def _refresh_session(session, client_id_value):
    try:
        result = api_request("https://github.com/login/oauth/access_token", {
            "client_id": client_id_value,
            "grant_type": "refresh_token",
            "refresh_token": session["refresh_token"],
        })
    except urllib.error.HTTPError as exc:
        try:
            payload = json.loads(exc.read().decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            payload = {}
        if payload.get("error") in {"bad_refresh_token", "invalid_grant"}:
            raise InvalidSession from None
        raise
    if result.get("error"):
        if result["error"] in {"bad_refresh_token", "invalid_grant"}:
            raise InvalidSession
        raise RuntimeError(result.get("error_description", result["error"]))
    return _persist_token_response(result, previous=session)


def api_request(url, data=None, token=None):
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    headers = {"Accept": "application/json", "User-Agent": "Belajaring-UI"}
    if body:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as response:
        return json.loads(response.read().decode())


def github_error(exc):
    """Turn GitHub's JSON HTTP errors into a useful, safe sign-in message."""
    try:
        payload = json.loads(exc.read().decode("utf-8", errors="replace"))
    except (AttributeError, json.JSONDecodeError):
        payload = {}
    error = payload.get("error", "")
    description = payload.get("error_description", "")
    if error in {"incorrect_client_credentials", "bad_verification_code", "device_flow_disabled", "unsupported_grant_type", "unauthorized_client"}:
        return "GitHub rejected the device-code request. Check GITHUB_CLIENT_ID and enable Device Flow in this OAuth App's settings. This app does not use a client secret."
    if description:
        return f"GitHub sign-in failed: {description}"
    if error:
        return f"GitHub sign-in failed ({error}). Check the Client ID and Device Flow setting in your OAuth App settings."
    return f"GitHub sign-in failed (HTTP {getattr(exc, 'code', 'error')}). Check GITHUB_CLIENT_ID and enable Device Flow for this app."


class GitHubDeviceLogin(QThread):
    code_ready = pyqtSignal(str, str, int)
    done = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, client_id):
        super().__init__()
        self.client_id = client_id

    def run(self):
        try:
            try:
                device = api_request("https://github.com/login/device/code", {
                    "client_id": self.client_id,
                    "scope": "read:user offline_access",
                })
            except urllib.error.HTTPError as exc:
                raise RuntimeError(github_error(exc)) from None
            interval = int(device.get("interval", 5))
            self.code_ready.emit(device["user_code"], device["verification_uri"], int(device["expires_in"]))
            deadline = time.monotonic() + int(device["expires_in"])
            while time.monotonic() < deadline and not self.isInterruptionRequested():
                time.sleep(interval)
                try:
                    result = api_request("https://github.com/login/oauth/access_token", {
                        "client_id": self.client_id,
                        "device_code": device["device_code"],
                        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    })
                except urllib.error.HTTPError as exc:
                    try:
                        result = json.loads(exc.read().decode())
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        raise RuntimeError(github_error(exc)) from None
                if result.get("access_token"):
                    token = result["access_token"]
                    user = api_request("https://api.github.com/user", token=token)
                    try:
                        _persist_token_response(result, profile=user)
                    except Exception as exc:
                        raise RuntimeError("GitHub sign-in succeeded, but Belajaring UI could not save the session to your OS keychain. Check that your keychain or Secret Service is unlocked and available.") from exc
                    self.done.emit(user)
                    return
                error = result.get("error")
                if error == "authorization_pending":
                    continue
                if error == "slow_down":
                    interval += 5
                    continue
                if error:
                    raise RuntimeError(result.get("error_description", error))
            raise RuntimeError("Login timed out. Start sign-in again when ready.")
        except Exception as exc:
            self.failed.emit(str(exc))


class AvatarLoader(QThread):
    loaded = pyqtSignal(bytes)

    def __init__(self, url):
        super().__init__()
        self.url = url

    def run(self):
        try:
            req = urllib.request.Request(self.url, headers={"User-Agent": "Belajaring-UI"})
            with urllib.request.urlopen(req, timeout=15) as response:
                self.loaded.emit(response.read(2_000_000))
        except Exception:
            pass


class ExistingSession(QThread):
    checked = pyqtSignal(object)

    def run(self):
        self.checked.emit(saved_user())


def saved_user():
    try:
        session = _load_session()
    except Exception:
        return None
    if not session:
        return None
    profile = session.get("profile")
    try:
        if session.get("expires_at") and session["expires_at"] <= int(time.time()) + 60:
            if not session.get("refresh_token"):
                _clear_session()
                return None
            session = _refresh_session(session, client_id())
        user = api_request("https://api.github.com/user", token=session["access_token"])
        session["profile"] = _public_profile(user)
        _save_session(session)
        return user
    except InvalidSession:
        _clear_session()
        return None
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            if session.get("refresh_token"):
                try:
                    session = _refresh_session(session, client_id())
                    user = api_request("https://api.github.com/user", token=session["access_token"])
                    session["profile"] = _public_profile(user)
                    _save_session(session)
                    return user
                except InvalidSession:
                    _clear_session()
                    return None
                except Exception:
                    return profile
            _clear_session()
            return None
        return profile
    except Exception:
        # Keep the keychain session through temporary offline/API failures.
        return profile


def logout():
    _clear_session()


def client_id():
    return os.getenv("GITHUB_CLIENT_ID", "").strip()
