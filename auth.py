import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

import keyring
from PyQt5.QtCore import QThread, pyqtSignal


SERVICE = "Belajaring_UI.GitHub"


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
        return "GitHub rejected the device-code request. Check GITHUB_CLIENT_ID, then enable Device Flow for this GitHub App under Optional features (or enable it in OAuth App settings). This app does not use a client secret."
    if description:
        return f"GitHub sign-in failed: {description}"
    if error:
        return f"GitHub sign-in failed ({error}). Check the Client ID and Device Flow setting in your GitHub App or OAuth App settings."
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
                    "scope": "read:user",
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
                    keyring.set_password(SERVICE, "access_token", token)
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
        token = keyring.get_password(SERVICE, "access_token")
    except Exception:
        return None
    if not token:
        return None
    try:
        return api_request("https://api.github.com/user", token=token)
    except Exception:
        try:
            keyring.delete_password(SERVICE, "access_token")
        except Exception:
            pass
        return None


def logout():
    try:
        keyring.delete_password(SERVICE, "access_token")
    except Exception:
        pass


def client_id():
    return os.getenv("GITHUB_CLIENT_ID", "").strip()
