"""Store desktop session tokens in the operating system credential manager."""

from __future__ import annotations

import hashlib

import keyring
from keyring.errors import KeyringError


_SERVICE_NAME = "Netmon_UI"
_NATIVE_BACKENDS = {
    "keyring.backends.SecretService",
    "keyring.backends.Windows",
    "keyring.backends.kwallet",
    "keyring.backends.libsecret",
    "keyring.backends.macOS",
}


class CredentialStoreError(RuntimeError):
    """Raised when the OS credential manager cannot safely store a session."""


def _account_name(server_url: str, username: str) -> str:
    identity = f"{server_url.rstrip('/').lower()}\0{username.strip().lower()}"
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _ensure_backend() -> None:
    try:
        backend = keyring.get_keyring()
        backend_module = type(backend).__module__
        if backend.priority <= 0 or backend_module not in _NATIVE_BACKENDS:
            raise CredentialStoreError(
                "No supported native OS credential manager is available."
            )
    except KeyringError as exc:
        raise CredentialStoreError(
            "The OS credential manager is unavailable or locked."
        ) from exc


def load_session_token(server_url: str, username: str) -> str | None:
    _ensure_backend()
    try:
        return keyring.get_password(_SERVICE_NAME, _account_name(server_url, username))
    except KeyringError as exc:
        raise CredentialStoreError(
            "The OS credential manager could not read the saved session."
        ) from exc


def save_session_token(server_url: str, username: str, token: str) -> None:
    _ensure_backend()
    try:
        keyring.set_password(_SERVICE_NAME, _account_name(server_url, username), token)
    except KeyringError as exc:
        raise CredentialStoreError(
            "The OS credential manager could not save the session."
        ) from exc


def delete_session_token(server_url: str, username: str) -> None:
    _ensure_backend()
    account = _account_name(server_url, username)
    try:
        if keyring.get_password(_SERVICE_NAME, account) is not None:
            keyring.delete_password(_SERVICE_NAME, account)
    except KeyringError as exc:
        raise CredentialStoreError(
            "The OS credential manager could not remove the saved session."
        ) from exc
