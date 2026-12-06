"""Tests for secure desktop session-token persistence."""

from types import SimpleNamespace

import pytest

from desktop.settings import credentials


class NativeKeyring:
    priority = 1


NativeKeyring.__module__ = "keyring.backends.macOS"


def test_session_token_uses_os_credential_manager(monkeypatch):
    stored = {}
    monkeypatch.setattr(
        credentials.keyring, "get_keyring", lambda: NativeKeyring()
    )
    monkeypatch.setattr(
        credentials.keyring,
        "set_password",
        lambda service, account, token: stored.__setitem__((service, account), token),
    )
    monkeypatch.setattr(
        credentials.keyring,
        "get_password",
        lambda service, account: stored.get((service, account)),
    )
    monkeypatch.setattr(
        credentials.keyring,
        "delete_password",
        lambda service, account: stored.pop((service, account)),
    )

    credentials.save_session_token("http://localhost:8745/", "admin", "opaque-session")
    assert credentials.load_session_token("http://localhost:8745", "admin") == "opaque-session"
    assert credentials.load_session_token("http://localhost:8745", "other") is None

    credentials.delete_session_token("http://localhost:8745", "admin")
    assert credentials.load_session_token("http://localhost:8745", "admin") is None


def test_session_token_refuses_insecure_keyring_backend(monkeypatch):
    monkeypatch.setattr(
        credentials.keyring, "get_keyring", lambda: SimpleNamespace(priority=1)
    )

    with pytest.raises(credentials.CredentialStoreError, match="native OS credential"):
        credentials.save_session_token("http://localhost:8745", "admin", "token")
