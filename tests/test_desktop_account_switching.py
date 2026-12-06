from desktop.client import NetmonApiClient
from desktop.dialogs.modals import LoginDialog


def test_macos_and_linux_login_offer_local_and_github(qapp, monkeypatch):
    monkeypatch.setattr("desktop.dialogs.modals.platform.system", lambda: "Darwin")
    dialog = LoginDialog(
        NetmonApiClient(),
        "http://127.0.0.1:8745",
        "netmon-admin",
        True,
    )

    assert not dialog.ed_user.isHidden()
    assert not dialog.ed_pass.isHidden()
    assert not dialog.btn_login.isHidden()
    assert not dialog.btn_github.isHidden()
    assert "not sudo" in dialog.ed_pass.placeholderText()
    dialog.close()


def test_windows_login_offers_github_only(qapp, monkeypatch):
    monkeypatch.setattr("desktop.dialogs.modals.platform.system", lambda: "Windows")
    dialog = LoginDialog(
        NetmonApiClient(),
        "http://127.0.0.1:8745",
        "netmon-admin",
        True,
    )

    assert dialog.ed_user.isHidden()
    assert dialog.ed_pass.isHidden()
    assert dialog.btn_login.isHidden()
    assert not dialog.btn_github.isHidden()
    dialog.close()


def test_windows_rejects_restored_local_account_session(qapp, monkeypatch):
    monkeypatch.setattr("desktop.dialogs.modals.platform.system", lambda: "Windows")
    monkeypatch.setattr(
        "desktop.dialogs.modals.run_async",
        lambda work, on_success, **_kwargs: on_success(work()),
    )
    deleted = []
    monkeypatch.setattr(
        "desktop.dialogs.modals.delete_session_token",
        lambda server, username: deleted.append((server, username)),
    )
    api = NetmonApiClient()
    api.token = "saved-session"
    api.username = "local-user"
    api.role = "admin"
    api.session_persisted = True
    api.get_current_user = lambda: {
        "username": "local-user",
        "auth_provider": "local",
    }
    dialog = LoginDialog(
        api,
        "http://127.0.0.1:8745",
        "local-user",
        True,
    )

    dialog._restore_session()

    assert api.token is None
    assert api.username is None
    assert api.role is None
    assert not api.session_persisted
    assert deleted == [("http://127.0.0.1:8745", "local-user")]
    assert "Windows sign-in is GitHub-only" in dialog.lbl_error.text()
    dialog.close()


def test_logout_clears_active_identity_and_persistence(monkeypatch):
    api = NetmonApiClient()
    api.token = "session"
    api.username = "user"
    api.role = "admin"
    api.session_persisted = True
    requests = []
    monkeypatch.setattr(
        api,
        "_request",
        lambda method, path, **_kwargs: requests.append((method, path)),
    )

    api.logout()

    assert requests == [("POST", "/api/auth/logout")]
    assert api.token is None
    assert api.username is None
    assert api.role is None
    assert not api.session_persisted
