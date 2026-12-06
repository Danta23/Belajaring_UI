from PyQt5 import QtWidgets

from desktop.client import NetmonApiClient
from desktop.settings import DesktopSettings
from desktop.themes.engine import build_palette
from desktop.views.discovery import DiscoveryView
from desktop.views.overview import OverviewView


def test_discovery_scan_is_disabled_for_non_admin(qapp):
    api = NetmonApiClient()
    api.role = "user"
    view = DiscoveryView(
        api,
        build_palette(DesktopSettings(theme_mode="dark")),
    )

    assert not view.btn_run.isEnabled()
    assert "NETMON_GITHUB_ADMIN_IDS" in view.lbl_diag.text()
    view.close()


def test_overview_scan_requires_admin_and_explicit_confirmation(
    qapp, monkeypatch
):
    api = NetmonApiClient()
    api.role = "admin"
    view = OverviewView(
        api,
        build_palette(DesktopSettings(theme_mode="dark")),
    )
    prompts = []
    monkeypatch.setattr(
        QtWidgets.QMessageBox,
        "question",
        lambda *args: prompts.append(args) or QtWidgets.QMessageBox.No,
    )
    monkeypatch.setattr(
        "desktop.views.overview.run_async",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("Canceled discovery must not start")
        ),
    )

    view._quick_scan()

    assert len(prompts) == 1
    assert "auto-detected authorized private LAN subnets" in prompts[0][2]
    assert "Continue only for networks you own" in prompts[0][2]
    view.close()


def test_overview_scan_is_disabled_for_non_admin(qapp, monkeypatch):
    api = NetmonApiClient()
    api.role = "user"
    view = OverviewView(
        api,
        build_palette(DesktopSettings(theme_mode="dark")),
    )
    monkeypatch.setattr(
        QtWidgets.QMessageBox,
        "question",
        lambda *_args: (_ for _ in ()).throw(
            AssertionError("Member scan should not request authorization")
        ),
    )

    assert not view.btn_scan.isEnabled()
    view._quick_scan()
    view.close()
