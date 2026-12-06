"""Shared pytest fixtures for backend and PyQt5 desktop UI tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.config import BackendSettings
from backend.main import create_app


@pytest.fixture()
def temp_backend(tmp_path: Path):
    cfg = BackendSettings(
        data_dir=tmp_path,
        database_url=f"sqlite:///{tmp_path / 'netmon_test.db'}",
        secret_key="test-secret-key-at-least-32-bytes-long-0123456789",
        admin_username="admin",
        admin_password="StrongAdminPassword!123",
        pairing_public_url="http://192.168.1.10:8745",
        enable_background_workers=False,
        mqtt_enabled=False,
    )
    app = create_app(cfg)
    with TestClient(
        app,
        base_url="http://127.0.0.1:8745",
        client=("127.0.0.1", 50000),
    ) as client:
        yield app, client, cfg


@pytest.fixture()
def auth_headers(temp_backend):
    _app, client, cfg = temp_backend
    resp = client.post(
        "/api/auth/login",
        json={"username": cfg.admin_username, "password": cfg.admin_password},
    )
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="session")
def qapp():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from desktop.application import create_qt_application

    app = create_qt_application(["netmon-ui-test"])
    yield app
