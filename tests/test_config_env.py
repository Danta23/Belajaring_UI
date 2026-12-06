from __future__ import annotations

import os

import backend.config as config


def test_load_settings_reads_local_env_file_without_overriding_exported_values(
    monkeypatch, tmp_path
):
    keys = (
        "NETMON_GITHUB_CLIENT_ID",
        "NETMON_GITHUB_CLIENT_SECRET",
        "NETMON_PORT",
        "NETMON_DATA_DIR",
        "NETMON_SECRET_KEY",
    )
    previous_values = {key: os.environ.get(key) for key in keys}
    env_file = tmp_path / ".env"
    env_file.write_text(
        "NETMON_GITHUB_CLIENT_ID=file-client-id\n"
        "NETMON_GITHUB_CLIENT_SECRET=file-client-secret\n"
        "NETMON_PORT=9876\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(config, "_ENV_FILE", env_file)
    monkeypatch.delenv("NETMON_GITHUB_CLIENT_ID", raising=False)
    monkeypatch.delenv("NETMON_GITHUB_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("NETMON_PORT", raising=False)
    monkeypatch.setenv("NETMON_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("NETMON_SECRET_KEY", "test-secret-key-for-dotenv")

    try:
        file_settings = config.load_settings()

        assert file_settings.github_oauth_client_id == "file-client-id"
        assert file_settings.github_oauth_client_secret == "file-client-secret"
        assert file_settings.port == 9876

        monkeypatch.setenv("NETMON_GITHUB_CLIENT_ID", "exported-client-id")
        exported_settings = config.load_settings()

        assert exported_settings.github_oauth_client_id == "exported-client-id"
        assert exported_settings.github_oauth_client_secret == "file-client-secret"
    finally:
        for key, value in previous_values.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
