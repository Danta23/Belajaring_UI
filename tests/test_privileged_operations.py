from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from backend.security import privileged_helper, privileged_ops
from backend.security.privileged_helper import (
    _write_result_file,
    validate_capture_request,
)
from backend.security.network_scope import validate_private_lan_subnets
from fastapi import HTTPException


def test_capture_request_is_bounded_and_rejects_shell_controls():
    validate_capture_request("en0", 4, "(net 192.168.1.0/24) and (not port 22)")

    with pytest.raises(ValueError, match="specific capture interface"):
        validate_capture_request("any", 4, "")
    with pytest.raises(ValueError, match="between 2 and 20"):
        validate_capture_request("en0", 21, "")
    with pytest.raises(ValueError, match="printable ASCII"):
        validate_capture_request("en0", 4, "port 80\n; whoami")


def test_polkit_authorization_cancellation_is_reported_without_password_environment(
    monkeypatch,
):
    monkeypatch.setenv("NETMON_SMTP_PASSWORD", "must-not-reach-helper")
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 126, stdout="", stderr="Not authorized")

    monkeypatch.setattr(privileged_ops.subprocess, "run", fake_run)

    with pytest.raises(
        privileged_ops.AuthorizationCancelled,
        match="canceled or rejected",
    ):
        privileged_ops._run_linux(
            Path("/usr/libexec/netmon-ui/privileged-helper"),
            "en0",
            4,
            "net 192.168.1.0/24",
        )

    command, kwargs = calls[0]
    assert command[0] == "/usr/bin/pkexec"
    assert "must-not-reach-helper" not in repr(kwargs["env"])
    assert "must-not-reach-helper" not in " ".join(command)


def test_mac_authorization_uses_native_prompt_and_no_custom_password(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, stdout="metadata\trow\n", stderr="")

    monkeypatch.setattr(privileged_ops.subprocess, "run", fake_run)
    output = privileged_ops._run_macos(
        Path("/Library/PrivilegedHelperTools/org.netmonui.privileged-helper"),
        "en0",
        4,
        "net 192.168.1.0/24",
    )

    assert output == "metadata\trow\n"
    command, kwargs = calls[0]
    assert command[0] == "/usr/bin/osascript"
    assert "with administrator privileges" in command[-1]
    assert kwargs["env"] == {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}


def test_result_file_is_restricted_to_temp_directory(tmp_path, monkeypatch):
    temp_root = tmp_path / "temp"
    temp_root.mkdir()
    result_dir = temp_root / "netmon-capture"
    result_dir.mkdir()
    result_file = result_dir / "metadata.tsv"
    monkeypatch.setattr("backend.security.privileged_helper.tempfile.gettempdir", lambda: str(temp_root))

    _write_result_file(str(result_file), "metadata\trow\n")
    assert result_file.read_text(encoding="utf-8") == "metadata\trow\n"

    outside = tmp_path / "outside.tsv"
    with pytest.raises(ValueError, match="temporary directory"):
        _write_result_file(str(outside), "metadata")


def test_process_cleanup_terminates_and_waits_for_active_children(monkeypatch):
    class FakeProcess:
        returncode = None

        def poll(self):
            return self.returncode

        def terminate(self):
            self.terminated = True

        def wait(self, timeout=None):
            assert timeout == 2
            self.returncode = 0

    process = FakeProcess()
    monkeypatch.setattr(privileged_helper, "_active_processes", [process])

    privileged_helper._terminate_processes()

    assert process.terminated
    assert process.returncode == 0


def test_process_cleanup_kills_a_child_that_does_not_stop(monkeypatch):
    class StuckProcess:
        returncode = None
        wait_calls = 0

        def poll(self):
            return self.returncode

        def terminate(self):
            pass

        def wait(self, timeout=None):
            self.wait_calls += 1
            if self.wait_calls == 1:
                raise subprocess.TimeoutExpired("capture", timeout)
            self.returncode = 1

        def kill(self):
            self.killed = True

    process = StuckProcess()
    monkeypatch.setattr(privileged_helper, "_active_processes", [process])

    privileged_helper._terminate_processes()

    assert process.killed
    assert process.returncode == 1


def test_windows_timeout_waits_for_helper_to_exit():
    class FakeKernel32:
        def __init__(self):
            self.calls = []

        def TerminateProcess(self, process_handle, exit_code):
            self.calls.append(("terminate", process_handle, exit_code))
            return True

        def WaitForSingleObject(self, process_handle, timeout):
            self.calls.append(("wait", process_handle, timeout))
            return 0

    kernel32 = FakeKernel32()
    privileged_ops._terminate_windows_helper(kernel32, 123)

    assert kernel32.calls == [
        ("terminate", 123, 1),
        ("wait", 123, 5000),
    ]


def test_windows_timeout_reports_when_helper_will_not_terminate():
    class FakeKernel32:
        calls = []

        def TerminateProcess(self, _process_handle, _exit_code):
            self.calls.append((_process_handle, _exit_code))
            return False

    kernel32 = FakeKernel32()
    with pytest.raises(
        privileged_ops.PrivilegedOperationError,
        match="could not terminate",
    ):
        privileged_ops._terminate_windows_helper(kernel32, 123)
    assert kernel32.calls == [(123, 1)]


def test_discovery_scope_is_private_bounded_and_within_allowlist():
    assert validate_private_lan_subnets(
        ["192.168.10.0/25"],
        ["192.168.10.0/24"],
        [],
    ) == ["192.168.10.0/25"]

    with pytest.raises(HTTPException) as outside_scope:
        validate_private_lan_subnets(
            ["192.168.11.0/24"],
            ["192.168.10.0/24"],
            [],
        )
    assert outside_scope.value.status_code == 403

    with pytest.raises(HTTPException) as public_scope:
        validate_private_lan_subnets(
            ["8.8.8.0/24"],
            [],
            ["8.8.8.0/24"],
        )
    assert public_scope.value.status_code == 400

    with pytest.raises(HTTPException) as broad_scope:
        validate_private_lan_subnets(
            ["10.0.0.0/8"],
            ["10.0.0.0/8"],
            [],
        )
    assert broad_scope.value.status_code == 400
