"""Per-operation OS authorization for narrowly scoped privileged work."""

from __future__ import annotations

import ctypes
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional

from backend.security.privileged_helper import (
    _trusted_binary,
    validate_capture_request,
)


class PrivilegedOperationError(RuntimeError):
    """A restricted OS-authorized operation could not be completed."""


class AuthorizationCancelled(PrivilegedOperationError):
    """The user declined an operating-system authorization prompt."""


_LINUX_HELPER = Path("/usr/libexec/netmon-ui/privileged-helper")
_LINUX_POLICY = Path(
    "/usr/share/polkit-1/actions/org.netmonui.privileged.policy"
)
_MACOS_HELPER = Path(
    "/Library/PrivilegedHelperTools/org.netmonui.privileged-helper"
)
_WINDOWS_HELPER_NAME = "NetmonPrivilegedHelper.exe"


def _in_container() -> bool:
    return os.getenv("NETMON_CONTAINER_MODE", "").strip().lower() in {
        "1",
        "true",
        "yes",
    } or Path("/.dockerenv").exists()


def _secure_system_file(path: Path) -> bool:
    try:
        resolved = path.resolve(strict=True)
        metadata = resolved.stat()
    except OSError:
        return False
    if not resolved.is_file():
        return False
    if os.name == "nt":
        return True
    if metadata.st_uid != 0 or metadata.st_mode & 0o022:
        return False
    for parent in resolved.parents:
        try:
            parent_stat = parent.stat()
        except OSError:
            return False
        if parent_stat.st_uid != 0 or parent_stat.st_mode & 0o022:
            return False
    return True


def _windows_program_files() -> Path:
    buffer = ctypes.create_unicode_buffer(32768)
    result = ctypes.windll.shell32.SHGetFolderPathW(None, 0x26, None, 0, buffer)
    if result != 0:
        raise PrivilegedOperationError("Unable to locate the trusted application install directory")
    return Path(buffer.value)


def _helper_path() -> Optional[Path]:
    if sys.platform == "linux":
        return _LINUX_HELPER if _secure_system_file(_LINUX_HELPER) else None
    if sys.platform == "darwin":
        return _MACOS_HELPER if _secure_system_file(_MACOS_HELPER) else None
    if sys.platform == "win32":
        helper = _windows_program_files() / "Netmon_UI" / _WINDOWS_HELPER_NAME
        return helper if helper.is_file() else None
    return None


def capture_supported() -> tuple[bool, str]:
    if _in_container():
        return False, "Per-operation host authorization is unavailable inside Docker."
    helper = _helper_path()
    if helper is None:
        return False, "The trusted Netmon_UI privileged helper is not installed."
    if sys.platform == "linux" and (
        not Path("/usr/bin/pkexec").is_file() or not _LINUX_POLICY.is_file()
    ):
        return False, "Polkit and its Netmon_UI authorization policy are required."
    if sys.platform == "darwin" and not Path("/usr/bin/osascript").is_file():
        return False, "macOS native authorization is unavailable."
    if sys.platform == "win32":
        try:
            _trusted_binary("dumpcap")
            _trusted_binary("tshark")
        except RuntimeError as exc:
            return False, str(exc)
        return True, ""
    if sys.platform not in {"linux", "darwin"}:
        return False, "Per-operation authorization is unsupported on this platform."
    try:
        _trusted_binary("dumpcap")
        _trusted_binary("tshark")
    except RuntimeError as exc:
        return False, str(exc)
    return True, ""


def _safe_gui_environment() -> dict[str, str]:
    allowed = (
        "LANG",
        "LC_ALL",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
    )
    environment = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
    environment.update(
        {name: os.environ[name] for name in allowed if os.environ.get(name)}
    )
    return environment


def _run_linux(
    helper: Path,
    interface: str,
    duration_seconds: int,
    capture_filter: str,
) -> str:
    pkexec = Path("/usr/bin/pkexec")
    command = [
        str(pkexec),
        str(helper),
        "capture-metadata",
        "--interface",
        interface,
        "--duration",
        str(duration_seconds),
        "--capture-filter",
        capture_filter,
    ]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=duration_seconds + 20,
            env=_safe_gui_environment(),
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise PrivilegedOperationError("The authorized capture timed out.") from exc
    except OSError as exc:
        raise PrivilegedOperationError("Unable to start the Polkit authorization helper.") from exc
    if result.returncode == 126:
        raise AuthorizationCancelled("System authorization was canceled or rejected.")
    if result.returncode == 127:
        raise PrivilegedOperationError("The restricted helper could not be started.")
    if result.returncode:
        message = (result.stderr or "The operating system denied packet capture.").strip()
        raise PrivilegedOperationError(message[:500])
    return result.stdout


def _run_macos(
    helper: Path,
    interface: str,
    duration_seconds: int,
    capture_filter: str,
) -> str:
    command = shlex.join(
        [
            str(helper),
            "capture-metadata",
            "--interface",
            interface,
            "--duration",
            str(duration_seconds),
            "--capture-filter",
            capture_filter,
        ]
    )
    applescript_command = command.replace("\\", "\\\\").replace('"', '\\"')
    script = f'do shell script "{applescript_command}" with administrator privileges'
    try:
        result = subprocess.run(
            ["/usr/bin/osascript", "-e", script],
            capture_output=True,
            text=True,
            timeout=duration_seconds + 20,
            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise PrivilegedOperationError("The authorized capture timed out.") from exc
    except OSError as exc:
        raise PrivilegedOperationError("Unable to start macOS authorization.") from exc
    if result.returncode:
        detail = (result.stderr or "").lower()
        if "user canceled" in detail or "user cancelled" in detail or "-128" in detail:
            raise AuthorizationCancelled("System authorization was canceled or rejected.")
        raise PrivilegedOperationError(
            (result.stderr or "macOS denied packet capture.").strip()[:500]
        )
    return result.stdout.replace("\r", "\n")


class _ShellExecuteInfo(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_ulong),
        ("fMask", ctypes.c_ulong),
        ("hwnd", ctypes.c_void_p),
        ("lpVerb", ctypes.c_wchar_p),
        ("lpFile", ctypes.c_wchar_p),
        ("lpParameters", ctypes.c_wchar_p),
        ("lpDirectory", ctypes.c_wchar_p),
        ("nShow", ctypes.c_int),
        ("hInstApp", ctypes.c_void_p),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", ctypes.c_wchar_p),
        ("hkeyClass", ctypes.c_void_p),
        ("dwHotKey", ctypes.c_ulong),
        ("hIcon", ctypes.c_void_p),
        ("hProcess", ctypes.c_void_p),
    ]


def _terminate_windows_helper(kernel32: Any, process_handle: object) -> None:
    if not kernel32.TerminateProcess(process_handle, 1):
        raise PrivilegedOperationError(
            "Windows could not terminate the timed-out capture helper."
        )
    if kernel32.WaitForSingleObject(process_handle, 5000) != 0:
        raise PrivilegedOperationError(
            "Windows did not confirm termination of the capture helper."
        )


def _run_windows(
    helper: Path,
    interface: str,
    duration_seconds: int,
    capture_filter: str,
) -> str:
    with tempfile.TemporaryDirectory(prefix="netmon-capture-") as directory:
        output_file = Path(directory) / "metadata.tsv"
        arguments = [
            "capture-metadata",
            "--interface",
            interface,
            "--duration",
            str(duration_seconds),
            "--capture-filter",
            capture_filter,
            "--result-file",
            str(output_file),
        ]
        info = _ShellExecuteInfo()
        info.cbSize = ctypes.sizeof(info)
        info.fMask = 0x00000040
        info.lpVerb = "runas"
        info.lpFile = str(helper)
        info.lpParameters = subprocess.list2cmdline(arguments)
        info.nShow = 0

        shell32 = ctypes.windll.shell32
        kernel32 = ctypes.windll.kernel32
        ctypes.set_last_error(0)
        if not shell32.ShellExecuteExW(ctypes.byref(info)):
            error_code = ctypes.get_last_error()
            if error_code == 1223:
                raise AuthorizationCancelled("Windows authorization was canceled.")
            raise PrivilegedOperationError(
                f"Windows could not start the restricted helper (error {error_code})."
            )
        try:
            wait_result = kernel32.WaitForSingleObject(
                info.hProcess,
                (duration_seconds + 20) * 1000,
            )
            if wait_result == 0x00000102:
                _terminate_windows_helper(kernel32, info.hProcess)
                raise PrivilegedOperationError("The authorized capture timed out.")
            if wait_result != 0:
                raise PrivilegedOperationError("Unable to wait for the capture helper.")
            exit_code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(
                info.hProcess,
                ctypes.byref(exit_code),
            ):
                raise PrivilegedOperationError("Unable to read the helper result.")
            if exit_code.value:
                raise PrivilegedOperationError("The restricted capture helper failed.")
        finally:
            kernel32.CloseHandle(info.hProcess)
        try:
            return output_file.read_text(encoding="utf-8")
        except OSError as exc:
            raise PrivilegedOperationError("The helper returned no metadata result.") from exc


def capture_metadata(
    interface: str,
    duration_seconds: int,
    capture_filter: str = "",
) -> str:
    validate_capture_request(interface, duration_seconds, capture_filter)
    if _in_container():
        raise PrivilegedOperationError(
            "Host OS authorization cannot be requested from inside Docker."
        )
    helper = _helper_path()
    if helper is None:
        raise PrivilegedOperationError(
            "The trusted Netmon_UI privileged helper is not installed."
        )
    if sys.platform == "linux":
        return _run_linux(helper, interface, duration_seconds, capture_filter)
    if sys.platform == "darwin":
        return _run_macos(helper, interface, duration_seconds, capture_filter)
    if sys.platform == "win32":
        return _run_windows(helper, interface, duration_seconds, capture_filter)
    raise PrivilegedOperationError(
        "Per-operation authorization is unsupported on this platform."
    )
