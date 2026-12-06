"""Restricted helper entry point for short, metadata-only packet captures."""

from __future__ import annotations

import argparse
import os
import re
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional, Sequence


_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_{}:.\\-]{1,128}$")
_MAX_FILTER_LENGTH = 256
_MAX_CAPTURE_PACKETS = 1000
_MAX_SNAPLEN = 128
_TSHARK_FIELDS = (
    "frame.time_epoch",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "_ws.col.Protocol",
    "tcp.srcport",
    "udp.srcport",
    "tcp.dstport",
    "udp.dstport",
    "frame.len",
    "dns.qry.name",
    "dns.qry.type",
)
_active_processes: list[subprocess.Popen] = []


def validate_capture_request(interface: str, duration_seconds: int, capture_filter: str) -> None:
    if not isinstance(interface, str) or not _INTERFACE_RE.fullmatch(interface):
        raise ValueError("Invalid capture interface")
    if interface.lower() == "any":
        raise ValueError("Choose one specific capture interface")
    if type(duration_seconds) is not int or not 2 <= duration_seconds <= 20:
        raise ValueError("Capture duration must be between 2 and 20 seconds")
    if not isinstance(capture_filter, str):
        raise ValueError("Invalid capture filter")
    if len(capture_filter) > _MAX_FILTER_LENGTH:
        raise ValueError("Capture filter is too long")
    if any(ord(char) < 32 or ord(char) > 126 for char in capture_filter):
        raise ValueError("Capture filter must contain printable ASCII only")


def _trusted_binary(name: str) -> Path:
    if sys.platform == "linux":
        candidates = [Path("/usr/bin") / name]
    elif sys.platform == "darwin":
        candidates = [Path("/Applications/Wireshark.app/Contents/MacOS") / name]
    elif sys.platform == "win32":
        import ctypes

        buffer = ctypes.create_unicode_buffer(32768)
        if ctypes.windll.shell32.SHGetFolderPathW(None, 0x26, None, 0, buffer) != 0:
            raise RuntimeError("Unable to locate the trusted Wireshark installation")
        program_files = buffer.value
        candidates = [Path(program_files) / "Wireshark" / f"{name}.exe"]
    else:
        raise RuntimeError("Privileged packet capture is unsupported on this platform")

    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=True)
            stat_result = resolved.stat()
        except OSError:
            continue
        if not resolved.is_file():
            continue
        if os.name == "nt":
            trusted_root = Path(program_files).resolve()
            if trusted_root not in resolved.parents:
                continue
        elif stat_result.st_uid != 0 or stat_result.st_mode & 0o022:
            continue
        return resolved
    raise RuntimeError(f"Trusted {name} executable not found in a system installation")


def _listed_interfaces(dumpcap: Path) -> set[str]:
    result = subprocess.run(
        [str(dumpcap), "-D"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if result.returncode:
        raise RuntimeError("Unable to enumerate capture interfaces")
    interfaces = set()
    for line in result.stdout.splitlines():
        match = re.match(r"^\s*\d+\.\s+([^\s(]+)", line)
        if match:
            interfaces.add(match.group(1))
    return interfaces


def _terminate_processes() -> None:
    for process in reversed(_active_processes):
        if process.poll() is None:
            try:
                process.terminate()
            except OSError:
                continue
    for process in reversed(_active_processes):
        if process.poll() is None:
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def _on_termination(_signum: int, _frame: object) -> None:
    _terminate_processes()
    raise SystemExit(128 + _signum)


def capture_metadata(
    interface: str,
    duration_seconds: int,
    capture_filter: str,
) -> str:
    validate_capture_request(interface, duration_seconds, capture_filter)
    if os.name != "nt" and os.geteuid() != 0:
        raise PermissionError("The restricted capture helper must be OS-authorized")

    dumpcap = _trusted_binary("dumpcap")
    tshark = _trusted_binary("tshark")
    if interface not in _listed_interfaces(dumpcap):
        raise ValueError("The selected interface is not available")

    dumpcap_args = [
        str(dumpcap),
        "-q",
        "-i",
        interface,
        "-a",
        f"duration:{duration_seconds}",
        "-c",
        str(_MAX_CAPTURE_PACKETS),
        "-s",
        str(_MAX_SNAPLEN),
        "-w",
        "-",
    ]
    if capture_filter:
        dumpcap_args.extend(["-f", capture_filter])

    tshark_args = [str(tshark), "-r", "-", "-n", "-T", "fields"]
    for field in _TSHARK_FIELDS:
        tshark_args.extend(["-e", field])

    old_handlers = {}
    for signum in (signal.SIGTERM, signal.SIGINT):
        old_handlers[signum] = signal.signal(signum, _on_termination)

    try:
        dumper = subprocess.Popen(
            dumpcap_args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        _active_processes.append(dumper)
        decoder = subprocess.Popen(
            tshark_args,
            stdin=dumper.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        _active_processes.append(decoder)
        if dumper.stdout:
            dumper.stdout.close()
        try:
            output, decoder_error = decoder.communicate(timeout=duration_seconds + 10)
        except subprocess.TimeoutExpired:
            _terminate_processes()
            raise TimeoutError("Metadata capture timed out")
        dumper.wait(timeout=3)
        dumper_error = dumper.stderr.read() if dumper.stderr else b""
        if dumper.returncode or decoder.returncode:
            error = (decoder_error or dumper_error).decode("utf-8", errors="replace")
            raise RuntimeError(error.strip()[:500] or "Metadata capture failed")
        if len(output) > 2_000_000:
            raise RuntimeError("Metadata output exceeded the capture limit")
        return output.decode("utf-8", errors="replace")
    finally:
        _terminate_processes()
        _active_processes.clear()
        for signum, handler in old_handlers.items():
            signal.signal(signum, handler)


def _is_windows_admin() -> bool:
    import ctypes

    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def _write_result_file(path: str, output: str) -> None:
    requested = Path(path)
    temp_root = Path(tempfile.gettempdir()).resolve()
    try:
        resolved_parent = requested.parent.resolve(strict=True)
    except OSError as exc:
        raise ValueError("Invalid temporary result directory") from exc
    if temp_root not in resolved_parent.parents:
        raise ValueError("Result files must remain in the caller's temporary directory")
    with requested.open("x", encoding="utf-8", newline="") as result_file:
        result_file.write(output)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="netmon-privileged-helper")
    parser.add_argument("operation", choices=("capture-metadata",))
    parser.add_argument("--interface", required=True)
    parser.add_argument("--duration", required=True, type=int)
    parser.add_argument("--capture-filter", default="")
    parser.add_argument("--result-file")
    args = parser.parse_args(argv)

    try:
        if os.name == "nt":
            if not _is_windows_admin():
                raise PermissionError("The OS did not authorize the restricted helper")
        elif os.geteuid() != 0:
            raise PermissionError("The OS did not authorize the restricted helper")
        output = capture_metadata(args.interface, args.duration, args.capture_filter)
        if args.result_file:
            _write_result_file(args.result_file, output)
        else:
            sys.stdout.write(output)
        return 0
    except (
        OSError,
        RuntimeError,
        TimeoutError,
        ValueError,
        subprocess.SubprocessError,
    ) as exc:
        print(str(exc)[:500], file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
