"""CLI entrypoint for the Netmon_UI PyQt5 desktop application."""

from __future__ import annotations

import argparse

from desktop.application import run_desktop


def main() -> int:
    parser = argparse.ArgumentParser(description="Netmon_UI Desktop Application")
    parser.add_argument(
        "--skip-login",
        action="store_true",
        help="Open main window without prompt (useful for UI inspection)",
    )
    args = parser.parse_args()
    return run_desktop(skip_login=args.skip_login)


if __name__ == "__main__":
    raise SystemExit(main())
