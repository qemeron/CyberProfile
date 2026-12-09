"""Command-line entry point: ``python -m cyberprofile``."""

from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    from cyberprofile import __version__

    args = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(prog="cyberprofile", description="CyberProfile - authorized security assessment toolkit")
    parser.add_argument("--version", action="version", version=f"CyberProfile {__version__}")
    # Unknown arguments (e.g. Qt's -platform) are passed through to QApplication.
    _, qt_args = parser.parse_known_args(args)

    from cyberprofile.gui.app import run_app

    return run_app([sys.argv[0], *qt_args])


if __name__ == "__main__":
    raise SystemExit(main())
