"""About page."""

from __future__ import annotations

import platform
import sys

from PySide6.QtWidgets import QLabel

from cyberprofile import __version__
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, muted


class AboutPage(BasePage):
    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, "About CyberProfile", "Professional toolkit for authorized security assessments.", parent)
        try:
            import PySide6
            qt_version = PySide6.__version__
        except Exception:  # noqa: BLE001
            qt_version = "unknown"

        info = Card("Version")
        info.body.addWidget(QLabel(f"CyberProfile {__version__}"))
        info.body.addWidget(muted(f"Python {sys.version.split()[0]} | PySide6 {qt_version} | {platform.platform()}"))
        self.root.addWidget(info)

        use = Card("Responsible use")
        use.body.addWidget(muted(
            "CyberProfile performs reconnaissance and non-destructive checks. Only assess systems you own or have explicit, "
            "written permission to test. Unauthorized scanning can be illegal. The tool refuses scans outside a project's "
            "authorized scope and never runs exploits, brute force, credential attacks or monitoring."))
        self.root.addWidget(use)

        data = Card("What is and is not collected")
        data.body.addWidget(muted(
            "Everything stays on this computer in a local SQLite database. No telemetry is sent. Network requests go only "
            "to the targets you enter and to public services: DNS resolvers, RDAP (rdap.org), crt.sh and the NVD API. "
            "Passwords and personal data are never stored."))
        self.root.addWidget(data)
        self.root.addStretch(1)
