"""First-launch welcome and responsible-use acknowledgement."""

from __future__ import annotations

from PySide6.QtWidgets import QCheckBox, QDialog, QHBoxLayout, QLabel, QVBoxLayout

from cyberprofile import __version__
from cyberprofile.gui.widgets import muted, primary_button, secondary_button


class WelcomeDialog(QDialog):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Welcome to CyberProfile")
        self.setModal(True)
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 26, 28, 22)
        layout.setSpacing(12)
        title = QLabel("Welcome to CyberProfile")
        title.setObjectName("PageTitle")
        layout.addWidget(title)
        layout.addWidget(muted(f"Version {__version__} - a toolkit for authorized security assessments."))
        layout.addWidget(muted(
            "Before you start:\n\n"
            "  - Only assess systems you own or have explicit written permission to test.\n"
            "  - Active modules (Scanner, Web Security) ask for confirmation and respect each project's authorized scope.\n"
            "  - All data stays on this computer. Do not store passwords or personal data in notes or clients.\n"
            "  - CVE results are candidate matches, not confirmed vulnerabilities."))
        self.accept_box = QCheckBox("I understand and will only test systems I am authorized to assess.")
        layout.addWidget(self.accept_box)
        row = QHBoxLayout()
        row.addStretch(1)
        quit_btn = secondary_button("Quit")
        quit_btn.clicked.connect(self.reject)
        self.start_btn = primary_button("Get started")
        self.start_btn.setEnabled(False)
        self.start_btn.clicked.connect(self.accept)
        self.accept_box.toggled.connect(self.start_btn.setEnabled)
        row.addWidget(quit_btn)
        row.addWidget(self.start_btn)
        layout.addLayout(row)

