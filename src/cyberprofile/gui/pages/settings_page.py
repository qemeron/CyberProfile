"""Settings page."""

from __future__ import annotations

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QDoubleSpinBox, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit, QScrollArea,
                               QSpinBox, QVBoxLayout, QWidget)

from cyberprofile.config import Settings, data_dir, default_user_agent
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, muted, primary_button, secondary_button
from cyberprofile.security.nmap_runner import find_nmap
from cyberprofile.utils.errors import CyberProfileError, DependencyError


class SettingsPage(BasePage):
    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, "Settings", "Configure network behaviour, integrations and storage.", parent)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        host = QWidget()
        column = QVBoxLayout(host)
        column.setContentsMargins(0, 0, 8, 0)
        column.setSpacing(12)

        network = Card("Network")
        form = QFormLayout()
        self.http_timeout = QSpinBox()
        self.http_timeout.setRange(2, 120)
        self.http_timeout.setSuffix(" s")
        self.dns_timeout = QDoubleSpinBox()
        self.dns_timeout.setRange(1.0, 60.0)
        self.dns_timeout.setSuffix(" s")
        self.user_agent = QLineEdit()
        self.user_agent.setPlaceholderText(default_user_agent())
        form.addRow("HTTP timeout", self.http_timeout)
        form.addRow("DNS timeout", self.dns_timeout)
        form.addRow("User agent", self.user_agent)
        network.body.addLayout(form)
        column.addWidget(network)

        api = Card("API keys & Integrations")
        api_form = QFormLayout()
        self.nvd_key = QLineEdit(); self.nvd_key.setEchoMode(QLineEdit.Password); self.nvd_key.setPlaceholderText("optional - NVD")
        self.vt_key = QLineEdit(); self.vt_key.setEchoMode(QLineEdit.Password); self.vt_key.setPlaceholderText("optional - VirusTotal")
        self.abuse_key = QLineEdit(); self.abuse_key.setEchoMode(QLineEdit.Password); self.abuse_key.setPlaceholderText("optional - AbuseIPDB")
        self.osint_contact = QLineEdit(); self.osint_contact.setPlaceholderText("optional contact email for public OSM/Nominatim etiquette")
        api_form.addRow("NVD API key", self.nvd_key)
        api_form.addRow("VirusTotal API key", self.vt_key)
        api_form.addRow("AbuseIPDB API key", self.abuse_key)
        api_form.addRow("OSINT contact email", self.osint_contact)
        api.body.addLayout(api_form)
        api.body.addWidget(muted("Keys are stored locally in settings (chmod 600 where supported). Env vars take precedence: NVD_API_KEY, VT_API_KEY, ABUSEIPDB_API_KEY, CYBERPROFILE_AI_API_KEY."))
        column.addWidget(api)

        ai = Card("AI Assistant")
        ai_form = QFormLayout()
        self.ai_provider = QLineEdit(); self.ai_provider.setPlaceholderText("openai_compatible | ollama | none")
        self.ai_base = QLineEdit(); self.ai_base.setPlaceholderText("https://api.openai.com/v1 or http://localhost:11434")
        self.ai_model = QLineEdit(); self.ai_model.setPlaceholderText("model name")
        self.ai_key = QLineEdit(); self.ai_key.setEchoMode(QLineEdit.Password); self.ai_key.setPlaceholderText("AI API key (if needed)")
        from PySide6.QtWidgets import QCheckBox
        self.ai_allow = QCheckBox("Allow sending selected report context to AI (explicit opt-in)")
        ai_form.addRow("Provider", self.ai_provider)
        ai_form.addRow("Base URL", self.ai_base)
        ai_form.addRow("Model", self.ai_model)
        ai_form.addRow("API key", self.ai_key)
        ai_form.addRow("", self.ai_allow)
        ai.body.addLayout(ai_form)
        ai.body.addWidget(muted("AI is optional. No data is sent unless opt-in is enabled. The assistant must not invent evidence."))
        column.addWidget(ai)

        scanner = Card("Scanner")
        scan_form = QFormLayout()
        self.nmap_path = QLineEdit()
        self.nmap_path.setPlaceholderText("auto-detect from PATH")
        self.nmap_status = QLabel("")
        detect = secondary_button("Check Nmap")
        detect.clicked.connect(self.check_nmap)
        nmap_row = QHBoxLayout()
        nmap_row.addWidget(self.nmap_path, 1)
        nmap_row.addWidget(detect)
        self.nmap_timeout = QSpinBox()
        self.nmap_timeout.setRange(30, 7200)
        self.nmap_timeout.setSuffix(" s")
        self.max_hosts = QSpinBox()
        self.max_hosts.setRange(1, 1024)
        scan_form.addRow("Nmap executable", nmap_row)
        scan_form.addRow("", self.nmap_status)
        scan_form.addRow("Scan timeout", self.nmap_timeout)
        scan_form.addRow("Max hosts per scan", self.max_hosts)
        scanner.body.addLayout(scan_form)
        column.addWidget(scanner)

        storage = Card("Storage")
        storage_form = QFormLayout()
        self.export_dir = QLineEdit()
        self.export_dir.setPlaceholderText("default: your home folder")
        browse = secondary_button("Browse...")
        browse.clicked.connect(self.browse_export)
        export_row = QHBoxLayout()
        export_row.addWidget(self.export_dir, 1)
        export_row.addWidget(browse)
        storage_form.addRow("Export folder", export_row)
        storage.body.addLayout(storage_form)
        location = QLabel(f"Data folder: {data_dir()}")
        location.setTextInteractionFlags(location.textInteractionFlags() | location.textInteractionFlags().TextSelectableByMouse)
        storage.body.addWidget(location)
        open_btn = secondary_button("Open data folder")
        open_btn.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(data_dir()))))
        storage.body.addWidget(open_btn)
        storage.body.addWidget(muted("The database and settings are private to your user account (mode 0600/0700) but "
                                     "are not encrypted. Use full-disk encryption for sensitive engagements."))
        column.addWidget(storage)
        column.addStretch(1)
        scroll.setWidget(host)
        self.root.addWidget(scroll, 1)

        buttons = QHBoxLayout()
        save = primary_button("Save settings")
        save.clicked.connect(self.save)
        reset = secondary_button("Reset to defaults")
        reset.clicked.connect(self.reset)
        buttons.addStretch(1)
        buttons.addWidget(reset)
        buttons.addWidget(save)
        self.root.addLayout(buttons)
        self.load()

    def load(self) -> None:
        s = self.ctx.settings
        self.http_timeout.setValue(s.http_timeout)
        self.dns_timeout.setValue(s.dns_timeout)
        self.user_agent.setText(s.user_agent)
        self.nvd_key.setText(s.nvd_api_key)
        self.vt_key.setText(getattr(s, 'virustotal_api_key', ''))
        self.abuse_key.setText(getattr(s, 'abuseipdb_api_key', ''))
        self.osint_contact.setText(getattr(s, 'osint_contact_email', ''))
        self.ai_provider.setText(getattr(s, 'ai_provider', 'openai_compatible'))
        self.ai_base.setText(getattr(s, 'ai_base_url', ''))
        self.ai_model.setText(getattr(s, 'ai_model', ''))
        self.ai_key.setText(getattr(s, 'ai_api_key', ''))
        self.ai_allow.setChecked(bool(getattr(s, 'ai_allow_data', False)))
        self.nmap_path.setText(s.nmap_path)
        self.nmap_timeout.setValue(s.nmap_timeout)
        self.max_hosts.setValue(s.max_scan_hosts)
        self.export_dir.setText(s.export_dir)

    def on_show(self) -> None:
        self.check_nmap()

    def check_nmap(self) -> None:
        try:
            self.nmap_status.setText(f"Found: {find_nmap(self.nmap_path.text().strip())}")
            self.nmap_status.setStyleSheet("color: #34D399;")
        except DependencyError as exc:
            self.nmap_status.setText(str(exc))
            self.nmap_status.setStyleSheet("color: #F87171;")

    def browse_export(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Choose export folder", self.export_dir.text() or "")
        if folder:
            self.export_dir.setText(folder)

    def save(self) -> None:
        s = self.ctx.settings
        s.http_timeout = self.http_timeout.value()
        s.dns_timeout = self.dns_timeout.value()
        s.user_agent = self.user_agent.text()
        s.nvd_api_key = self.nvd_key.text()
        s.virustotal_api_key = self.vt_key.text()
        s.abuseipdb_api_key = self.abuse_key.text()
        s.osint_contact_email = self.osint_contact.text()
        s.ai_provider = self.ai_provider.text().strip() or 'none'
        s.ai_base_url = self.ai_base.text().strip()
        s.ai_model = self.ai_model.text().strip()
        s.ai_api_key = self.ai_key.text()
        s.ai_allow_data = self.ai_allow.isChecked()
        s.nmap_path = self.nmap_path.text()
        s.nmap_timeout = self.nmap_timeout.value()
        s.max_scan_hosts = self.max_hosts.value()
        s.export_dir = self.export_dir.text()
        try:
            self.ctx.save_settings()
        except (CyberProfileError, OSError) as exc:
            self.ctx.toast(f"Settings could not be saved: {exc}", "error")
            return
        self.load()
        self.ctx.toast("Settings saved.", "success")

    def reset(self) -> None:
        defaults = Settings()
        s = self.ctx.settings
        for name in ("http_timeout", "dns_timeout", "nmap_timeout", "max_scan_hosts", "nmap_path", "user_agent",
                     "export_dir", "nvd_api_key"):
            setattr(s, name, getattr(defaults, name))
        self.load()
        self.ctx.toast("Defaults restored. Click Save to keep them.", "info")
