"""Main window: sidebar navigation and stacked pages."""

from __future__ import annotations

from PySide6.QtGui import QIcon, QKeySequence, QShortcut
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QButtonGroup, QFrame, QHBoxLayout, QLabel, QMainWindow, QPushButton, QScrollArea,
                               QStackedWidget, QVBoxLayout, QWidget)

from cyberprofile import __version__
from cyberprofile.config import assets_dir
from cyberprofile.gui.context import AppContext
from cyberprofile.gui.pages.about_page import AboutPage
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.pages.cve_page import CvePage
from cyberprofile.gui.pages.dashboard_page import DashboardPage
from cyberprofile.gui.pages.email_page import EmailPage
from cyberprofile.gui.pages.osint_page import OsintPage
from cyberprofile.gui.pages.projects_page import ProjectsPage
from cyberprofile.gui.pages.reports_page import ReportsPage
from cyberprofile.gui.pages.scanner_page import ScannerPage
from cyberprofile.gui.pages.settings_page import SettingsPage
from cyberprofile.gui.pages.web_page import WebPage
from cyberprofile.gui.pages.image_intel_page import ImageIntelPage
from cyberprofile.gui.pages.threat_intel_page import ThreatIntelPage
from cyberprofile.gui.pages.attack_surface_page import AttackSurfacePage
from cyberprofile.gui.pages.network_map_page import NetworkMapPage
from cyberprofile.gui.pages.ai_assistant_page import AiAssistantPage
from cyberprofile.gui.pages.security_score_page import SecurityScorePage
from cyberprofile.gui.pages.log_analyzer_page import LogAnalyzerPage
from cyberprofile.gui.pages.phishing_page import PhishingPage
from cyberprofile.gui.pages.password_page import PasswordPage
from cyberprofile.gui.pages.file_analyzer_page import FileAnalyzerPage
from cyberprofile.gui.pages.evidence_page import EvidencePage
from cyberprofile.gui.pages.compare_audits_page import CompareAuditsPage
from cyberprofile.gui.pages.plugins_page import PluginsPage
from cyberprofile.gui.welcome import WelcomeDialog
from cyberprofile.gui.widgets import Toast, fade_in

NAV = [
    ("dashboard", "Dashboard", DashboardPage),
    ("projects", "Projects", ProjectsPage),
    ("osint", "OSINT", OsintPage),
    ("image", "Image Intelligence", ImageIntelPage),
    ("threat", "Threat Intelligence", ThreatIntelPage),
    ("attack", "Attack Surface", AttackSurfacePage),
    ("scanner", "Network Scanner", ScannerPage),
    ("network_map", "Network Mapper", NetworkMapPage),
    ("ai", "AI Assistant", AiAssistantPage),
    ("score", "Security Score", SecurityScorePage),
    ("email", "Email Intelligence", EmailPage),
    ("web", "Web Security", WebPage),
    ("cve", "CVE Intelligence", CvePage),
    ("logs", "Log Analyzer", LogAnalyzerPage),
    ("phishing", "Phishing Analyzer", PhishingPage),
    ("password", "Password Security", PasswordPage),
    ("file", "File Analyzer", FileAnalyzerPage),
    ("evidence", "Evidence Vault", EvidencePage),
    ("compare", "Compare Audits", CompareAuditsPage),
    ("plugins", "Plugins", PluginsPage),
    ("reports", "Reports", ReportsPage),
    ("settings", "Settings", SettingsPage),
    ("about", "About", AboutPage),
]


class MainWindow(QMainWindow):
    def __init__(self, ctx: AppContext) -> None:
        super().__init__()
        self.ctx = ctx
        self.setWindowTitle("CyberProfile")
        self.setMinimumSize(1100, 720)
        self.resize(1360, 840)
        icon = assets_dir() / "icon.svg"
        if icon.exists():
            self.setWindowIcon(QIcon(str(icon)))

        central = QWidget()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(232)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(0, 22, 0, 14)
        side.setSpacing(2)
        logo = QLabel("CYBERPROFILE")
        logo.setObjectName("Logo")
        logo.setContentsMargins(22, 0, 0, 0)
        tagline = QLabel("Security assessment toolkit")
        tagline.setObjectName("Muted")
        tagline.setContentsMargins(22, 0, 0, 14)
        side.addWidget(logo)
        side.addWidget(tagline)

        # The navigation list scrolls so that every entry stays readable on small screens.
        nav_host = QWidget()
        nav_host.setObjectName("NavHost")
        nav = QVBoxLayout(nav_host)
        nav.setContentsMargins(0, 0, 0, 0)
        nav.setSpacing(1)
        nav_scroll = QScrollArea()
        nav_scroll.setObjectName("NavScroll")
        nav_scroll.setWidgetResizable(True)
        nav_scroll.setFrameShape(QFrame.NoFrame)
        nav_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        nav_scroll.setWidget(nav_host)
        side.addWidget(nav_scroll, 1)

        self.stack = QStackedWidget()
        self.pages: dict[str, BasePage] = {}
        self.buttons: dict[str, QPushButton] = {}
        group = QButtonGroup(self)
        group.setExclusive(True)
        for index, (key, label, page_cls) in enumerate(NAV):
            button = QPushButton(label)
            button.setObjectName("Nav")
            button.setCheckable(True)
            button.setCursor(button.cursor())
            button.clicked.connect(lambda _=False, k=key: self.show_page(k))
            group.addButton(button)
            nav.addWidget(button)
            self.buttons[key] = button
            page = page_cls(ctx)
            self.pages[key] = page
            self.stack.addWidget(page)
            if index < 9:
                QShortcut(QKeySequence(f"Ctrl+{index + 1}"), self, activated=lambda k=key: self.show_page(k))
        nav.addStretch(1)
        version = QLabel(f"v{__version__}")
        version.setObjectName("Muted")
        version.setContentsMargins(22, 0, 0, 0)
        side.addWidget(version)

        outer.addWidget(sidebar)
        outer.addWidget(self.stack, 1)

        self.toast = Toast(central)
        ctx.toast_requested.connect(self.toast.show_message)
        ctx.navigate_requested.connect(self.show_page)
        self.show_page("dashboard")

    def show_page(self, key: str) -> None:
        page = self.pages.get(key)
        if page is None:
            return
        self.buttons[key].setChecked(True)
        self.stack.setCurrentWidget(page)
        page.on_show()
        fade_in(page, 200)

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(event)
        if self.toast.isVisible():
            self.toast.reposition()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt override
        for page in self.pages.values():
            page.wait_for_threads()
        self.ctx.db.close()
        super().closeEvent(event)

    def run_first_launch(self) -> bool:
        """Show the welcome dialog once. Returns False if the user declined."""
        settings = self.ctx.settings
        if settings.terms_accepted:
            return True
        dialog = WelcomeDialog(self)
        if dialog.exec() != WelcomeDialog.Accepted:
            return False
        settings.terms_accepted = True
        settings.first_run_done = True
        self.ctx.save_settings()
        return True

