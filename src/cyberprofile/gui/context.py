"""Shared application context passed to every page."""

from __future__ import annotations

from PySide6.QtCore import QObject, Signal

from cyberprofile.config import Settings, SettingsStore
from cyberprofile.db.session import Database
from cyberprofile.services.project_service import ProjectService


class AppContext(QObject):
    """Holds settings, database access and cross-page signals."""

    data_changed = Signal()
    toast_requested = Signal(str, str)
    navigate_requested = Signal(str)

    def __init__(self, store: SettingsStore, settings: Settings, db: Database, projects: ProjectService) -> None:
        super().__init__()
        self.store = store
        self.settings = settings
        self.db = db
        self.projects = projects

    def toast(self, message: str, kind: str = "info") -> None:
        self.toast_requested.emit(message, kind)

    def notify_changed(self) -> None:
        self.data_changed.emit()

    def navigate(self, key: str) -> None:
        self.navigate_requested.emit(key)

    def save_settings(self) -> None:
        self.store.save(self.settings)
