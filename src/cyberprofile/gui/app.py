"""Application bootstrap."""

from __future__ import annotations

import logging
import sys

from cyberprofile.config import SettingsStore, data_dir
from cyberprofile.utils.logging_setup import setup_logging


def run_app(argv: list[str]) -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox

    from cyberprofile.db.session import Database
    from cyberprofile.gui.context import AppContext
    from cyberprofile.gui.main_window import MainWindow
    from cyberprofile.gui.theme import stylesheet
    from cyberprofile.services.project_service import ProjectService
    from cyberprofile.utils.errors import CyberProfileError

    app = QApplication(argv)
    app.setApplicationName("CyberProfile")
    app.setOrganizationName("CyberProfile")
    app.setStyleSheet(stylesheet())
    log = setup_logging(data_dir() / "logs", logging.INFO)

    try:
        store = SettingsStore()
        settings = store.load()
        db = Database(data_dir() / "cyberprofile.db")
    except (CyberProfileError, OSError) as exc:
        log.exception("Startup failure")
        QMessageBox.critical(None, "CyberProfile", f"The application could not start:\n\n{exc}")
        return 1

    ctx = AppContext(store, settings, db, ProjectService(db))
    window = MainWindow(ctx)
    window.show()
    if not window.run_first_launch():
        return 0
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(run_app(sys.argv))
