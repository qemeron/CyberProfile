"""Base class shared by all pages."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtWidgets import QLabel, QPushButton, QVBoxLayout, QWidget

from cyberprofile.core.authorization import check_in_scope
from cyberprofile.core.models import ModuleResult
from cyberprofile.gui.workers import TaskThread
from cyberprofile.gui.widgets import BusyBar
from cyberprofile.utils.errors import CyberProfileError


class BasePage(QWidget):
    """Title area, busy indicator and a helper to run work on a background thread."""

    def __init__(self, ctx, title: str, subtitle: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._threads: list[TaskThread] = []
        self.root = QVBoxLayout(self)
        self.root.setContentsMargins(28, 24, 28, 20)
        self.root.setSpacing(12)
        heading = QLabel(title)
        heading.setObjectName("PageTitle")
        self.root.addWidget(heading)
        if subtitle:
            sub = QLabel(subtitle)
            sub.setObjectName("Muted")
            sub.setWordWrap(True)
            self.root.addWidget(sub)
        self.busy_bar = BusyBar()
        self.status_label = QLabel("")
        self.status_label.setObjectName("Muted")
        self.root.addWidget(self.busy_bar)
        self.root.addWidget(self.status_label)

    # Hook called whenever the page becomes visible.
    def on_show(self) -> None:
        return None

    def run_task(self, fn: Callable[[Callable[[str], None]], Any], on_success: Callable[[Any], None],
                 buttons: list[QPushButton] | None = None) -> None:
        """Run ``fn(progress)`` in a thread; disable ``buttons`` and show the busy bar meanwhile."""
        buttons = buttons or []
        thread = TaskThread(fn, self)
        self._threads.append(thread)

        def finish() -> None:
            self.busy_bar.hide()
            for button in buttons:
                button.setEnabled(True)

        def succeeded(outcome: Any) -> None:
            finish()
            self.status_label.setText("")
            try:
                on_success(outcome)
            except CyberProfileError as exc:
                self.ctx.toast(str(exc), "error")

        def failed(message: str) -> None:
            finish()
            self.status_label.setText("")
            self.ctx.toast(message, "error")

        thread.progress.connect(self.status_label.setText)
        thread.succeeded.connect(succeeded)
        thread.failed.connect(failed)
        thread.finished.connect(lambda: self._threads.remove(thread) if thread in self._threads else None)
        thread.finished.connect(thread.deleteLater)
        self.busy_bar.show()
        for button in buttons:
            button.setEnabled(False)
        thread.start()

    def wait_for_threads(self, timeout_ms: int = 3000) -> None:
        for thread in list(self._threads):
            thread.wait(timeout_ms)

    def scope_for(self, project_id: int | None):
        return self.ctx.projects.scope_entries(project_id)

    def ensure_in_scope(self, target: str, project_id: int | None) -> None:
        check_in_scope(target, self.scope_for(project_id))

    def store_result(self, result: ModuleResult, project_id: int | None) -> None:
        """Persist a result to history (and its findings) and refresh dependent pages."""
        try:
            self.ctx.projects.save_result(result, project_id)
        except CyberProfileError as exc:
            self.ctx.toast(f"Result could not be saved: {exc}", "error")
            return
        self.ctx.notify_changed()
