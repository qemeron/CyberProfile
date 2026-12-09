"""Background execution so network work never blocks the UI thread."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QThread, Signal

from cyberprofile.utils.errors import CyberProfileError

log = logging.getLogger("cyberprofile.worker")


class TaskThread(QThread):
    """Runs ``fn(progress)`` off the UI thread and reports the outcome via signals."""

    succeeded = Signal(object)
    failed = Signal(str)
    progress = Signal(str)

    def __init__(self, fn: Callable[[Callable[[str], None]], Any], parent=None) -> None:
        super().__init__(parent)
        self._fn = fn

    def run(self) -> None:
        try:
            outcome = self._fn(self.progress.emit)
        except CyberProfileError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:  # noqa: BLE001 - last line of defence for the UI
            log.exception("Unhandled error in background task")
            self.failed.emit(f"Unexpected error: {type(exc).__name__}: {exc}")
        else:
            self.succeeded.emit(outcome)
