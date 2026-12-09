"""Helpers shared by service modules."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from cyberprofile.config import Settings

ProgressCallback = Callable[[str], None]


def build_session(settings: Settings) -> Any:
    """Create a ``requests`` session with the configured user agent."""
    import requests

    session = requests.Session()
    session.headers.update({"User-Agent": settings.effective_user_agent()})
    return session


def notify(progress: ProgressCallback | None, message: str) -> None:
    if progress:
        progress(message)


class Stopwatch:
    def __init__(self) -> None:
        self._start = time.monotonic()

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self._start
