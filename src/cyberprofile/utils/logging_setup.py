"""Logging configuration (rotating file in the data folder + stderr)."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

LOGGER_NAME = "cyberprofile"


def setup_logging(log_dir: Path | str, level: int = logging.INFO) -> logging.Logger:
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level)
    if getattr(logger, "_cyberprofile_configured", False):
        return logger
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    console = logging.StreamHandler()
    console.setFormatter(fmt)
    console.setLevel(logging.WARNING)
    logger.addHandler(console)
    try:
        path = Path(log_dir)
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        handler = RotatingFileHandler(path / "cyberprofile.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    except OSError as exc:
        logger.warning("File logging disabled: %s", exc)
    logger._cyberprofile_configured = True  # type: ignore[attr-defined]
    return logger
