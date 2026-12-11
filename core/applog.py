"""Application logging.

Technical detail goes to ``storage/logs/forensix.log``; the UI receives short,
non-sensitive explanations.  Logs are local only and are never uploaded.
"""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

import config

_configured = False


def setup_logging() -> logging.Logger:
    global _configured
    logger = logging.getLogger("forensix")
    if _configured:
        return logger
    config.LOGS_DIR.mkdir(parents=True, exist_ok=True)
    logger.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)sZ %(levelname)s %(name)s %(message)s", datefmt="%Y-%m-%dT%H:%M:%S")

    file_handler = RotatingFileHandler(
        config.LOGS_DIR / "forensix.log", maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8"
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    if not logger.handlers or all(not isinstance(h, logging.StreamHandler) for h in logger.handlers):
        stream = logging.StreamHandler()
        stream.setFormatter(formatter)
        stream.setLevel(logging.WARNING)
        logger.addHandler(stream)

    _configured = True
    return logger


def get_logger(name: str = "forensix") -> logging.Logger:
    setup_logging()
    return logging.getLogger(name)


def log_exception(message: str, exc: BaseException | None = None, **context) -> None:
    logger = get_logger()
    logger.error("%s | context=%s | error=%s", message, context, exc or "", exc_info=bool(exc))


def friendly_error(exc: BaseException, action: str = "The operation") -> str:
    """Map common failures to a short explanation without absolute paths."""
    if isinstance(exc, PermissionError):
        return f"{action} could not complete because access was denied."
    if isinstance(exc, FileNotFoundError):
        return f"{action} could not complete because a required file was not found."
    if isinstance(exc, IsADirectoryError):
        return f"{action} expected a file but received a folder."
    if isinstance(exc, MemoryError):
        return f"{action} ran out of memory. Try a smaller file or close other applications."
    if isinstance(exc, OSError) and getattr(exc, "errno", None) == 28:
        return f"{action} could not complete because the disk is full."
    return f"{action} failed: {exc.__class__.__name__}. Technical details were written to the local log."
