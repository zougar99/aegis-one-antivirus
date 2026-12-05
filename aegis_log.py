"""Shared logging for best-effort code paths.

The app has many *intentionally* best-effort operations: probing optional
modules, reading a platform path that may not exist, closing a socket twice.
Those must never crash the UI. They must not vanish either — when something
goes wrong the user (and a bug report) needs a trace.

Usage inside an except block::

    except Exception:
        debug_exc("scan_orchestrator", "probe engine health")

`debug_exc` writes to ``logs/aegis-debug.log`` (rotating, 2 MB × 3) and mirrors
to stderr when ``AEGIS_DEBUG=1``. It never raises and never touches the network.
"""

from __future__ import annotations

import logging
import logging.handlers
import os
import sys
from typing import List, Optional

_LOGGER_NAME = "aegis"
_configured = False


def _log_path() -> str:
    base = os.path.dirname(os.path.abspath(__file__))
    log_dir = os.path.join(base, "logs")
    os.makedirs(log_dir, exist_ok=True)
    return os.path.join(log_dir, "aegis-debug.log")


def _configure() -> logging.Logger:
    global _configured
    logger = logging.getLogger(_LOGGER_NAME)
    if _configured:
        return logger
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    fmt = logging.Formatter(
        "%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    if not logger.handlers:
        try:
            fh = logging.handlers.RotatingFileHandler(
                _log_path(), maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
            )
            fh.setFormatter(fmt)
            logger.addHandler(fh)
        except Exception:
            # No writable location: a null handler keeps debug_exc from ever
            # being the reason the app fails.
            logger.addHandler(logging.NullHandler())
        if os.environ.get("AEGIS_DEBUG") == "1":
            sh = logging.StreamHandler(sys.stderr)
            sh.setFormatter(fmt)
            logger.addHandler(sh)
    _configured = True
    return logger


def debug_exc(component: str, action: str) -> None:
    """Log the current exception with context. Never raises."""
    try:
        _configure().debug("%s: %s failed", component, action, exc_info=True)
    except Exception:
        pass


def debug_msg(component: str, message: str) -> None:
    """Log a non-error diagnostic. Never raises."""
    try:
        _configure().debug("%s: %s", component, message)
    except Exception:
        pass


def debug_enabled() -> bool:
    return os.environ.get("AEGIS_DEBUG") == "1"


def log_path() -> str:
    return _log_path()


def tail(limit: int = 200) -> List[str]:
    """Return the last lines of the debug log (for the About diagnostics view)."""
    try:
        path = _log_path()
        if not os.path.isfile(path):
            return []
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.readlines()[-limit:]
    except Exception:
        return []
