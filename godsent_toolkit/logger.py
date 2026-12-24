"""
Shared logging setup for the toolkit.
Every command gets the same log format, the same log file location,
and respects --verbose / --quiet flags from the root CLI.
"""

import logging
import sys
from pathlib import Path

LOG_DIR = Path.home() / ".godsent_toolkit" / "logs"
LOG_FILE = LOG_DIR / "toolkit.log"

_LEVEL_MAP = {
    "quiet": logging.WARNING,
    "normal": logging.INFO,
    "verbose": logging.DEBUG,
}


def setup_logging(verbosity: str = "normal") -> logging.Logger:
    """
    Configure and return the root 'godsent_toolkit' logger.
    Logs to console (level depends on verbosity) and always to a
    rotating-ish log file at DEBUG level, so a run can be replayed
    even if the console was quiet.
    """
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("godsent_toolkit")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()  # avoid duplicate handlers if called twice

    console_level = _LEVEL_MAP.get(verbosity, logging.INFO)

    console_fmt = logging.Formatter("%(levelname)s: %(message)s")
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(console_level)
    console_handler.setFormatter(console_fmt)

    file_fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    )
    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(file_fmt)

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)

    return logger


def get_logger(name: str) -> logging.Logger:
    """Each command module calls this to get a namespaced child logger."""
    return logging.getLogger(f"godsent_toolkit.{name}")
