"""
audit_log.py

Structured logging of security events, one JSON object per line, e.g.

  {"ts": "2026-11-25T18:02:11Z", "level": "WARNING", "event": "login_failure",
   "user": "alice", "reason": "bad_password", "failed_attempts": 2}

Rules:
  * Never log secrets. Field names that look secret (password, key, ...)
    are replaced with "[REDACTED]", and SecretBytes values are redacted too.
  * Never log entry names or site logins. Records are referred to by a
    random record_id, so the log does not reveal which accounts you have.
  * JSON encoding escapes newlines, so a crafted value cannot add a fake
    line to the log (log injection / log forging).
  * The log file is created with 0600 permissions and is never opened
    through a symlink (Week 3: symlink attacks on log files).
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import os
from datetime import datetime, timezone
from pathlib import Path

import config
from secure_memory import SecretBytes

LOGGER_NAME = "secpass.audit"
REDACTED = "[REDACTED]"
_SENSITIVE_WORDS = ("password", "passwd", "secret", "key", "token", "plaintext", "master")
_MAX_FIELD_LEN = 200

_logger = logging.getLogger(LOGGER_NAME)
_logger.addHandler(logging.NullHandler())
_logger.propagate = False


def _is_sensitive(field: str) -> bool:
    f = field.lower()
    return any(word in f for word in _SENSITIVE_WORDS)


def _clean(field: str, value):
    if isinstance(value, SecretBytes) or isinstance(value, (bytes, bytearray, memoryview)):
        return REDACTED
    if _is_sensitive(field):
        return REDACTED
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = str(value)
    if len(text) > _MAX_FIELD_LEN:
        text = text[:_MAX_FIELD_LEN] + "...(truncated)"
    return text


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "level": record.levelname,
            "event": _clean("event", record.getMessage()),
        }
        for field, value in getattr(record, "fields", {}).items():
            entry[field] = _clean(field, value)
        return json.dumps(entry, ensure_ascii=True, sort_keys=False)


class _SecureRotatingHandler(logging.handlers.RotatingFileHandler):
    """RotatingFileHandler that creates files as 0600 and refuses symlinks."""

    def _open(self):
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(self.baseFilename, flags, 0o600)
        return os.fdopen(fd, "a", encoding="utf-8")


def configure(data_dir: Path) -> Path:
    """Send audit events to <data_dir>/secpass.log. Returns the log path."""
    path = Path(data_dir) / config.LOG_FILE_NAME
    if path.is_symlink():
        raise OSError("refusing to log through a symlink")
    for h in list(_logger.handlers):
        _logger.removeHandler(h)
        h.close()
    handler = _SecureRotatingHandler(str(path), maxBytes=config.LOG_MAX_BYTES,
                                     backupCount=config.LOG_BACKUP_COUNT, delay=False)
    handler.setFormatter(JsonFormatter())
    _logger.addHandler(handler)
    _logger.setLevel(logging.INFO)
    return path


def shutdown() -> None:
    for h in list(_logger.handlers):
        _logger.removeHandler(h)
        h.close()
    _logger.addHandler(logging.NullHandler())


def log_event(event: str, level: int = logging.INFO, **fields) -> None:
    """Log one security event. `event` is a fixed snake_case name; extra
    keyword arguments become JSON fields (and go through redaction)."""
    # "%s" keeps the event text out of the format-string position
    _logger.log(level, "%s", event, extra={"fields": fields})
