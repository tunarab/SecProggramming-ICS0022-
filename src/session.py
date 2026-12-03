"""
session.py

A Session is the only way to hold an unlocked vault. It is created by a
successful login (users.py) and holds:
  * the username it was issued for
  * the AES key (SecretBytes) and the decrypted record index
  * an idle timer: after SESSION_IDLE_TIMEOUT without use, the key is wiped

lock() wipes the key, clears the records and marks the session dead. Every
vault operation goes through require_active(), so a locked or expired
session cannot be used for anything (fail-safe default).
"""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager

import config
from audit_log import log_event
from errors import SessionExpiredError
from secure_memory import SecretBytes
from storage import VaultHeader


class Session:
    def __init__(self, username: str, key: SecretBytes, header: VaultHeader, records: dict,
                 idle_timeout: float | None = None, clock=time.monotonic):
        self.username = username
        self.header = header
        self._key = key
        self._records = records
        self._clock = clock
        self._idle_timeout = config.SESSION_IDLE_TIMEOUT if idle_timeout is None else idle_timeout
        self._last_used = clock()
        self._locked = False
        self._mutex = threading.RLock()

    # -- state ----------------------------------------------------------------

    @property
    def locked(self) -> bool:
        return self._locked

    def is_idle_expired(self) -> bool:
        return (self._clock() - self._last_used) > self._idle_timeout

    def require_active(self) -> None:
        with self._mutex:
            if self._locked:
                raise SessionExpiredError("session is locked")
            if self.is_idle_expired():
                self.lock(reason="idle_timeout")
                raise SessionExpiredError("session expired")
            self._last_used = self._clock()

    # -- guarded access -------------------------------------------------------

    @contextmanager
    def key(self):
        """Use the key while holding the session mutex, so the auto-lock
        timer cannot wipe it in the middle of an operation."""
        with self._mutex:
            self.require_active()
            yield self._key

    @contextmanager
    def records(self):
        with self._mutex:
            self.require_active()
            yield self._records

    def replace_key(self, new_key: SecretBytes, new_header: VaultHeader) -> None:
        """Swap in a new key after a master password change; wipe the old one."""
        with self._mutex:
            self.require_active()
            old_key = self._key
            self._key = new_key
            self.header = new_header
            old_key.wipe()

    # -- shutdown ---------------------------------------------------------------

    def lock(self, reason: str = "user") -> None:
        with self._mutex:
            if self._locked:
                return
            self._key.wipe()
            self._records.clear()
            self._locked = True
        log_event("session_locked", user=self.username, reason=reason)

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *exc) -> None:
        self.lock(reason="closed")

    def __repr__(self) -> str:
        return f"<Session user={self.username!r} locked={self._locked}>"
