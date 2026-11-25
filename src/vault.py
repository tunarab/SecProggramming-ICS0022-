"""
vault.py  (record operations + access control)

Every record operation is checked in three steps before it runs
("complete mediation" from the Week 2 design principles):

  1. the session is still active (not locked, not idle-expired)
  2. the session's user is the owner of this vault
  3. the record being touched belongs to the session's user

Passwords inside the vault are encrypted a second time, per record, with
the record's owner and id as associated data. While the vault is unlocked,
names/logins/URLs are in memory, but each password stays encrypted until
someone explicitly asks to reveal it. It is then decrypted into a
SecretBytes buffer that the caller wipes right after printing.
"""

from __future__ import annotations

import functools
import json
import logging
import secrets
import string
from datetime import datetime, timezone
from pathlib import Path

import config
from audit_log import log_event
from crypto_utils import InvalidTag, decrypt, encrypt
from errors import (AccessDeniedError, RecordExistsError, RecordNotFoundError,
                    ValidationError, VaultIntegrityError)
from secure_memory import SecretBytes
from session import Session
from storage import VaultBlob, b64d, b64e, user_file, write_vault_file
from validation import (validate_entry_name, validate_generated_length, validate_login,
                        validate_url)

GENERATOR_ALPHABET = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{};:,.?"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _entry_aad(owner: str, record_id: str) -> bytes:
    return f"secpass/v2/entry|{owner}|{record_id}".encode("utf-8")


def generate_password(length: int = 20) -> SecretBytes:
    """Random password built directly inside a SecretBytes buffer, so the
    full password never exists as a normal Python string."""
    length = validate_generated_length(length)
    out = SecretBytes(length)
    buf = out.buffer
    for i in range(length):
        buf[i] = ord(secrets.choice(GENERATOR_ALPHABET))
    return out


def mediated(action: str):
    """Decorator: run the session/owner checks before the operation."""
    def wrap(fn):
        @functools.wraps(fn)
        def inner(self: "Vault", *args, **kwargs):
            self._authorize(action)
            return fn(self, *args, **kwargs)
        return inner
    return wrap


class Vault:
    def __init__(self, session: Session, data_dir: Path):
        self.session = session
        self.owner = session.header.owner
        self.path = user_file(Path(data_dir), self.owner, ".vault")

    # -- access control ------------------------------------------------------------

    def _deny(self, action: str, reason: str, record_id: str | None = None):
        log_event("access_denied", logging.WARNING, user=self.session.username,
                  action=action, reason=reason, record_id=record_id)
        raise AccessDeniedError(reason)

    def _authorize(self, action: str) -> None:
        self.session.require_active()                     # 1
        if self.session.username != self.owner:           # 2
            self._deny(action, "not_vault_owner")

    def _find(self, records: dict, name: str, action: str) -> tuple[str, dict]:
        wanted = validate_entry_name(name).casefold()
        for rid, rec in records.items():
            if rec["name"].casefold() == wanted:
                if rec["owner"] != self.session.username:  # 3
                    self._deny(action, "not_record_owner", rid)
                return rid, rec
        raise RecordNotFoundError("no such record")

    # -- persistence -----------------------------------------------------------------

    def _save(self) -> None:
        with self.session.key() as key, self.session.records() as records:
            index = json.dumps({"records": records}, sort_keys=True).encode("utf-8")
            nonce, ciphertext = encrypt(key, index, self.session.header.aad())
        write_vault_file(self.path, VaultBlob(self.session.header, nonce, ciphertext))

    def _seal_password(self, record_id: str, password: SecretBytes) -> tuple[str, str]:
        with self.session.key() as key:
            nonce, ct = encrypt(key, password.buffer, _entry_aad(self.owner, record_id))
        return b64e(nonce), b64e(ct)

    # -- record operations -------------------------------------------------------------

    @mediated("add")
    def add(self, name: str, password: SecretBytes, login: str | None = None, url: str | None = None) -> str:
        name = validate_entry_name(name)
        login = validate_login(login)
        url = validate_url(url)
        if not password:
            raise ValidationError(user_message="Password cannot be empty.")
        with self.session.records() as records:
            if len(records) >= config.MAX_RECORDS:
                raise ValidationError(user_message="The vault is full.")
            if any(r["name"].casefold() == name.casefold() for r in records.values()):
                raise RecordExistsError("duplicate name")
            rid = secrets.token_hex(8)
            pw_nonce, pw_ct = self._seal_password(rid, password)
            stamp = _now()
            records[rid] = {"owner": self.session.username, "name": name, "login": login, "url": url,
                            "created": stamp, "updated": stamp, "pw_nonce": pw_nonce, "pw_ct": pw_ct}
        self._save()
        log_event("record_added", user=self.session.username, record_id=rid)
        return rid

    @mediated("list")
    def list_names(self) -> list[str]:
        with self.session.records() as records:
            names = sorted((r["name"] for r in records.values()
                            if r["owner"] == self.session.username), key=str.casefold)
        log_event("records_listed", user=self.session.username, count=len(names))
        return names

    @mediated("get")
    def get(self, name: str) -> dict:
        """Everything except the password."""
        with self.session.records() as records:
            rid, rec = self._find(records, name, "get")
            info = {k: rec[k] for k in ("name", "login", "url", "created", "updated")}
        log_event("record_viewed", user=self.session.username, record_id=rid)
        return info

    @mediated("reveal")
    def reveal(self, name: str) -> SecretBytes:
        """Decrypt one password into a SecretBytes. Caller must wipe it."""
        with self.session.records() as records:
            rid, rec = self._find(records, name, "reveal")
            with self.session.key() as key:
                try:
                    secret = decrypt(key, b64d(rec["pw_nonce"]), b64d(rec["pw_ct"]),
                                     _entry_aad(self.owner, rid))
                except InvalidTag:
                    log_event("vault_integrity_error", logging.ERROR, user=self.session.username,
                              record_id=rid, reason="entry_tag_mismatch")
                    raise VaultIntegrityError("entry ciphertext failed authentication") from None
        log_event("password_revealed", user=self.session.username, record_id=rid)
        return secret

    @mediated("update")
    def update(self, name: str, login: str | None = None, url: str | None = None,
               password: SecretBytes | None = None) -> None:
        changed = []
        new_login = validate_login(login) if login is not None else None
        new_url = validate_url(url) if url is not None else None
        with self.session.records() as records:
            rid, rec = self._find(records, name, "update")
            if new_login is not None:
                rec["login"] = new_login
                changed.append("login")
            if new_url is not None:
                rec["url"] = new_url
                changed.append("url")
            if password is not None:
                if not password:
                    raise ValidationError(user_message="Password cannot be empty.")
                rec["pw_nonce"], rec["pw_ct"] = self._seal_password(rid, password)
                changed.append("password")
            if not changed:
                raise ValidationError(user_message="Nothing to update.")
            rec["updated"] = _now()
        self._save()
        log_event("record_updated", user=self.session.username, record_id=rid, changed=",".join(changed))

    @mediated("delete")
    def delete(self, name: str) -> None:
        with self.session.records() as records:
            rid, _ = self._find(records, name, "delete")
            del records[rid]
        self._save()
        log_event("record_deleted", user=self.session.username, record_id=rid)
