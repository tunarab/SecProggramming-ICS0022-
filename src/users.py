"""
users.py  (user-management module)

Registration and login. Each user gets their own vault file, encrypted with
a key derived from their own master password, so users are separated
cryptographically and not only by a permission check.

Login failure handling:
  * one generic error for "unknown user" and "wrong password"
  * for unknown users we still run Argon2 once, so the response time does
    not reveal whether the username exists
  * after MAX_FAILED_ATTEMPTS wrong passwords the account is locked for
    LOCKOUT_SECONDS (slows down guessing through the CLI)
  * the attempted username is NOT logged when the user does not exist:
    people often type their password into the username field by mistake
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path

import config
from audit_log import log_event
from crypto_utils import InvalidTag, decrypt, derive_key, encrypt, generate_salt
from errors import (AccountLockedError, AuthenticationError, StorageError, UserExistsError,
                    ValidationError, VaultIntegrityError)
from secure_memory import SecretBytes
from session import Session
from storage import (VaultBlob, VaultHeader, create_vault_file, read_meta, read_vault_file,
                     user_file, write_meta)
from validation import validate_master_password, validate_username

RECORD_FIELDS = {"owner", "name", "login", "url", "created", "updated", "pw_nonce", "pw_ct"}


def parse_index(plaintext: bytearray, owner: str) -> dict:
    """Check the decrypted index has the shape we expect. It was
    authenticated by GCM, but checking costs nothing (defense in depth)."""
    try:
        doc = json.loads(plaintext)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise VaultIntegrityError("index is not valid JSON") from None
    if not isinstance(doc, dict) or set(doc) != {"records"} or not isinstance(doc["records"], dict):
        raise VaultIntegrityError("bad index shape")
    records = doc["records"]
    if len(records) > config.MAX_RECORDS:
        raise VaultIntegrityError("too many records")
    for rid, rec in records.items():
        if not isinstance(rec, dict) or set(rec) != RECORD_FIELDS:
            raise VaultIntegrityError("bad record shape")
        if not all(isinstance(rec[f], str) for f in RECORD_FIELDS):
            raise VaultIntegrityError("bad record field type")
        if rec["owner"] != owner:
            raise VaultIntegrityError("record owner mismatch")
    return records


class UserManager:
    def __init__(self, data_dir: Path, clock=time.time):
        self.data_dir = Path(data_dir)
        self._clock = clock

    def _paths(self, username: str) -> tuple[Path, Path]:
        return (user_file(self.data_dir, username, ".vault"),
                user_file(self.data_dir, username, ".meta.json"))

    # -- registration -----------------------------------------------------------

    def register(self, username_raw: str, master_password: str) -> str:
        username = validate_username(username_raw)
        validate_master_password(master_password, username)
        vault_path, _ = self._paths(username)
        if vault_path.exists():
            raise UserExistsError("username taken")

        header = VaultHeader(owner=username, kdf=config.DEFAULT_KDF, salt=generate_salt())
        with SecretBytes.from_str(master_password) as pw, \
                derive_key(pw, header.salt, header.kdf) as key:
            nonce, ciphertext = encrypt(key, json.dumps({"records": {}}).encode("utf-8"), header.aad())
        try:
            create_vault_file(vault_path, VaultBlob(header, nonce, ciphertext))
        except FileExistsError:
            raise UserExistsError("username taken (race)") from None
        except OSError as exc:
            raise StorageError(f"create failed: {exc.__class__.__name__}") from None
        log_event("user_registered", user=username)
        return username

    # -- login --------------------------------------------------------------------

    def _burn_time(self, master_password: str) -> None:
        """Do the same Argon2 work as a real login, then throw it away."""
        with SecretBytes.from_str(master_password or "x") as pw, \
                derive_key(pw, generate_salt(), config.DEFAULT_KDF):
            pass

    def _record_failure(self, username: str, meta_path: Path, meta: dict) -> None:
        failed = meta["failed_attempts"] + 1
        locked_until = 0.0
        if failed >= config.MAX_FAILED_ATTEMPTS:
            locked_until = self._clock() + config.LOCKOUT_SECONDS
            log_event("account_locked", logging.WARNING, user=username,
                      lockout_seconds=config.LOCKOUT_SECONDS)
            failed = 0
        write_meta(meta_path, {"failed_attempts": failed, "locked_until": locked_until})
        log_event("login_failure", logging.WARNING, user=username, reason="bad_password",
                  failed_attempts=failed)

    def login(self, username_raw: str, master_password: str, idle_timeout: float | None = None) -> Session:
        if not isinstance(master_password, str) or not master_password:
            log_event("login_failure", logging.WARNING, reason="empty_password")
            raise AuthenticationError("empty password")
        try:
            username = validate_username(username_raw)
        except ValidationError:
            self._burn_time(master_password)
            log_event("login_failure", logging.WARNING, reason="invalid_username")
            raise AuthenticationError("invalid username format") from None

        vault_path, meta_path = self._paths(username)
        if not vault_path.exists():
            self._burn_time(master_password)
            log_event("login_failure", logging.WARNING, reason="unknown_user")
            raise AuthenticationError("unknown user")

        meta = read_meta(meta_path)
        if meta["locked_until"] > self._clock():
            log_event("login_blocked", logging.WARNING, user=username, reason="locked_out")
            raise AccountLockedError("account locked")

        try:
            blob = read_vault_file(vault_path, username)
        except VaultIntegrityError as exc:
            log_event("vault_integrity_error", logging.ERROR, user=username, reason=exc.detail)
            raise

        with SecretBytes.from_str(master_password) as pw:
            key = derive_key(pw, blob.header.salt, blob.header.kdf)
        try:
            plaintext = decrypt(key, blob.nonce, blob.ciphertext, blob.header.aad())
        except InvalidTag:
            # wrong password, or the file/header was modified: same answer
            key.wipe()
            self._record_failure(username, meta_path, meta)
            raise AuthenticationError("decryption failed") from None

        with plaintext:
            try:
                records = parse_index(plaintext.buffer, username)
            except VaultIntegrityError as exc:
                key.wipe()
                log_event("vault_integrity_error", logging.ERROR, user=username, reason=exc.detail)
                raise

        if meta["failed_attempts"] or meta["locked_until"]:
            write_meta(meta_path, {"failed_attempts": 0, "locked_until": 0.0})
        log_event("login_success", user=username)
        return Session(username, key, blob.header, records, idle_timeout=idle_timeout)
