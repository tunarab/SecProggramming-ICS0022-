"""
storage.py  (storage layer)

Reads and writes the files on disk. It only ever sees ciphertext. Layout:

  <data_dir>/            created 0700
    secpass.log
    users/               created 0700
      alice.vault        one encrypted vault per user, 0600
      alice.meta.json    failed-login counter / lockout time, 0600

Vault file (format version 2):
  {
    "format": "secpass-vault", "version": 2, "owner": "alice",
    "kdf": {"name": "argon2id", "time_cost": 3, "memory_cost": 65536,
            "parallelism": 4, "salt": "<b64>"},
    "cipher": "aes-256-gcm",
    "nonce": "<b64>", "ciphertext": "<b64>"
  }

Everything except nonce/ciphertext is the "header". The header is passed to
AES-GCM as associated data, so editing it (changing the owner, lowering the
KDF cost) makes decryption fail.

File safety (Week 3):
  * a vault file is never opened through a symlink
  * new vaults are created with O_CREAT | O_EXCL, so registering can never
    overwrite an existing file, even in a race
  * saves go to a temp file in the same folder, fsync, then os.replace(),
    so a crash mid-save cannot leave a half-written vault
  * every file read from disk is treated as untrusted input: size limit,
    JSON shape check, strict base64, exact salt/nonce lengths
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

import config
from config import KdfParams
from errors import StorageError, VaultIntegrityError

FORMAT_NAME = "secpass-vault"
FORMAT_VERSION = 2
CIPHER_NAME = "aes-256-gcm"

_OPEN_FLAGS = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text, expected_len: int | None = None) -> bytes:
    if not isinstance(text, str):
        raise VaultIntegrityError("base64 field is not a string")
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        raise VaultIntegrityError("invalid base64") from None
    if expected_len is not None and len(raw) != expected_len:
        raise VaultIntegrityError("field has wrong length")
    return raw


@dataclass
class VaultHeader:
    owner: str
    kdf: KdfParams
    salt: bytes

    def to_dict(self) -> dict:
        return {
            "format": FORMAT_NAME,
            "version": FORMAT_VERSION,
            "owner": self.owner,
            "kdf": {
                "name": "argon2id",
                "time_cost": self.kdf.time_cost,
                "memory_cost": self.kdf.memory_cost,
                "parallelism": self.kdf.parallelism,
                "salt": b64e(self.salt),
            },
            "cipher": CIPHER_NAME,
        }

    def aad(self) -> bytes:
        """Canonical bytes of the header, used as AES-GCM associated data."""
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class VaultBlob:
    header: VaultHeader
    nonce: bytes
    ciphertext: bytes


# ---------------------------------------------------------------------------
# Directories and paths
# ---------------------------------------------------------------------------

def ensure_private_dir(path: Path) -> Path:
    path = Path(path)
    if path.is_symlink():
        raise StorageError(f"refusing symlinked directory {path.name}")
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(path, 0o700)
    except OSError as exc:
        raise StorageError(f"cannot create data directory: {exc.__class__.__name__}") from None
    if not path.is_dir():
        raise StorageError("data path is not a directory")
    return path


def users_dir(data_dir: Path) -> Path:
    ensure_private_dir(data_dir)
    return ensure_private_dir(Path(data_dir) / "users")


def user_file(data_dir: Path, username: str, suffix: str) -> Path:
    """Build <data_dir>/users/<username><suffix> and double-check it stays
    inside the users folder. `username` is already validated against an
    allow-list, so this is defense in depth against path traversal."""
    base = users_dir(data_dir).resolve()
    name = f"{username}{suffix}"
    separators = {os.sep, os.altsep} - {None}
    if any(sep in name for sep in separators) or name.startswith("."):
        raise StorageError("path escapes the users directory")
    candidate = base / name
    # the final file is NOT resolved here on purpose: if it is a symlink,
    # the read/write helpers must see that and refuse it
    if candidate.parent != base or os.path.normpath(str(candidate)) != str(candidate):
        raise StorageError("path escapes the users directory")
    return candidate


# ---------------------------------------------------------------------------
# Low-level file helpers
# ---------------------------------------------------------------------------

def _read_untrusted(path: Path, max_bytes: int) -> bytes:
    if path.is_symlink():
        raise VaultIntegrityError("vault path is a symlink")
    try:
        fd = os.open(path, os.O_RDONLY | _OPEN_FLAGS)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise StorageError(f"open failed: {exc.__class__.__name__}") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise VaultIntegrityError("not a regular file")
        if st.st_size > max_bytes:
            raise VaultIntegrityError("file too large")
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise VaultIntegrityError("file too large")
    return data


def _atomic_write(path: Path, data: bytes) -> None:
    if path.is_symlink():
        raise StorageError("refusing to write through a symlink")
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=".part")  # 0600, O_EXCL
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise StorageError(f"write failed: {exc.__class__.__name__}") from None


def _create_exclusive(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _OPEN_FLAGS
    fd = os.open(path, flags, 0o600)  # FileExistsError if it already exists
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


# ---------------------------------------------------------------------------
# Vault files
# ---------------------------------------------------------------------------

def _serialize(blob: VaultBlob) -> bytes:
    doc = blob.header.to_dict()
    doc["nonce"] = b64e(blob.nonce)
    doc["ciphertext"] = b64e(blob.ciphertext)
    return json.dumps(doc, indent=2).encode("utf-8")


def create_vault_file(path: Path, blob: VaultBlob) -> None:
    _create_exclusive(path, _serialize(blob))


def write_vault_file(path: Path, blob: VaultBlob) -> None:
    _atomic_write(path, _serialize(blob))


def read_vault_file(path: Path, expected_owner: str) -> VaultBlob:
    raw = _read_untrusted(path, config.MAX_VAULT_FILE_BYTES)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise VaultIntegrityError("vault is not valid JSON") from None
    if not isinstance(doc, dict):
        raise VaultIntegrityError("vault root is not an object")

    expected_keys = {"format", "version", "owner", "kdf", "cipher", "nonce", "ciphertext"}
    if set(doc) != expected_keys:
        raise VaultIntegrityError("unexpected vault fields")
    if doc["format"] != FORMAT_NAME or doc["version"] != FORMAT_VERSION or doc["cipher"] != CIPHER_NAME:
        raise VaultIntegrityError("unsupported vault format")
    if doc["owner"] != expected_owner:
        # a vault file copied over another user's file
        raise VaultIntegrityError("vault owner does not match")

    kdf = doc["kdf"]
    if not isinstance(kdf, dict) or set(kdf) != {"name", "time_cost", "memory_cost", "parallelism", "salt"}:
        raise VaultIntegrityError("bad kdf section")
    if kdf["name"] != "argon2id":
        raise VaultIntegrityError("unsupported kdf")
    nums = [kdf["time_cost"], kdf["memory_cost"], kdf["parallelism"]]
    if not all(type(n) is int for n in nums):
        raise VaultIntegrityError("kdf parameters must be integers")
    params = KdfParams(*nums)
    lo = config.MIN_KDF
    if (params.time_cost < lo.time_cost or params.memory_cost < lo.memory_cost
            or params.parallelism < lo.parallelism or params.time_cost > 20
            or params.memory_cost > 4 * 1024 * 1024 or params.parallelism > 16):
        raise VaultIntegrityError("kdf parameters out of range")

    header = VaultHeader(owner=doc["owner"], kdf=params, salt=b64d(kdf["salt"], config.SALT_LENGTH))
    nonce = b64d(doc["nonce"], config.NONCE_LENGTH)
    ciphertext = b64d(doc["ciphertext"])
    if len(ciphertext) < config.TAG_LENGTH:
        raise VaultIntegrityError("ciphertext too short")
    return VaultBlob(header=header, nonce=nonce, ciphertext=ciphertext)


# ---------------------------------------------------------------------------
# Lockout metadata (not secret, but tampering only helps an attacker who
# already has write access to the user's files, see the report)
# ---------------------------------------------------------------------------

def read_meta(path: Path) -> dict:
    try:
        raw = _read_untrusted(path, 4096)
        doc = json.loads(raw.decode("utf-8"))
        failed = doc.get("failed_attempts", 0)
        until = doc.get("locked_until", 0)
        if type(failed) is int and isinstance(until, (int, float)) and failed >= 0:
            return {"failed_attempts": failed, "locked_until": float(until)}
    except FileNotFoundError:
        pass
    except Exception:
        # a broken meta file fails closed: treat it as one failed attempt
        # short of a lockout rather than as a clean record
        return {"failed_attempts": config.MAX_FAILED_ATTEMPTS - 1, "locked_until": 0.0}
    return {"failed_attempts": 0, "locked_until": 0.0}


def write_meta(path: Path, meta: dict) -> None:
    _atomic_write(path, json.dumps(meta).encode("utf-8"))
