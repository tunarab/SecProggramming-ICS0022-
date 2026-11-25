"""
config.py

All tunable security settings in one place, so they are easy to review
and so the tests can swap in faster values without touching the code.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class KdfParams:
    """Argon2id cost settings. Stored in each vault header, so changing the
    defaults later does not break existing vaults."""
    time_cost: int
    memory_cost: int  # KiB
    parallelism: int


# Argon2id defaults: 64 MiB, 3 passes, 4 lanes. This is above the OWASP
# minimum (19 MiB, 2 passes, 1 lane) and still unlocks in well under a
# second on a normal laptop.
DEFAULT_KDF = KdfParams(time_cost=3, memory_cost=64 * 1024, parallelism=4)

# Lower bounds a vault header must meet. A header asking for weaker
# settings is treated as tampered with (stops a "downgrade" edit).
MIN_KDF = KdfParams(time_cost=1, memory_cost=1024, parallelism=1)

KEY_LENGTH = 32     # AES-256
SALT_LENGTH = 16
NONCE_LENGTH = 12   # standard GCM nonce size
TAG_LENGTH = 16

# Online guessing protection
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 5 * 60

# Interactive shell: lock the vault and wipe the key after this much idle time
SESSION_IDLE_TIMEOUT = 5 * 60

# Refuse to parse vault files bigger than this (a corrupted or hostile file
# should not be able to make us allocate huge amounts of memory)
MAX_VAULT_FILE_BYTES = 5 * 1024 * 1024
MAX_RECORDS = 5000

# Logging
LOG_FILE_NAME = "secpass.log"
LOG_MAX_BYTES = 1024 * 1024
LOG_BACKUP_COUNT = 3


def default_data_dir() -> Path:
    return Path.home() / ".secpass"
