"""Shared fixtures. Tests use fast Argon2 settings so the suite runs in
seconds; one test in test_crypto.py checks the real defaults separately."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import audit_log  # noqa: E402
import config  # noqa: E402
from config import KdfParams  # noqa: E402
from secure_memory import SecretBytes  # noqa: E402

REAL_DEFAULT_KDF = config.DEFAULT_KDF
FAST_KDF = KdfParams(time_cost=1, memory_cost=1024, parallelism=1)

ALICE_PW = "Correct-Horse-42!"
BOB_PW = "Battery-Staple-77?"


def secret(text: str) -> SecretBytes:
    return SecretBytes.from_str(text)


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    monkeypatch.setattr(config, "DEFAULT_KDF", FAST_KDF)


@pytest.fixture
def data_dir(tmp_path):
    return tmp_path / "secpass"


@pytest.fixture
def log_path(data_dir):
    from storage import ensure_private_dir
    ensure_private_dir(data_dir)
    path = audit_log.configure(data_dir)
    yield path
    audit_log.shutdown()


@pytest.fixture
def users(data_dir, log_path):
    from users import UserManager
    return UserManager(data_dir)


@pytest.fixture
def alice(users):
    users.register("alice", ALICE_PW)
    session = users.login("alice", ALICE_PW)
    yield session
    session.lock()


@pytest.fixture
def bob(users):
    users.register("bob", BOB_PW)
    session = users.login("bob", BOB_PW)
    yield session
    session.lock()


@pytest.fixture
def alice_vault(alice, data_dir):
    from vault import Vault
    return Vault(alice, data_dir)


@pytest.fixture
def bob_vault(bob, data_dir):
    from vault import Vault
    return Vault(bob, data_dir)
