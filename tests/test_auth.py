"""Registration, login and every authentication failure path."""

import json
import os

import pytest

import config
from conftest import ALICE_PW, BOB_PW
from errors import (AccountLockedError, AuthenticationError, UserExistsError, ValidationError,
                    VaultIntegrityError)
from users import UserManager


def vault_file(data_dir, user="alice"):
    return data_dir / "users" / f"{user}.vault"


def edit_vault(path, change):
    doc = json.loads(path.read_text())
    change(doc)
    path.write_text(json.dumps(doc))


# --- happy path --------------------------------------------------------------

def test_register_then_login(users):
    users.register("alice", ALICE_PW)
    session = users.login("alice", ALICE_PW)
    assert session.username == "alice" and not session.locked
    session.lock()


def test_username_is_canonicalized(users):
    assert users.register("  Alice ", ALICE_PW) == "alice"
    users.login("ALICE", ALICE_PW).lock()


def test_duplicate_username_rejected_case_insensitively(users):
    users.register("alice", ALICE_PW)
    with pytest.raises(UserExistsError):
        users.register("Alice", BOB_PW)


# --- master password policy ----------------------------------------------------

@pytest.mark.parametrize("weak", [
    "Short1!",                      # too short
    "alllowercaseletter",           # one character class
    "ALLUPPERCASE1234",             # two classes
    "my-alice-Secret-1",            # contains the username
    "A1!" + "x" * 126,              # too long (129)
    "Good-Pass-12\x00",             # control character
])
def test_weak_master_passwords_rejected(users, weak):
    with pytest.raises(ValidationError):
        users.register("alice", weak)


def test_long_passphrase_allowed_without_symbols(users):
    users.register("alice", "correct horse battery staple")
    users.login("alice", "correct horse battery staple").lock()


# --- failure paths ---------------------------------------------------------------

def test_wrong_password_rejected(users):
    users.register("alice", ALICE_PW)
    with pytest.raises(AuthenticationError):
        users.login("alice", "Correct-Horse-43!")


def test_unknown_user_and_wrong_password_look_the_same(users):
    users.register("alice", ALICE_PW)
    with pytest.raises(AuthenticationError) as wrong_pw:
        users.login("alice", "nope-nope-nope-1A")
    with pytest.raises(AuthenticationError) as no_user:
        users.login("mallory", "nope-nope-nope-1A")
    with pytest.raises(AuthenticationError) as bad_name:
        users.login("../../etc/passwd", "nope-nope-nope-1A")
    assert wrong_pw.value.user_message == no_user.value.user_message == bad_name.value.user_message


def test_empty_master_password_rejected(users):
    users.register("alice", ALICE_PW)
    with pytest.raises(AuthenticationError):
        users.login("alice", "")


def test_lockout_after_too_many_failures(users):
    users.register("alice", ALICE_PW)
    for _ in range(config.MAX_FAILED_ATTEMPTS):
        with pytest.raises(AuthenticationError):
            users.login("alice", "Wrong-Password-1!")
    # now even the correct password is refused
    with pytest.raises(AccountLockedError):
        users.login("alice", ALICE_PW)


def test_lockout_expires(data_dir, log_path):
    now = [1_000_000.0]
    users = UserManager(data_dir, clock=lambda: now[0])
    users.register("alice", ALICE_PW)
    for _ in range(config.MAX_FAILED_ATTEMPTS):
        with pytest.raises(AuthenticationError):
            users.login("alice", "Wrong-Password-1!")
    with pytest.raises(AccountLockedError):
        users.login("alice", ALICE_PW)
    now[0] += config.LOCKOUT_SECONDS + 1
    users.login("alice", ALICE_PW).lock()


def test_successful_login_resets_failure_counter(users):
    users.register("alice", ALICE_PW)
    for _ in range(2):
        for _ in range(config.MAX_FAILED_ATTEMPTS - 1):
            with pytest.raises(AuthenticationError):
                users.login("alice", "Wrong-Password-1!")
        users.login("alice", ALICE_PW).lock()  # never reaches the limit


def test_broken_meta_file_fails_closed(users, data_dir):
    users.register("alice", ALICE_PW)
    (data_dir / "users" / "alice.meta.json").write_text("{not json")
    with pytest.raises(AuthenticationError):
        users.login("alice", "Wrong-Password-1!")
    # one failure on top of a broken counter reaches the limit
    with pytest.raises(AccountLockedError):
        users.login("alice", ALICE_PW)


# --- tampered vault files -----------------------------------------------------------

def test_modified_ciphertext_rejected(users, data_dir):
    users.register("alice", ALICE_PW)

    def flip(doc):
        ct = bytearray(__import__("base64").b64decode(doc["ciphertext"]))
        ct[0] ^= 1
        doc["ciphertext"] = __import__("base64").b64encode(bytes(ct)).decode()
    edit_vault(vault_file(data_dir), flip)
    with pytest.raises(AuthenticationError):
        users.login("alice", ALICE_PW)


def test_vault_copied_from_another_user_rejected(users, data_dir):
    users.register("alice", ALICE_PW)
    users.register("bob", BOB_PW)
    vault_file(data_dir, "alice").write_bytes(vault_file(data_dir, "bob").read_bytes())
    with pytest.raises(VaultIntegrityError):
        users.login("alice", BOB_PW)


def test_vault_copied_with_owner_edited_still_rejected(users, data_dir):
    """Changing the owner field to match does not help: the header is
    authenticated as AES-GCM associated data."""
    users.register("alice", ALICE_PW)
    users.register("bob", BOB_PW)
    vault_file(data_dir, "alice").write_bytes(vault_file(data_dir, "bob").read_bytes())
    edit_vault(vault_file(data_dir), lambda d: d.update(owner="alice"))
    with pytest.raises(AuthenticationError):
        users.login("alice", BOB_PW)


def test_kdf_downgrade_rejected(users, data_dir):
    users.register("alice", ALICE_PW)
    edit_vault(vault_file(data_dir), lambda d: d["kdf"].update(time_cost=0))
    with pytest.raises(VaultIntegrityError):
        users.login("alice", ALICE_PW)


def test_kdf_parameter_change_rejected(users, data_dir):
    users.register("alice", ALICE_PW)
    edit_vault(vault_file(data_dir), lambda d: d["kdf"].update(memory_cost=2048))
    with pytest.raises(AuthenticationError):
        users.login("alice", ALICE_PW)


@pytest.mark.parametrize("content", [
    b"not json at all",
    b"[]",
    b'{"format": "secpass-vault"}',
    b"\xff\xfe\x00garbage",
])
def test_malformed_vault_files_rejected(users, data_dir, content):
    users.register("alice", ALICE_PW)
    vault_file(data_dir).write_bytes(content)
    with pytest.raises(VaultIntegrityError):
        users.login("alice", ALICE_PW)


def test_extra_fields_in_vault_rejected(users, data_dir):
    users.register("alice", ALICE_PW)
    edit_vault(vault_file(data_dir), lambda d: d.update(note="hi"))
    with pytest.raises(VaultIntegrityError):
        users.login("alice", ALICE_PW)


def test_bad_base64_rejected(users, data_dir):
    users.register("alice", ALICE_PW)
    edit_vault(vault_file(data_dir), lambda d: d.update(nonce="!!!not-base64!!!"))
    with pytest.raises(VaultIntegrityError):
        users.login("alice", ALICE_PW)


def test_oversized_vault_rejected(users, data_dir, monkeypatch):
    users.register("alice", ALICE_PW)
    monkeypatch.setattr(config, "MAX_VAULT_FILE_BYTES", 100)
    with pytest.raises(VaultIntegrityError):
        users.login("alice", ALICE_PW)


@pytest.mark.skipif(os.name != "posix", reason="symlinks need extra rights on Windows")
def test_symlinked_vault_refused(users, data_dir, tmp_path):
    users.register("alice", ALICE_PW)
    real = tmp_path / "elsewhere.vault"
    vault_file(data_dir).rename(real)
    vault_file(data_dir).symlink_to(real)
    with pytest.raises(VaultIntegrityError):
        users.login("alice", ALICE_PW)
