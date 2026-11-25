"""Memory-handling checks: secrets are wiped, never printed by accident,
and only decrypted when explicitly asked for."""

import json
import pickle
import time

import pytest

from conftest import ALICE_PW, secret
from errors import SessionExpiredError
from main import run_shell
from secure_memory import SecretBytes
from vault import GENERATOR_ALPHABET, generate_password


def test_wipe_overwrites_buffer_with_zeros():
    s = secret("hunter2-hunter2")
    buf = s.buffer
    s.wipe()
    assert buf == bytearray(len(buf))
    assert s.wiped
    with pytest.raises(ValueError):
        _ = s.buffer


def test_wipe_is_idempotent():
    s = secret("abc")
    s.wipe()
    s.wipe()
    assert s.wiped


def test_context_manager_wipes_even_on_error():
    s = secret("hunter2")
    buf = s.buffer
    with pytest.raises(RuntimeError):
        with s:
            raise RuntimeError("boom")
    assert buf == bytearray(len(buf))


def test_repr_and_str_never_show_content():
    s = secret("hunter2")
    for text in (repr(s), str(s), f"{s}", "%s" % s):
        assert "hunter2" not in text
        assert "REDACTED" in text


def test_secret_cannot_be_pickled():
    with pytest.raises(TypeError):
        pickle.dumps(secret("hunter2"))


def test_from_str_and_copy_of_roundtrip():
    assert bytes(secret("pässwörd").buffer) == "pässwörd".encode("utf-8")
    source = bytearray(b"abc")
    copy = SecretBytes.copy_of(source)
    source[0] = ord("x")
    assert bytes(copy.buffer) == b"abc"  # a real copy, not a view


def test_lock_wipes_key_and_clears_records(alice_vault):
    with secret("S3cret-Gmail!") as pw:
        alice_vault.add("gmail", pw)
    session = alice_vault.session
    key_buffer = session._key.buffer
    session.lock()
    assert key_buffer == bytearray(32)
    assert session._records == {}
    assert session.locked


def test_idle_session_expires_and_wipes_key(users):
    users.register("carol", ALICE_PW)
    session = users.login("carol", ALICE_PW, idle_timeout=0.05)
    key_buffer = session._key.buffer
    time.sleep(0.15)
    with pytest.raises(SessionExpiredError):
        session.require_active()
    assert key_buffer == bytearray(32)


def test_shell_auto_lock_timer_wipes_key_while_waiting_for_input(alice_vault, capsys):
    session = alice_vault.session
    key_buffer = session._key.buffer

    def slow_user(prompt):
        time.sleep(0.3)  # user walked away from the keyboard
        return "list"

    run_shell(alice_vault, idle_timeout=0.05, read_line=slow_user)
    assert session.locked
    assert key_buffer == bytearray(32)
    assert "locked after inactivity" in capsys.readouterr().out


def test_passwords_stay_encrypted_while_vault_is_unlocked(alice_vault):
    with secret("S3cret-Gmail!") as pw:
        alice_vault.add("gmail", pw, login="alice@gmail.com")
    with alice_vault.session.records() as records:
        in_memory = json.dumps(records)
    assert "S3cret-Gmail!" not in in_memory


def test_reveal_returns_wipeable_secret(alice_vault):
    with secret("S3cret-Gmail!") as pw:
        alice_vault.add("gmail", pw)
    with alice_vault.reveal("gmail") as revealed:
        assert isinstance(revealed, SecretBytes)
        assert bytes(revealed.buffer) == b"S3cret-Gmail!"
    assert revealed.wiped


def test_get_never_returns_the_password(alice_vault):
    with secret("S3cret-Gmail!") as pw:
        alice_vault.add("gmail", pw, login="alice@gmail.com")
    info = alice_vault.get("gmail")
    assert set(info) == {"name", "login", "url", "created", "updated"}
    assert "S3cret-Gmail!" not in json.dumps(info)


def test_password_not_normalized(alice_vault):
    # "ﬁ" (U+FB01) would become "fi" under NFKC; a password must stay exact
    original = "ﬁsh-Ångström-①"
    with secret(original) as pw:
        alice_vault.add("unicode", pw)
    with alice_vault.reveal("unicode") as revealed:
        assert bytes(revealed.buffer) == original.encode("utf-8")


def test_generated_passwords(alice_vault):
    a, b = generate_password(24), generate_password(24)
    assert isinstance(a, SecretBytes) and len(a) == 24
    assert not a.equals(b)
    assert all(chr(c) in GENERATOR_ALPHABET for c in a.buffer)


def test_vault_file_contains_no_plaintext(alice_vault, data_dir):
    with secret("S3cret-Gmail!") as pw:
        alice_vault.add("gmail", pw, login="alice@gmail.com", url="https://mail.google.com")
    raw = (data_dir / "users" / "alice.vault").read_bytes()
    for needle in (b"S3cret-Gmail!", b"gmail", b"alice@gmail.com", b"mail.google"):
        assert needle not in raw
