"""Structured logging: right events, valid JSON, and never a secret."""

import json
import os

import pytest

import audit_log
from audit_log import log_event
from conftest import ALICE_PW, secret
from errors import AuthenticationError
from vault import Vault


def entries(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_every_line_is_json_with_required_fields(alice_vault, log_path):
    with secret("S3cret-Gmail!") as pw:
        alice_vault.add("gmail", pw)
    alice_vault.list_names()
    for entry in entries(log_path):
        assert {"ts", "level", "event"} <= set(entry)
        assert entry["ts"].endswith("Z")


def test_key_events_are_logged(users, data_dir, log_path):
    users.register("alice", ALICE_PW)
    with pytest.raises(AuthenticationError):
        users.login("alice", "Wrong-Password-1!")
    session = users.login("alice", ALICE_PW)
    vault = Vault(session, data_dir)
    with secret("S3cret-Gmail!") as pw:
        vault.add("gmail", pw)
    vault.reveal("gmail").wipe()
    vault.update("gmail", login="new@example.com")
    vault.delete("gmail")
    session.lock()
    events = [e["event"] for e in entries(log_path)]
    for expected in ("user_registered", "login_failure", "login_success", "record_added",
                     "password_revealed", "record_updated", "record_deleted", "session_locked"):
        assert expected in events


def test_no_secret_or_entry_detail_ever_reaches_the_log(users, data_dir, log_path):
    stored, new_stored, wrong = "S3cret-Gmail!", "N3w-S3cret-Gmail!", "Wrong-But-Close-1!"
    users.register("alice", ALICE_PW)
    with pytest.raises(AuthenticationError):
        users.login("alice", wrong)
    # classic mistake: password typed into the username field
    with pytest.raises(AuthenticationError):
        users.login(ALICE_PW, ALICE_PW)
    with pytest.raises(AuthenticationError):
        users.login("nosuchuser", wrong)

    session = users.login("alice", ALICE_PW)
    vault = Vault(session, data_dir)
    with secret(stored) as pw:
        vault.add("gmail", pw, login="alice@gmail.com", url="https://mail.google.com")
    with vault.reveal("gmail"):
        pass
    with secret(new_stored) as pw:
        vault.update("gmail", password=pw)
    vault.delete("gmail")
    session.lock()

    text = log_path.read_text()
    for needle in (ALICE_PW, stored, new_stored, wrong, "gmail", "alice@gmail.com", "mail.google", "nosuchuser"):
        assert needle not in text, f"{needle!r} leaked into the log"


def test_sensitive_fields_are_redacted(log_path):
    log_event("test_event", password="hunter2", api_key="abc123", master="x",
              blob=secret("hunter2"), raw=b"bytes", note="fine")
    entry = entries(log_path)[-1]
    for field in ("password", "api_key", "master", "blob", "raw"):
        assert entry[field] == audit_log.REDACTED
    assert entry["note"] == "fine"
    assert "hunter2" not in log_path.read_text()


def test_log_injection_cannot_create_fake_lines(log_path):
    log_event("test_event", user='alice\n{"event": "login_success", "user": "admin"}')
    lines = log_path.read_text().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["event"] == "test_event"


def test_format_string_in_value_is_harmless(log_path):
    log_event("%s%s%n%x", user="%(password)s")
    entry = entries(log_path)[-1]
    assert entry["event"] == "%s%s%n%x"
    assert entry["user"] == "%(password)s"


def test_long_values_are_truncated(log_path):
    log_event("test_event", user="a" * 5000)
    assert len(entries(log_path)[-1]["user"]) < 300


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_log_file_is_private(log_path):
    assert (log_path.stat().st_mode & 0o777) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="symlinks need extra rights on Windows")
def test_log_symlink_is_refused(data_dir, tmp_path):
    from storage import ensure_private_dir
    ensure_private_dir(data_dir)
    target = tmp_path / "victim.txt"
    target.write_text("important")
    (data_dir / "secpass.log").symlink_to(target)
    with pytest.raises(OSError):
        audit_log.configure(data_dir)
    assert target.read_text() == "important"
