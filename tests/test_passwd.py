"""Changing the master password."""

import json

import pytest

import config
import vault as vault_module
from conftest import ALICE_PW, FAST_KDF, secret
from config import KdfParams
from errors import AuthenticationError, StorageError, ValidationError
from vault import Vault

NEW_PW = "Brand-New-Pass-99!"


def fill(v):
    for name, pw in (("gmail", "Gmail-Pass-1!"), ("bank", "Bank-Pass-1!"), ("github", "Git-Pass-1!")):
        with secret(pw) as s:
            v.add(name, s, login=f"{name}@example.com")


def reveal(v, name):
    with v.reveal(name) as s:
        return bytes(s.buffer)


def test_old_password_stops_working_and_new_one_works(users, data_dir, alice_vault):
    fill(alice_vault)
    alice_vault.change_master_password(NEW_PW)
    alice_vault.session.lock()
    with pytest.raises(AuthenticationError):
        users.login("alice", ALICE_PW)
    session = users.login("alice", NEW_PW)
    v = Vault(session, data_dir)
    assert v.list_names() == ["bank", "github", "gmail"]
    assert reveal(v, "bank") == b"Bank-Pass-1!"
    assert v.get("gmail")["login"] == "gmail@example.com"
    session.lock()


def test_session_keeps_working_after_the_change(alice_vault):
    fill(alice_vault)
    alice_vault.change_master_password(NEW_PW)
    assert reveal(alice_vault, "gmail") == b"Gmail-Pass-1!"
    with secret("Later-Pass-1!") as s:
        alice_vault.add("later", s)
    assert "later" in alice_vault.list_names()


def test_old_key_is_wiped(alice_vault):
    # keep a reference so garbage collection cannot do the wiping for us
    old_key = alice_vault.session._key
    old_key_buffer = old_key.buffer
    alice_vault.change_master_password(NEW_PW)
    assert old_key.wiped
    assert old_key_buffer == bytearray(32)


def test_new_salt_and_every_entry_reencrypted(alice_vault, data_dir):
    fill(alice_vault)
    path = data_dir / "users" / "alice.vault"
    before = json.loads(path.read_text())
    with alice_vault.session.records() as records:
        old_cts = {rid: r["pw_ct"] for rid, r in records.items()}
    alice_vault.change_master_password(NEW_PW)
    after = json.loads(path.read_text())
    assert before["kdf"]["salt"] != after["kdf"]["salt"]
    with alice_vault.session.records() as records:
        assert all(records[rid]["pw_ct"] != ct for rid, ct in old_cts.items())


def test_change_upgrades_old_kdf_settings(users, data_dir, monkeypatch):
    weak = KdfParams(time_cost=1, memory_cost=1024, parallelism=1)
    stronger = KdfParams(time_cost=2, memory_cost=2048, parallelism=1)
    monkeypatch.setattr(config, "DEFAULT_KDF", weak)
    users.register("alice", ALICE_PW)
    session = users.login("alice", ALICE_PW)
    monkeypatch.setattr(config, "DEFAULT_KDF", stronger)
    Vault(session, data_dir).change_master_password(NEW_PW)
    session.lock()
    kdf = json.loads((data_dir / "users" / "alice.vault").read_text())["kdf"]
    assert (kdf["time_cost"], kdf["memory_cost"]) == (2, 2048)


@pytest.mark.parametrize("bad", ["short1!A", "alllowercaseletter", "has-alice-in-it-1", ALICE_PW])
def test_bad_new_passwords_rejected_and_vault_unchanged(users, alice_vault, data_dir, bad):
    fill(alice_vault)
    before = (data_dir / "users" / "alice.vault").read_bytes()
    with pytest.raises(ValidationError):
        alice_vault.change_master_password(bad)
    assert (data_dir / "users" / "alice.vault").read_bytes() == before
    assert reveal(alice_vault, "gmail") == b"Gmail-Pass-1!"


def test_failed_write_leaves_old_vault_and_key_in_place(users, alice_vault, monkeypatch):
    fill(alice_vault)

    def broken_write(path, blob):
        raise StorageError("disk full")
    monkeypatch.setattr(vault_module, "write_vault_file", broken_write)
    with pytest.raises(StorageError):
        alice_vault.change_master_password(NEW_PW)
    # the current session still works with the old key
    assert reveal(alice_vault, "bank") == b"Bank-Pass-1!"
    monkeypatch.undo()
    alice_vault.session.lock()
    users.login("alice", ALICE_PW).lock()  # old password still opens the vault
    with pytest.raises(AuthenticationError):
        users.login("alice", NEW_PW)


def test_new_password_never_logged(alice_vault, log_path):
    alice_vault.change_master_password(NEW_PW)
    text = log_path.read_text()
    assert NEW_PW not in text
    assert any(json.loads(line)["event"] == "master_password_changed" for line in text.splitlines())


def test_cli_passwd(monkeypatch, capsys, data_dir):
    import getpass
    import main
    answers = iter([ALICE_PW, ALICE_PW, ALICE_PW, NEW_PW, NEW_PW, NEW_PW])
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(answers))
    assert main.main(["--data-dir", str(data_dir), "register", "-u", "alice"]) == 0
    assert main.main(["--data-dir", str(data_dir), "passwd", "-u", "alice"]) == 0
    assert "Master password changed" in capsys.readouterr().out
    assert main.main(["--data-dir", str(data_dir), "list", "-u", "alice"]) == 0  # new password


def test_cli_passwd_needs_the_current_password(monkeypatch, capsys, data_dir):
    import getpass
    import main
    answers = iter([ALICE_PW, ALICE_PW, "Wrong-Current-1!"])
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(answers))
    main.main(["--data-dir", str(data_dir), "register", "-u", "alice"])
    assert main.main(["--data-dir", str(data_dir), "passwd", "-u", "alice"]) == 3
