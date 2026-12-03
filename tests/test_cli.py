"""The command-line interface: output, exit codes and error handling."""

import getpass
import json

import pytest

import main
from conftest import ALICE_PW


@pytest.fixture
def cli(monkeypatch, capsys, data_dir):
    def run(argv, passwords=(), inputs=()):
        pw_iter, in_iter = iter(passwords), iter(inputs)
        monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(pw_iter))
        monkeypatch.setattr("builtins.input", lambda prompt="": next(in_iter))
        code = main.main(["--data-dir", str(data_dir)] + argv)
        out = capsys.readouterr()
        return code, out.out, out.err
    return run


@pytest.fixture
def registered(cli):
    code, _, _ = cli(["register", "-u", "alice"], [ALICE_PW, ALICE_PW])
    assert code == 0
    return cli


def add(cli, name, pw, *extra):
    return cli(["add", "-u", "alice", name, *extra], [ALICE_PW, pw, pw])


def test_full_flow(registered):
    cli = registered
    assert add(cli, "gmail", "S3cret-Gmail!", "--login", "alice@gmail.com")[0] == 0
    code, out, _ = cli(["list", "-u", "alice"], [ALICE_PW])
    assert code == 0 and "gmail" in out
    code, out, _ = cli(["get", "-u", "alice", "gmail"], [ALICE_PW])
    assert code == 0 and "alice@gmail.com" in out and "S3cret-Gmail!" not in out
    code, out, _ = cli(["get", "-u", "alice", "gmail", "--show"], [ALICE_PW])
    assert code == 0 and "S3cret-Gmail!" in out
    code, out, _ = cli(["delete", "-u", "alice", "gmail"], [ALICE_PW], inputs=["y"])
    assert code == 0
    code, out, _ = cli(["list", "-u", "alice"], [ALICE_PW])
    assert "No entries" in out


def test_mask_does_not_reveal_length(registered):
    cli = registered
    add(cli, "short", "Ab1!xyz")
    add(cli, "long", "A-much-much-longer-password-123!")
    _, out_short, _ = cli(["get", "-u", "alice", "short"], [ALICE_PW])
    _, out_long, _ = cli(["get", "-u", "alice", "long"], [ALICE_PW])
    mask = [line for line in out_short.splitlines() if line.startswith("Password:")]
    assert mask == [line for line in out_long.splitlines() if line.startswith("Password:")]
    assert mask[0].startswith("Password: ********  ")


def test_generate_does_not_print_the_password(registered):
    code, out, _ = registered(["add", "-u", "alice", "github", "--generate", "24"], [ALICE_PW])
    assert code == 0 and "get <name> --show" in out
    code, out, _ = registered(["get", "-u", "alice", "github", "--show"], [ALICE_PW])
    password_line = next(line for line in out.splitlines() if line.startswith("Password:"))
    assert len(password_line.split(": ", 1)[1]) == 24


def test_wrong_password_exit_code_and_message(registered):
    code, out, err = registered(["list", "-u", "alice"], ["Wrong-Password-1!"])
    assert code == 3
    assert "Invalid username or master password." in err
    assert "Traceback" not in err + out


def test_validation_happens_before_password_prompt(registered):
    # no passwords provided at all: any prompt would fail the test
    code, _, err = registered(["add", "-u", "alice", "../etc/passwd"], [])
    assert code == 1 and "Entry name" in err
    code, _, err = registered(["add", "-u", "alice", "x", "--url", "javascript:alert(1)"], [])
    assert code == 1 and "URL" in err


def test_delete_can_be_cancelled(registered):
    add(registered, "gmail", "S3cret-Gmail!")
    code, out, _ = registered(["delete", "-u", "alice", "gmail"], [ALICE_PW], inputs=["n"])
    assert code == 0 and "Cancelled" in out
    _, out, _ = registered(["list", "-u", "alice"], [ALICE_PW])
    assert "gmail" in out


def test_corrupted_vault_gives_generic_error(registered, data_dir):
    (data_dir / "users" / "alice.vault").write_text('{"oops": true}')
    code, out, err = registered(["list", "-u", "alice"], [ALICE_PW])
    assert code == 6
    assert "could not be read" in err
    assert "Traceback" not in err and str(data_dir) not in err


def test_unexpected_error_shows_no_internals(registered, data_dir, monkeypatch):
    def boom(self):
        raise RuntimeError("/very/secret/internal/path")
    monkeypatch.setattr(main.Vault, "list_names", boom)
    code, out, err = registered(["list", "-u", "alice"], [ALICE_PW])
    assert code == 2
    assert "/very/secret" not in err + out and "Traceback" not in err
    log = (data_dir / "secpass.log").read_text()
    last = [json.loads(line) for line in log.splitlines()][-2:]
    assert any(e["event"] == "internal_error" and e["error_type"] == "RuntimeError" for e in last)
    assert "/very/secret" not in log


def test_session_is_locked_after_every_command(registered, monkeypatch):
    seen = []
    real_login = main.UserManager.login

    def spy(self, *args, **kwargs):
        session = real_login(self, *args, **kwargs)
        seen.append(session)
        return session
    monkeypatch.setattr(main.UserManager, "login", spy)
    registered(["list", "-u", "alice"], [ALICE_PW])
    assert seen and seen[0].locked


def test_no_command_line_option_for_master_password():
    parser = main.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["list", "-u", "alice", "--password", "x"])


def test_shell_runs_commands_and_locks_on_exit(registered):
    add(registered, "gmail", "S3cret-Gmail!")
    code, out, _ = registered(
        ["shell", "-u", "alice"], [ALICE_PW],
        inputs=["list", 'get "gmail"', "get gmail --show", 'get "unclosed', "x" * 2000, "bogus", "exit"])
    assert code == 0
    assert "gmail" in out and "S3cret-Gmail!" in out
    assert "check your quotes" in out
    assert "too long" in out
    assert out.strip().endswith("Vault locked.")
