"""Input-validation edge cases for every field."""

import os

import pytest

import validation as v
from conftest import secret
from errors import RecordExistsError, StorageError, ValidationError


# --- usernames (they become file names) -----------------------------------------

@pytest.mark.parametrize("raw, expected", [
    ("alice", "alice"),
    ("Alice", "alice"),
    ("  bob_99  ", "bob_99"),
    ("ａｌｉｃｅ", "alice"),          # full-width letters, NFKC makes them ASCII
])
def test_valid_usernames(raw, expected):
    assert v.validate_username(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "ab", "a" * 33,
    "../etc", "..", "a/b", "a\\b", "alice.vault", "C:", "~root",
    "alice\x00", "ali ce", "alïce", "al‮ice",
    "con", "NUL", "com1", "lpt9",              # Windows device names
])
def test_invalid_usernames(raw):
    with pytest.raises(ValidationError):
        v.validate_username(raw)


# --- entry names ---------------------------------------------------------------------

@pytest.mark.parametrize("raw", ["gmail", "Work Email", "github.com", "me@site", "a", "x" * 64, "bank-1_2+3"])
def test_valid_entry_names(raw):
    assert v.validate_entry_name(raw) == raw.strip()


@pytest.mark.parametrize("raw", [
    "", "   ", "x" * 65,
    "-rf", ".hidden", "_x",
    "a/b", "a\\b", "name;rm -rf ~", "$(whoami)", "`id`", "a|b", "<script>",
    "line\nbreak", "tab\there", "esc\x1b[31m", "nul\x00", "rtl‮txt",
])
def test_invalid_entry_names(raw):
    with pytest.raises(ValidationError):
        v.validate_entry_name(raw)


def test_error_message_does_not_echo_input():
    with pytest.raises(ValidationError) as exc:
        v.validate_entry_name("<script>alert(1)</script>")
    assert "script" not in exc.value.user_message


def test_duplicate_entry_names_are_case_insensitive(alice_vault):
    with secret("Pass-Word-1!") as pw:
        alice_vault.add("GitHub", pw)
    with secret("Pass-Word-2!") as pw, pytest.raises(RecordExistsError):
        alice_vault.add("github", pw)


# --- login field ------------------------------------------------------------------------

def test_login_accepts_unicode_and_empty():
    assert v.validate_login("tünar@example.com") == "tünar@example.com"
    assert v.validate_login(None) == ""
    assert v.validate_login("") == ""


@pytest.mark.parametrize("raw", ["x" * 129, "a\nb", "a\x1b[2Jb", "a​b", "😀" * 129])
def test_invalid_logins(raw):
    with pytest.raises(ValidationError):
        v.validate_login(raw)


def test_login_byte_limit_counts_utf8_bytes(monkeypatch):
    # 100 four-byte characters = 400 bytes; lower the byte limit to see it bite
    monkeypatch.setattr(v, "LOGIN_MAX_BYTES", 300)
    with pytest.raises(ValidationError):
        v.validate_login("😀" * 100)


# --- URLs ---------------------------------------------------------------------------------

@pytest.mark.parametrize("raw", ["https://mail.google.com", "http://localhost:8080/login", "https://example.com/a?b=c"])
def test_valid_urls(raw):
    assert v.validate_url(raw) == raw


@pytest.mark.parametrize("raw", [
    "javascript:alert(1)", "data:text/html,hi", "file:///etc/passwd", "ftp://example.com",
    "https://", "example.com", "https://user:pass@example.com", "https://exa mple.com",
    "https://example.com:99999", "https://example.com/\x00", "https://" + "a" * 2050 + ".com",
])
def test_invalid_urls(raw):
    with pytest.raises(ValidationError):
        v.validate_url(raw)


# --- stored passwords (checked, never modified) -----------------------------------------------

@pytest.mark.parametrize("pw", ["x", "correct horse", "pässwörd-🔑", "a" * 256, "🔑" * 128])
def test_valid_stored_passwords(pw):
    v.validate_stored_password(pw)


@pytest.mark.parametrize("pw", ["", "a" * 257, "🔑" * 129, "bad\x00pw", "bad\npw", "bad\x1b[31mpw", "bad\x7fpw"])
def test_invalid_stored_passwords(pw):
    with pytest.raises(ValidationError):
        v.validate_stored_password(pw)


def test_stored_password_byte_limit_is_checked_separately():
    # 200 characters is under the character limit but 800 UTF-8 bytes is over the byte limit
    with pytest.raises(ValidationError):
        v.validate_stored_password("🔑" * 200)


# --- other inputs -----------------------------------------------------------------------------

@pytest.mark.parametrize("n", [11, 129, 0, -5])
def test_generated_length_bounds(n):
    with pytest.raises(ValidationError):
        v.validate_generated_length(n)


def test_shell_line_limits():
    v.validate_shell_line("get gmail --show")
    with pytest.raises(ValidationError):
        v.validate_shell_line("a" * 1025)
    with pytest.raises(ValidationError):
        v.validate_shell_line("get gmail\x1b[2J")


def test_vault_rejects_bad_fields_even_without_cli(alice_vault):
    """Validation also happens inside the vault, not only in the CLI."""
    with secret("Pass-Word-1!") as pw:
        for kwargs in ({"name": "../x"}, {"name": "ok", "url": "javascript:x"}, {"name": "ok", "login": "a\nb"}):
            with pytest.raises(ValidationError):
                alice_vault.add(password=pw, **kwargs)
    assert alice_vault.list_names() == []


def test_path_helper_refuses_traversal(data_dir):
    from storage import user_file
    with pytest.raises(StorageError):
        user_file(data_dir, "../escape", ".vault")


@pytest.mark.skipif(os.name != "posix", reason="symlinks need extra rights on Windows")
def test_symlinked_data_dir_refused(tmp_path):
    from storage import ensure_private_dir
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(StorageError):
        ensure_private_dir(link)
