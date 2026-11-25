"""
validation.py

Input validation for every field, done at the boundary (before the value
reaches the vault or the log). The approach follows the Week 4 material:

  * allow-list what is valid instead of trying to list what is bad
  * canonicalize first (Unicode NFKC, trim, lowercase usernames), then check
  * check length in characters AND in UTF-8 bytes, because one character
    can be up to 4 bytes
  * reject, never silently truncate: truncation changes what the user meant
  * error messages describe the rule, they never echo the rejected value

Secrets (master password, stored passwords) are checked but never
normalized: changing even one character of a password would lock the user out.
"""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import urlsplit

from errors import ValidationError

# --- limits ---------------------------------------------------------------

USERNAME_MIN, USERNAME_MAX = 3, 32
ENTRY_NAME_MAX = 64
LOGIN_MAX_CHARS, LOGIN_MAX_BYTES = 128, 512
URL_MAX = 2048
PASSWORD_MAX_CHARS, PASSWORD_MAX_BYTES = 256, 512
MASTER_MIN, MASTER_MAX = 12, 128
MASTER_PASSPHRASE_LEN = 20  # long passphrases skip the character-class rule
SHELL_LINE_MAX = 1024
GENERATED_MIN, GENERATED_MAX = 12, 128

# --- allow-lists ----------------------------------------------------------

_USERNAME_RE = re.compile(r"[a-z0-9_]{%d,%d}" % (USERNAME_MIN, USERNAME_MAX))
# must start with a letter or digit: no leading "-" (looks like a CLI flag)
# and no leading "." (hidden-looking names)
_ENTRY_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._@+\-]{0,%d}" % (ENTRY_NAME_MAX - 1))

# Usernames become file names. These are reserved device names on Windows,
# where "con.vault" or "nul.vault" would not behave like a normal file.
_WINDOWS_RESERVED = {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)}

# Unicode categories that should never appear in user text:
# Cc = control chars (NUL, ESC, newline...), Cf = format chars (bidi
# overrides like U+202E), Cs = surrogates, Co = private use, Cn = unassigned
_FORBIDDEN_CATEGORIES = {"Cc", "Cf", "Cs", "Co", "Cn"}


def _has_forbidden_chars(text: str) -> bool:
    return any(unicodedata.category(ch) in _FORBIDDEN_CATEGORIES for ch in text)


def _canonical(text: str) -> str:
    if not isinstance(text, str):
        raise ValidationError(user_message="Input must be text.")
    return unicodedata.normalize("NFKC", text).strip()


# --- identifiers ------------------------------------------------------------

def validate_username(raw: str) -> str:
    """Vault owner name. Lowercased so "Alice" and "alice" are the same user
    (Windows and macOS file systems are case-insensitive)."""
    value = _canonical(raw).lower()
    if not _USERNAME_RE.fullmatch(value):
        raise ValidationError(user_message=(
            f"Username must be {USERNAME_MIN}-{USERNAME_MAX} characters: "
            "lowercase letters, digits or underscore."))
    if value in _WINDOWS_RESERVED:
        raise ValidationError(user_message="That username is reserved. Choose another one.")
    return value


def validate_entry_name(raw: str) -> str:
    value = _canonical(raw)
    if not value:
        raise ValidationError(user_message="Entry name cannot be empty.")
    if not _ENTRY_NAME_RE.fullmatch(value):
        raise ValidationError(user_message=(
            f"Entry name must be 1-{ENTRY_NAME_MAX} characters, start with a letter or digit, "
            "and use only letters, digits, spaces and . _ @ + -"))
    return value


# --- record fields ----------------------------------------------------------

def validate_login(raw: str | None) -> str:
    """The username/email stored for a site. Optional."""
    if raw is None:
        return ""
    value = _canonical(raw)
    if _has_forbidden_chars(value):
        raise ValidationError(user_message="Login contains characters that are not allowed.")
    if len(value) > LOGIN_MAX_CHARS or len(value.encode("utf-8")) > LOGIN_MAX_BYTES:
        raise ValidationError(user_message=f"Login is too long (max {LOGIN_MAX_CHARS} characters).")
    return value


def validate_url(raw: str | None) -> str:
    """Optional website address. Only http(s), no embedded credentials."""
    if raw is None:
        return ""
    value = _canonical(raw)
    if not value:
        return ""
    if len(value) > URL_MAX:
        raise ValidationError(user_message=f"URL is too long (max {URL_MAX} characters).")
    if _has_forbidden_chars(value) or any(ch.isspace() for ch in value):
        raise ValidationError(user_message="URL contains characters that are not allowed.")
    try:
        parts = urlsplit(value)
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError:
        raise ValidationError(user_message="URL is not valid.") from None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValidationError(user_message="URL must start with http:// or https:// and include a host.")
    if parts.username is not None or parts.password is not None:
        # https://user:pass@host would store a secret in a non-secret field
        raise ValidationError(user_message="URL must not contain a username or password.")
    return value


def validate_stored_password(password: str) -> None:
    """A password the user wants to save. Checked, never modified."""
    if not isinstance(password, str) or len(password) == 0:
        raise ValidationError(user_message="Password cannot be empty.")
    if len(password) > PASSWORD_MAX_CHARS or len(password.encode("utf-8")) > PASSWORD_MAX_BYTES:
        raise ValidationError(user_message=f"Password is too long (max {PASSWORD_MAX_CHARS} characters).")
    if any(unicodedata.category(ch) in ("Cc", "Cs") for ch in password):
        # control characters (NUL, ESC, newline) can break terminals when
        # the password is shown, and ESC sequences can rewrite the screen
        raise ValidationError(user_message="Password contains control characters, which are not allowed.")


def validate_master_password(password: str, username: str) -> None:
    if not isinstance(password, str):
        raise ValidationError(user_message="Master password must be text.")
    if len(password) < MASTER_MIN:
        raise ValidationError(user_message=f"Master password must be at least {MASTER_MIN} characters.")
    if len(password) > MASTER_MAX:
        raise ValidationError(user_message=f"Master password must be at most {MASTER_MAX} characters.")
    if any(unicodedata.category(ch) in ("Cc", "Cs") for ch in password):
        raise ValidationError(user_message="Master password contains control characters.")
    if username and username.lower() in password.lower():
        raise ValidationError(user_message="Master password must not contain the username.")
    if len(password) < MASTER_PASSPHRASE_LEN:
        classes = sum([
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ])
        if classes < 3:
            raise ValidationError(user_message=(
                "Master password needs 3 of: lowercase, uppercase, digit, symbol "
                f"(or use a passphrase of {MASTER_PASSPHRASE_LEN}+ characters)."))


def validate_generated_length(n: int) -> int:
    if not isinstance(n, int) or not (GENERATED_MIN <= n <= GENERATED_MAX):
        raise ValidationError(user_message=f"Generated length must be {GENERATED_MIN}-{GENERATED_MAX}.")
    return n


def validate_shell_line(line: str) -> str:
    if len(line) > SHELL_LINE_MAX:
        raise ValidationError(user_message="Command is too long.")
    if _has_forbidden_chars(line.replace("\t", " ")):
        raise ValidationError(user_message="Command contains characters that are not allowed.")
    return line
