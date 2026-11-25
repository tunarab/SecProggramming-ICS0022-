"""
errors.py

Every error the program expects to happen has its own class with a fixed,
safe message for the user. The CLI only ever prints `user_message`, never
str(exception), so internal details (paths, library errors, stack traces)
cannot leak to the terminal by accident.
"""

from __future__ import annotations


class SecPassError(Exception):
    user_message = "The operation could not be completed."
    exit_code = 1

    def __init__(self, detail: str = "", user_message: str | None = None):
        # `detail` is for the log only and must never contain secrets
        super().__init__(detail)
        self.detail = detail
        if user_message is not None:
            self.user_message = user_message


class ValidationError(SecPassError):
    # Validation messages describe the rule that was broken, which is safe
    # to show. They never echo the rejected value back.
    user_message = "Invalid input."
    exit_code = 1


class AuthenticationError(SecPassError):
    # Same message for "no such user" and "wrong password" so the tool
    # cannot be used to find out which usernames exist.
    user_message = "Invalid username or master password."
    exit_code = 3


class AccountLockedError(SecPassError):
    user_message = "Too many failed attempts. Try again in a few minutes."
    exit_code = 4


class AccessDeniedError(SecPassError):
    user_message = "Access denied."
    exit_code = 5


class SessionExpiredError(AccessDeniedError):
    user_message = "Your session is locked. Log in again."


class RecordNotFoundError(SecPassError):
    user_message = "No entry with that name."
    exit_code = 1


class RecordExistsError(SecPassError):
    user_message = "An entry with that name already exists."
    exit_code = 1


class UserExistsError(SecPassError):
    user_message = "That username is already taken."
    exit_code = 1


class VaultIntegrityError(SecPassError):
    user_message = "The vault file could not be read. It may be damaged or modified."
    exit_code = 6


class StorageError(SecPassError):
    user_message = "Could not read or write the vault files."
    exit_code = 6
