"""
main.py  (command-line interface)

  python main.py register -u alice
  python main.py add      -u alice gmail --login me@gmail.com --url https://mail.google.com
  python main.py add      -u alice github --generate 24
  python main.py list     -u alice
  python main.py get      -u alice gmail            (password masked)
  python main.py get      -u alice gmail --show     (password revealed)
  python main.py update   -u alice gmail --login new@gmail.com --password
  python main.py delete   -u alice gmail
  python main.py passwd   -u alice                  (change the master password)
  python main.py shell    -u alice                  (log in once, auto-locks when idle)

Global option: --data-dir PATH (default: ~/.secpass)

There is deliberately no --password option for the master password:
command-line arguments end up in shell history and are visible to other
users in the process list. Passwords are only read with getpass (no echo).

Error handling: every expected error is a SecPassError with a fixed, safe
message. Anything unexpected is caught at the top, logged by type only,
and the user sees a generic message: no stack trace, no paths.
"""

from __future__ import annotations

import argparse
import getpass
import hmac
import logging
import shlex
import sys
import threading
from pathlib import Path

import audit_log
import config
from audit_log import log_event
from errors import SecPassError, SessionExpiredError, StorageError, ValidationError
from secure_memory import SecretBytes, harden_process
from storage import ensure_private_dir
from users import UserManager
from validation import (validate_entry_name, validate_login, validate_shell_line,
                        validate_stored_password, validate_url)
from vault import Vault, generate_password

MASK = "********"  # fixed width: does not reveal the password length


# ---------------------------------------------------------------------------
# Small I/O helpers
# ---------------------------------------------------------------------------

def say(text: str = "") -> None:
    print(text)


def show_secret(label: str, secret: SecretBytes) -> None:
    """Write the secret's bytes straight to stdout, without building a str."""
    sys.stdout.write(label)
    sys.stdout.flush()
    raw = getattr(sys.stdout, "buffer", None)
    if raw is not None:
        raw.write(secret.buffer)
        raw.write(b"\n")
        raw.flush()
    else:  # some IDE consoles have no binary buffer
        sys.stdout.write(secret.buffer.decode("utf-8") + "\n")


def read_new_master_password(username: str, label: str = "Choose a master password: ") -> str:
    first = getpass.getpass(label)
    second = getpass.getpass("Repeat master password: ")
    if not hmac.compare_digest(first.encode("utf-8"), second.encode("utf-8")):
        raise ValidationError(user_message="The passwords did not match.")
    return first


def read_new_entry_password() -> SecretBytes:
    first = getpass.getpass("Password to store (hidden): ")
    validate_stored_password(first)
    second = getpass.getpass("Repeat password: ")
    if not hmac.compare_digest(first.encode("utf-8"), second.encode("utf-8")):
        raise ValidationError(user_message="The passwords did not match.")
    secret = SecretBytes.from_str(first)
    del first, second  # the str copies cannot be wiped; drop them now
    return secret


# ---------------------------------------------------------------------------
# Record commands (shared by one-shot mode and the shell)
# ---------------------------------------------------------------------------

def cmd_add(args, vault: Vault) -> None:
    # check the cheap fields first, so a typo fails before the password prompt
    validate_entry_name(args.name)
    validate_login(args.login)
    validate_url(args.url)
    secret = generate_password(args.generate) if args.generate else read_new_entry_password()
    with secret:
        vault.add(args.name, secret, login=args.login, url=args.url)
    say("Entry added.")
    if args.generate:
        say("A random password was generated. Use 'get <name> --show' to see it.")


def cmd_get(args, vault: Vault) -> None:
    info = vault.get(args.name)
    say(f"Entry:    {info['name']}")
    say(f"Login:    {info['login'] or '-'}")
    say(f"URL:      {info['url'] or '-'}")
    if args.show:
        with vault.reveal(args.name) as secret:
            show_secret("Password: ", secret)
    else:
        say(f"Password: {MASK}  (add --show to reveal)")
    say(f"Updated:  {info['updated']}")


def cmd_list(args, vault: Vault) -> None:
    names = vault.list_names()
    if not names:
        say("No entries yet.")
        return
    say(f"{len(names)} entr{'y' if len(names) == 1 else 'ies'}:")
    for name in names:
        say(f"  - {name}")


def cmd_update(args, vault: Vault) -> None:
    vault.get(args.name)  # not found / access denied before any prompt
    if args.login is not None:
        validate_login(args.login)
    if args.url is not None:
        validate_url(args.url)
    secret = None
    if args.generate:
        secret = generate_password(args.generate)
    elif args.password:
        secret = read_new_entry_password()
    try:
        vault.update(args.name, login=args.login, url=args.url, password=secret)
    finally:
        if secret is not None:
            secret.wipe()
    say("Entry updated.")


def cmd_delete(args, vault: Vault) -> None:
    vault.get(args.name)  # fails early (not found / access denied) before asking
    if not args.yes:
        answer = input(f"Delete '{args.name}'? This cannot be undone. [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            say("Cancelled.")
            return
    vault.delete(args.name)
    say("Entry deleted.")


def cmd_passwd(args, vault: Vault) -> None:
    new_password = read_new_master_password(vault.owner, "New master password: ")
    vault.change_master_password(new_password)
    del new_password
    say("Master password changed. Every entry was re-encrypted with the new key.")


RECORD_COMMANDS = {"add": cmd_add, "get": cmd_get, "list": cmd_list,
                   "update": cmd_update, "delete": cmd_delete}


def add_record_subcommands(sub, common: list) -> None:
    p = sub.add_parser("add", parents=common, help="add an entry")
    p.add_argument("name")
    p.add_argument("--login", help="username or email for the site")
    p.add_argument("--url", help="http(s) address of the site")
    p.add_argument("--generate", type=int, nargs="?", const=20, metavar="LENGTH",
                   help="generate a random password (default length 20)")

    p = sub.add_parser("get", parents=common, help="show an entry (password masked)")
    p.add_argument("name")
    p.add_argument("--show", action="store_true", help="reveal the password")

    sub.add_parser("list", parents=common, help="list entry names")

    p = sub.add_parser("update", parents=common, help="change an entry")
    p.add_argument("name")
    p.add_argument("--login")
    p.add_argument("--url")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--password", action="store_true", help="prompt for a new password")
    group.add_argument("--generate", type=int, nargs="?", const=20, metavar="LENGTH")

    p = sub.add_parser("delete", parents=common, help="delete an entry")
    p.add_argument("name")
    p.add_argument("--yes", action="store_true", help="do not ask for confirmation")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="secpass", description="SecPass - encrypted password manager")
    parser.add_argument("--data-dir", type=Path, default=None,
                        help="where vaults and the log are stored (default: ~/.secpass)")
    user = argparse.ArgumentParser(add_help=False)
    user.add_argument("-u", "--user", required=True, help="your SecPass username")

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("register", parents=[user], help="create a new user and vault")
    add_record_subcommands(sub, [user])
    sub.add_parser("passwd", parents=[user], help="change your master password")
    sub.add_parser("shell", parents=[user], help="interactive mode, auto-locks when idle")
    return parser


def build_shell_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="", add_help=False)
    sub = parser.add_subparsers(dest="command", required=True)
    add_record_subcommands(sub, [])
    return parser


SHELL_HELP = """Commands:
  add <name> [--login L] [--url U] [--generate [N]]
  get <name> [--show]
  list
  update <name> [--login L] [--url U] [--password | --generate [N]]
  delete <name> [--yes]
  lock / exit      lock the vault and leave
Names with spaces need quotes: get "work email\""""


# ---------------------------------------------------------------------------
# Interactive shell with auto-lock
# ---------------------------------------------------------------------------

def run_shell(vault: Vault, idle_timeout: float, read_line=None) -> None:
    read_line = read_line or input
    session = vault.session
    parser = build_shell_parser()
    timer: threading.Timer | None = None

    def arm_timer() -> None:
        nonlocal timer
        if timer is not None:
            timer.cancel()
        # wipes the key in the background even while input() is waiting
        timer = threading.Timer(idle_timeout, session.lock, kwargs={"reason": "idle_timeout"})
        timer.daemon = True
        timer.start()

    say("Vault unlocked. Type 'help' for commands. It locks itself after "
        f"{int(idle_timeout // 60) or 1} min without activity.")
    try:
        while True:
            arm_timer()
            try:
                line = read_line(f"secpass ({session.username})> ")
            except EOFError:
                break
            if session.locked:
                say("The vault was locked after inactivity. Log in again.")
                break
            line = line.strip()
            if not line:
                continue
            try:
                tokens = shlex.split(validate_shell_line(line))
            except ValidationError as exc:
                say(f"Error: {exc.user_message}")
                continue
            except ValueError:  # shlex: unbalanced quotes
                say("Error: could not parse that command (check your quotes).")
                continue
            if tokens[0] in ("exit", "quit", "lock"):
                break
            if tokens[0] == "help":
                say(SHELL_HELP)
                continue
            try:
                args = parser.parse_args(tokens)
            except SystemExit:
                continue  # argparse already printed what was wrong
            try:
                RECORD_COMMANDS[args.command](args, vault)
            except SessionExpiredError as exc:
                say(f"Error: {exc.user_message}")
                break
            except SecPassError as exc:
                say(f"Error: {exc.user_message}")
    finally:
        if timer is not None:
            timer.cancel()
        session.lock(reason="shell_exit")
        say("Vault locked.")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(args) -> None:
    data_dir = ensure_private_dir(args.data_dir or config.default_data_dir())
    try:
        audit_log.configure(data_dir)
    except OSError:
        # fail closed: no audit log, no vault access
        raise StorageError("log unavailable", user_message="Could not open the log file.") from None

    users = UserManager(data_dir)
    if args.command == "register":
        username = users.register(args.user, read_new_master_password(args.user))
        say(f"User '{username}' created. Your vault is ready.")
        say("There is no way to recover a forgotten master password, so keep it safe.")
        return

    # cheap checks first: bad input fails before the master password prompt
    if getattr(args, "name", None) is not None:
        validate_entry_name(args.name)
    if getattr(args, "login", None) is not None:
        validate_login(args.login)
    if getattr(args, "url", None) is not None:
        validate_url(args.url)

    session = users.login(args.user, getpass.getpass("Master password: "))
    try:
        vault = Vault(session, data_dir)
        if args.command == "shell":
            run_shell(vault, config.SESSION_IDLE_TIMEOUT)
        elif args.command == "passwd":
            cmd_passwd(args, vault)
        else:
            RECORD_COMMANDS[args.command](args, vault)
    finally:
        session.lock(reason="command_done")


def main(argv=None) -> int:
    harden_process()
    args = build_parser().parse_args(argv)
    try:
        run(args)
        return 0
    except SecPassError as exc:
        print(f"Error: {exc.user_message}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130
    except Exception as exc:  # last line of defense: never show a traceback
        log_event("internal_error", logging.ERROR, error_type=type(exc).__name__)
        print("Error: an unexpected error occurred.", file=sys.stderr)
        return 2
    finally:
        audit_log.shutdown()


if __name__ == "__main__":
    sys.exit(main())
