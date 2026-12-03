# SecPass Manager: User Manual

SecPass is a command-line password manager. Each user has a private vault,
encrypted with a key that only their master password can produce.

## 1. Installing

You need Python 3.9 or newer.

```bash
git clone https://github.com/tunarab/SecProggramming-ICS0022-.git
cd SecProggramming-ICS0022-
pip install -r requirements.txt
```

On macOS/Linux use `pip3` and `python3`. On Windows use `pip` and `python`
(or `py` if `python` is not found).

All commands below are run from the repository folder.

## 2. First steps

Create your user and vault:

```
python src/main.py register -u alice
Choose a master password:
Repeat master password:
User 'alice' created. Your vault is ready.
```

Nothing you type at a password prompt is shown on screen. There is no way to
recover a forgotten master password: the vault cannot be decrypted without it.

Add your first entry and list your vault:

```
python src/main.py add -u alice gmail --login alice@gmail.com --url https://mail.google.com
python src/main.py list -u alice
```

Every command asks for your master password first.

## 3. Commands

| Command | What it does |
|---|---|
| `register -u USER` | Create a new user and an empty vault |
| `add -u USER NAME [--login L] [--url U]` | Add an entry; you type the password twice (hidden) |
| `add -u USER NAME --generate [N]` | Add an entry with a random password of N characters (default 20, allowed 12-128) |
| `list -u USER` | Show the names of your entries |
| `get -u USER NAME` | Show an entry; the password is shown as `********` |
| `get -u USER NAME --show` | Show an entry including the password |
| `update -u USER NAME [--login L] [--url U]` | Change the login or URL |
| `update -u USER NAME --password` | Type a new password for the entry |
| `update -u USER NAME --generate [N]` | Replace the password with a random one |
| `delete -u USER NAME [--yes]` | Delete an entry (asks for confirmation unless `--yes`) |
| `passwd -u USER` | Change your master password; the whole vault is re-encrypted |
| `shell -u USER` | Interactive mode: log in once, then type commands |

Global option, placed before the command:
`--data-dir PATH` stores vaults and the log in PATH instead of `~/.secpass`.

Names with spaces need quotes: `get -u alice "work email"`.

## 4. Interactive shell

```
python src/main.py shell -u alice
Master password:
Vault unlocked. Type 'help' for commands. It locks itself after 5 min without activity.
secpass (alice)> list
secpass (alice)> get gmail --show
secpass (alice)> exit
Vault locked.
```

Inside the shell, commands are the same without `-u USER`. After 5 minutes
without input the vault locks itself and the key is wiped from memory; log in
again to continue.

## 5. Input rules

| Field | Allowed |
|---|---|
| Username | 3-32 characters: a-z, 0-9, underscore. Upper case is turned into lower case. Windows device names such as `con` or `nul` are not allowed |
| Master password | 12-128 characters with at least 3 of: lower case, upper case, digit, symbol. A passphrase of 20+ characters needs no symbols. It must not contain your username |
| Entry name | 1-64 characters: letters, digits, spaces and `. _ @ + -`, starting with a letter or digit. Names are case-insensitive (`Gmail` and `gmail` are the same entry) |
| Login | Up to 128 characters, no control characters |
| URL | Must start with `http://` or `https://`, no spaces, no `user:password@` part |
| Stored password | 1-256 characters, no control characters (such as Escape or newline) |

Input that breaks a rule is rejected with a message explaining the rule. It
is never cut short or changed silently.

## 6. Where your data is

| File | Contents |
|---|---|
| `~/.secpass/users/<user>.vault` | Your encrypted vault (AES-256-GCM) |
| `~/.secpass/users/<user>.meta.json` | Failed-login counter, nothing secret |
| `~/.secpass/secpass.log` | Security log (JSON lines). Never contains passwords or entry names |

On Windows `~` is `C:\Users\<you>`. Back up the `users` folder if you do not
want to lose your vault. A backup is as safe as your master password.

## 7. Messages and exit codes

| Exit code | Message | Meaning |
|---|---|---|
| 0 | | Success |
| 1 | Validation message, "No entry with that name." | Fix the input |
| 2 | "An unexpected error occurred." | A bug; details (error type only) are in the log |
| 3 | "Invalid username or master password." | Wrong username or password, or the vault file was modified |
| 4 | "Too many failed attempts. Try again in a few minutes." | 5 wrong passwords in a row; wait 5 minutes |
| 5 | "Access denied." / "Your session is locked." | Not your record, or the session timed out |
| 6 | "The vault file could not be read..." | The vault file is damaged or not a SecPass vault |

## 8. Security tips

* Use a long master password you do not use anywhere else.
* Use `--generate` for new site passwords.
* Use `--show` only when nobody can see your screen.
* Never put a password on the command line: SecPass only reads passwords
  from hidden prompts, because command-line arguments are saved in shell
  history.
* Lock the shell (`exit`) when you leave the computer, even though it locks
  itself after 5 minutes.

## 9. Troubleshooting

| Problem | Fix |
|---|---|
| `pip` or `python` not found | macOS/Linux: use `pip3` / `python3`. Windows: try `py -m pip install -r requirements.txt` and `py src/main.py ...` |
| `ModuleNotFoundError: argon2` or `cryptography` | Run `pip install -r requirements.txt` with the same Python you use to run SecPass |
| "GetPassWarning: Can not control echo" | You are running inside an IDE console; use a real terminal so passwords stay hidden |
| Account locked | Wait 5 minutes |
| Forgot master password | The vault cannot be recovered; delete `users/<user>.vault` and register again |

## 10. Running the tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

All tests should pass. A few symlink and file-permission tests are skipped on Windows.
