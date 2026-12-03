# SecPass Manager

A command-line password manager built for ICS0022 Secure Programming (TalTech).
Each user has their own vault, encrypted with AES-256-GCM using a key derived
from their master password with Argon2id.

## Scope

- Several users on one machine, each with a separate encrypted vault
- Add, list, view, update and delete entries (name, login, URL, password)
- Passwords masked by default; shown only with `--show`
- Random password generator
- Change the master password (the whole vault is re-encrypted)
- Interactive shell that locks itself after 5 minutes without activity
- Structured audit log of security events (no secrets in it)

Out of scope: syncing between devices, browser integration, clipboard
support, recovering a forgotten master password.

## Design documents

- [`design/architecture.md`](design/architecture.md): components, data flow, where keys and files live, trust boundaries
- [`design/threat-model.md`](design/threat-model.md): threats and mitigations
- [`PROGRESS.md`](PROGRESS.md): what was done at each checkpoint
- [`docs/USER_MANUAL.md`](docs/USER_MANUAL.md): full user manual
- [`docs/DEMO.md`](docs/DEMO.md): repeatable live demo with ready-made demo users
- [`docs/test-results.txt`](docs/test-results.txt): latest test, bandit and pip-audit results
- [`docs/SecPass_Final_Report.pdf`](docs/SecPass_Final_Report.pdf): final report

## Install

Python 3.9 or newer.

```bash
git clone https://github.com/tunarab/SecProggramming-ICS0022-.git
cd SecProggramming-ICS0022-
pip install -r requirements.txt          # use pip3 on macOS
```

## Usage

Run from the `src` folder (`python3` on macOS/Linux, `python` on Windows):

```bash
cd src
python main.py register -u alice
python main.py add -u alice gmail --login alice@gmail.com --url https://mail.google.com
python main.py add -u alice github --generate 24
python main.py list -u alice
python main.py get -u alice gmail            # password shown as ********
python main.py get -u alice gmail --show     # password revealed
python main.py update -u alice gmail --password
python main.py delete -u alice gmail
python main.py passwd -u alice             # change the master password
python main.py shell -u alice                # log in once, run several commands
```

Every command asks for the master password (hidden input). There is no
option to pass it on the command line, on purpose: command-line arguments
are saved in shell history and visible in the process list.

Data is stored in `~/.secpass` (on Windows `C:\Users\<you>\.secpass`).
Use `--data-dir PATH` before the command to use another folder, e.g.
`python main.py --data-dir ./testdata list -u alice`.

Exit codes: 0 ok, 1 invalid input / not found, 2 unexpected error,
3 wrong username or password, 4 account locked, 5 access denied,
6 vault file damaged or unreadable.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

214 tests in `tests/`, covering encryption and decryption, authentication
failure paths and lockout, per-user access control, input-validation edge
cases, memory wiping and auto-lock, master password change, logging (no
secrets), and CLI error handling. A few symlink and file-permission tests are skipped on Windows.

## Demo

```bash
python demo/setup_demo.py      # creates demo-data with users alice and bob
python src/main.py --data-dir demo-data list -u alice
```

See [`docs/DEMO.md`](docs/DEMO.md) for the passwords and the full demo script.

## Note on Checkpoint 2 vaults

The vault format changed in Checkpoint 3 (one vault per user, format
version 2). Vaults made with the Checkpoint 2 version
(`~/.secpass_vault.json`) are not read by this version; register a user again.
