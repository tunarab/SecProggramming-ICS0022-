# Live demo guide

A repeatable demo that shows the main features and security measures in
about 4-5 minutes. Commands are for Windows PowerShell, run from the
repository folder (on macOS/Linux use `python3`).

## Before the presentation

```powershell
pip install -r requirements-dev.txt
python demo/setup_demo.py
python -m pytest
```

`setup_demo.py` creates `demo-data` with two users:

| User | Master password | Entries |
|---|---|---|
| alice | `Purple-Tiger-2026!` | bank, github, gmail |
| bob | `Green-Falcon-2026!` | gmail |

Run `python demo/setup_demo.py` again at any time to reset everything. It
only deletes folders it created itself.

Make the terminal font large and clear the screen (`cls`).

## Demo steps

To keep commands short, type this first:

```powershell
function secpass { python src/main.py --data-dir demo-data @args }
```

| # | Command | What it shows |
|---|---|---|
| 1 | `secpass list -u alice` | Master password prompt hides input; Alice's 3 entries |
| 2 | `secpass get -u alice gmail` | Password shown as `********` (fixed length) |
| 3 | `secpass get -u alice gmail --show` | Revealed only when asked: `Gm4il-Secret-77` |
| 4 | `secpass add -u alice spotify --login alice@mail.com --generate 24` | Random password generated, not printed |
| 5 | `secpass list -u bob` then `secpass get -u bob bank` | Bob sees only his own entry; Alice's `bank` does not exist for him |
| 6 | `secpass list -u alice` with a wrong password | Generic "Invalid username or master password." (exit code 3) |
| 7 | `secpass add -u alice ../../etc/passwd` | Path-like name rejected before any password prompt |
| 8 | `secpass add -u alice test --url "javascript:alert(1)"` | Only http/https URLs accepted |
| 9 | `Get-Content demo-data\users\alice.vault` | On disk: only header, salt, nonce and ciphertext |
| 10 | `Get-Content demo-data\secpass.log -Tail 8` | JSON events; no passwords, no entry names (records appear as ids) |
| 11 | `python demo/tamper_vault.py demo-data alice` then `secpass list -u alice` | One flipped bit and the vault refuses to open, even with the right password |
| 12 | `python demo/setup_demo.py` | Reset |
| 13 | `python -m pytest` | Full test suite passes in about 2 seconds |

Optional if there is time: `secpass shell -u alice` (log in once, type `list`,
`get gmail`, `exit`) and `secpass passwd -u alice` (change the master password;
every entry is re-encrypted).

## If something goes wrong

* "Too many failed attempts": more than 5 wrong passwords. Run
  `python demo/setup_demo.py` to reset.
* `python` not found: use `py` instead.
* A step fails unexpectedly: reset with `setup_demo.py` and continue from
  step 1; the demo does not depend on earlier steps except 11.
