# Progress notes

## Final submission (Week 14)

- **Change master password** (`passwd`): re-authenticates with the current
  password, derives a new key with a new salt, re-encrypts the vault and every
  stored password under it, and replaces the file in one atomic rename. A
  failure part-way leaves the old vault and old key in use. It also moves old
  vaults to the current Argon2 settings. The new password must differ from the
  old one.
- **Fail-early validation:** entry name, login and URL are checked before the
  master password prompt, so bad input costs no Argon2 run.
- **Live demo kit:** `demo/setup_demo.py` builds a known demo folder (refuses to
  delete any folder it did not create); `demo/tamper_vault.py` flips one bit to
  show integrity checking; `docs/DEMO.md` lists every step.
- **Documentation:** `docs/USER_MANUAL.md`, `docs/test-results.txt`, final
  report in `docs/SecPass_Final_Report.pdf`.
- **Tests:** 214, all passing. 5 more deliberate bugs in the new code were
  each caught by a test (18 in total). One of them showed a weak test: the old
  key was being wiped by garbage collection anyway, so the test now holds a
  reference and checks the explicit wipe.

## Checkpoint 3: near-final state (Week 12)

### Done

- **Per-user access control.** Moved from one shared vault to one vault per
  user (`users/<name>.vault`). Every record operation goes through
  `Vault._authorize()` (session active, session user owns the vault) and
  `_find()` (record belongs to the session user). A test fails if someone
  adds a public method to `Vault` without the `@mediated` decorator.
- **Secure memory handling.** Keys and decrypted data are kept in
  `SecretBytes` (a bytearray that is zeroed on wipe). Argon2 writes the key
  straight into it and AES-GCM decrypts into it with `update_into()`, so no
  extra unwipeable copies are made. Passwords stay encrypted per record in
  memory and are only decrypted for `get --show`. Sessions are locked
  (key wiped) after every command, on exit and after 5 minutes idle in the
  shell. Core dumps are disabled on Linux/macOS.
- **Input validation on all fields.** Allow-list rules for usernames,
  entry names, logins, URLs, passwords, the master password and shell input.
  Unicode NFKC canonicalization for identifiers, length checks in both
  characters and UTF-8 bytes, control and bidi characters rejected,
  Windows device names (`con`, `nul`, ...) rejected as usernames.
  Vault files are validated as untrusted input too.
- **Structured logging and error handling.** JSON-lines audit log with
  redaction, record ids instead of names, 0600 permissions, symlink
  refused. Every expected error has a fixed user message and exit code;
  unexpected errors are caught at the top, logged by type only, and the
  user sees a generic message.
- **Login hardening.** Same error for unknown user and wrong password, a
  dummy Argon2 run for unknown users (timing), lockout after 5 failures
  for 5 minutes.
- **Tests.** 199 pytest tests, all passing. I also broke 13 security checks
  on purpose (removed the wipe, the owner check, the redaction, etc.) and
  confirmed each one makes at least one test fail.
- **Static analysis.** `bandit -r src`: no high or medium issues; 3 low
  ("try/except/pass") in the best-effort memory-locking and core-dump code,
  where ignoring an unsupported platform is intended. `pip-audit` on the
  requirements: no known vulnerabilities.

### Still to do before the final submission

- Change-master-password command (done in the final version)
- Final report and presentation (done)

## Checkpoint 2: core requirements (Week 9)

Single-user vault encrypted at rest with Argon2id + AES-256-GCM, master
password authentication (the vault only opens when GCM decryption
succeeds), CLI with init/add/get/list/delete, passwords masked by default.
Tested manually.

## Checkpoint 1: threat model and architecture (Week 4)

Architecture diagram, threat model, choice of Python with `cryptography`
and `argon2-cffi`, initial vault format, README.
