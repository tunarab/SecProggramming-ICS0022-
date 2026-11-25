# Architecture (updated for Checkpoint 3)

```mermaid
flowchart TD
    U([User at the terminal]) -->|commands, getpass input| CLI

    subgraph TB[Trust boundary: SecPass process memory]
        CLI[CLI - main.py<br/>argparse, shell, error boundary]
        VAL[Validation - validation.py]
        UM[User management - users.py<br/>register, login, lockout]
        SES[Session - session.py<br/>key + index, idle auto-lock]
        V[Vault - vault.py<br/>record ops, access checks]
        CRY[Encryption - crypto_utils.py<br/>Argon2id, AES-256-GCM]
        MEM[SecretBytes - secure_memory.py]
        LOG[Audit log - audit_log.py]
    end

    CLI --> VAL
    CLI --> UM
    UM -->|creates| SES
    CLI --> V
    V -->|every op checks| SES
    UM --> CRY
    V --> CRY
    CRY --> MEM
    V --> ST
    UM --> ST

    ST[Storage - storage.py<br/>atomic writes, schema checks] -->|ciphertext only| DISK[(~/.secpass/users/*.vault<br/>*.meta.json)]
    LOG -->|JSON lines, no secrets| LOGF[(~/.secpass/secpass.log)]
```

## What changed since Checkpoint 1

The first design had one vault file and one user. Checkpoint 3 needs
per-user access control, so each user now has their own vault file,
encrypted with a key derived from their own master password.

## Where things live

| Item | Where | Protection |
|---|---|---|
| Master password | only typed at the getpass prompt | never stored anywhere |
| Vault key | memory only, in a SecretBytes buffer, while a session is open | wiped on lock, on exit and after idle timeout |
| Entry passwords | inside the vault, encrypted a second time per record | decrypted only for `get --show`, wiped right after printing |
| Entry names, logins, URLs | inside the encrypted vault | plaintext in memory only while unlocked |
| `users/<name>.vault` | disk, file mode 0600, folder 0700 | AES-256-GCM, header bound as associated data |
| `users/<name>.meta.json` | disk, 0600 | failed-login counter, not secret |
| `secpass.log` | disk, 0600 | JSON events, no secrets, no entry names |

## Data flow for `get gmail --show`

1. CLI parses the command and asks for the master password with getpass.
2. `users.login()` validates the username, checks the lockout file, reads the vault file (schema and size checks), derives the key with Argon2id and decrypts the index. A wrong password fails the GCM tag check.
3. A `Session` is created holding the key and the decrypted index.
4. `Vault.reveal()` checks the session is active, that the session user owns the vault, and that the record belongs to that user.
5. The record's password is decrypted into a SecretBytes buffer and written to stdout as bytes.
6. The buffer is wiped, then the session is locked (key wiped) before the program exits.

## Trust boundaries

* **Disk is untrusted.** Anyone with access to the files can read or edit them, so everything on disk is encrypted and authenticated, and every file is parsed as hostile input.
* **The terminal is a boundary.** Everything typed is validated before it reaches the vault or the log. Output never contains a password unless `--show` is used.
* **The log is outside the trust boundary.** It is plaintext on disk, so it gets record ids and event names, never secrets or entry names.
