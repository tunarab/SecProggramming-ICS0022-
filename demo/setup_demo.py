"""
setup_demo.py - create a fresh demo folder for the live demonstration.

    python demo/setup_demo.py            # creates ./demo-data
    python demo/setup_demo.py other-dir  # or another folder

It registers two users (alice, bob) with known demo passwords and adds a
few entries, so every demo starts from the same state. Run it again to
reset after the tamper demo.

Safety: it only ever deletes a folder that it created itself (marked with a
.secpass-demo file), so it cannot wipe a real ~/.secpass vault by mistake.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import audit_log  # noqa: E402
from secure_memory import SecretBytes  # noqa: E402
from storage import ensure_private_dir  # noqa: E402
from users import UserManager  # noqa: E402
from vault import Vault, generate_password  # noqa: E402

MARKER = ".secpass-demo"

DEMO_USERS = {
    "alice": "Purple-Tiger-2026!",
    "bob": "Green-Falcon-2026!",
}

# name, login, url, password (None = generated)
DEMO_ENTRIES = {
    "alice": [
        ("gmail", "alice@gmail.com", "https://mail.google.com", "Gm4il-Secret-77"),
        ("bank", "alice.k", "https://bank.example.com", "B4nk-Pass-Phrase!"),
        ("github", "alice-dev", "https://github.com", None),
    ],
    "bob": [
        ("gmail", "bob@gmail.com", "https://mail.google.com", "Bobs-Gmail-123"),
    ],
}


def main(argv: list[str]) -> int:
    target = Path(argv[1] if len(argv) > 1 else "demo-data").resolve()

    if target.exists():
        if not (target / MARKER).exists():
            print(f"Refusing to delete {target}: it was not created by this script.")
            return 1
        shutil.rmtree(target)

    ensure_private_dir(target)
    (target / MARKER).write_text("created by demo/setup_demo.py\n")
    audit_log.configure(target)

    users = UserManager(target)
    for username, master in DEMO_USERS.items():
        users.register(username, master)
        session = users.login(username, master)
        vault = Vault(session, target)
        for name, login, url, password in DEMO_ENTRIES[username]:
            secret = generate_password(20) if password is None else SecretBytes.from_str(password)
            with secret:
                vault.add(name, secret, login=login, url=url)
        session.lock()
    audit_log.shutdown()

    print(f"Demo data ready in {target}")
    for username, master in DEMO_USERS.items():
        names = ", ".join(sorted(e[0] for e in DEMO_ENTRIES[username]))
        print(f"  {username:<6} master password: {master:<18} entries: {names}")
    print(f"\nTry:  python src/main.py --data-dir {target.name} list -u alice")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
