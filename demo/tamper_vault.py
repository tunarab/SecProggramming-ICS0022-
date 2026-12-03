"""
tamper_vault.py - flip one bit in a user's encrypted vault, to show that
AES-GCM detects the change.

    python demo/tamper_vault.py demo-data alice

After this, every command for that user fails with "Invalid username or
master password." even with the right password: the GCM tag no longer
matches, and GCM cannot tell a modified file from a wrong key, so the tool
refuses to decrypt instead of returning corrupted data. (Each try also
counts as a failed login.) Run setup_demo.py to reset.
Only works on a folder created by setup_demo.py.
"""

import base64
import json
import sys
from pathlib import Path


def main(argv):
    if len(argv) != 3:
        print("usage: python demo/tamper_vault.py <demo-folder> <username>")
        return 1
    folder, user = Path(argv[1]), argv[2]
    if not (folder / ".secpass-demo").exists():
        print("Refusing: this only works on a folder made by demo/setup_demo.py")
        return 1
    path = folder / "users" / f"{user}.vault"
    doc = json.loads(path.read_text())
    ct = bytearray(base64.b64decode(doc["ciphertext"]))
    position = len(ct) // 2
    ct[position] ^= 0x01
    doc["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    path.write_text(json.dumps(doc, indent=2))
    print(f"Flipped 1 bit at byte {position} of {user}'s ciphertext ({len(ct)} bytes).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
