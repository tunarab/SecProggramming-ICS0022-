"""Per-user access control on every record operation."""

import inspect
import json

import pytest

from conftest import secret
from errors import AccessDeniedError, RecordNotFoundError, SessionExpiredError, VaultIntegrityError
from vault import Vault


def add(vault, name, pw="S3cret-Pass!", **kw):
    with secret(pw) as s:
        return vault.add(name, s, **kw)


def test_users_cannot_see_each_others_entries(alice_vault, bob_vault):
    add(alice_vault, "gmail")
    assert bob_vault.list_names() == []
    with pytest.raises(RecordNotFoundError):
        bob_vault.get("gmail")
    with pytest.raises(RecordNotFoundError):
        bob_vault.reveal("gmail")


def test_same_entry_name_is_independent_per_user(alice_vault, bob_vault):
    add(alice_vault, "gmail", "Alice-Gmail-1!")
    add(bob_vault, "gmail", "Bob-Gmail-1!")
    with alice_vault.reveal("gmail") as a, bob_vault.reveal("gmail") as b:
        assert bytes(a.buffer) == b"Alice-Gmail-1!"
        assert bytes(b.buffer) == b"Bob-Gmail-1!"


OPERATIONS = {
    "add": lambda v: add(v, "new-entry"),
    "list": lambda v: v.list_names(),
    "get": lambda v: v.get("gmail"),
    "reveal": lambda v: v.reveal("gmail"),
    "update": lambda v: v.update("gmail", login="x@example.com"),
    "delete": lambda v: v.delete("gmail"),
    "passwd": lambda v: v.change_master_password("Brand-New-Pass-99!"),
}


@pytest.mark.parametrize("op", sorted(OPERATIONS))
def test_vault_used_with_another_users_session_is_denied(alice_vault, bob, op):
    """Even if code hands Bob's session to Alice's vault object, nothing runs."""
    add(alice_vault, "gmail")
    alice_vault.session = bob
    with pytest.raises(AccessDeniedError):
        OPERATIONS[op](alice_vault)


@pytest.mark.parametrize("op", sorted(OPERATIONS))
def test_every_operation_requires_an_active_session(alice_vault, op):
    add(alice_vault, "gmail")
    alice_vault.session.lock()
    with pytest.raises(SessionExpiredError):
        OPERATIONS[op](alice_vault)


@pytest.mark.parametrize("op", ["get", "reveal", "update", "delete"])
def test_record_owned_by_someone_else_is_denied(alice_vault, op):
    add(alice_vault, "gmail")
    with alice_vault.session.records() as records:
        for rec in records.values():
            rec["owner"] = "bob"  # simulate a record that is not Alice's
    with pytest.raises(AccessDeniedError):
        OPERATIONS[op](alice_vault)


def test_foreign_records_are_hidden_from_list(alice_vault):
    add(alice_vault, "gmail")
    add(alice_vault, "github")
    with alice_vault.session.records() as records:
        next(r for r in records.values() if r["name"] == "github")["owner"] = "bob"
    assert alice_vault.list_names() == ["gmail"]


def test_every_public_method_goes_through_the_access_check():
    """Complete mediation: a new public method without @mediated fails this test."""
    public = [name for name, fn in inspect.getmembers(Vault, inspect.isfunction)
              if not name.startswith("_")]
    assert public, "expected public record operations"
    for name in public:
        assert hasattr(getattr(Vault, name), "__wrapped__"), f"{name} is not @mediated"


def test_swapped_password_ciphertexts_are_detected(alice_vault):
    add(alice_vault, "gmail", "Gmail-Pass-1!")
    add(alice_vault, "bank", "Bank-Pass-1!")
    with alice_vault.session.records() as records:
        a, b = records.values()
        a["pw_ct"], b["pw_ct"] = b["pw_ct"], a["pw_ct"]
        a["pw_nonce"], b["pw_nonce"] = b["pw_nonce"], a["pw_nonce"]
    with pytest.raises(VaultIntegrityError):
        alice_vault.reveal("gmail")


def test_ciphertext_copied_from_another_user_does_not_decrypt(alice_vault, bob_vault):
    add(alice_vault, "gmail", "Alice-Gmail-1!")
    add(bob_vault, "gmail", "Bob-Gmail-1!")
    with alice_vault.session.records() as ar, bob_vault.session.records() as br:
        a, b = next(iter(ar.values())), next(iter(br.values()))
        b["pw_nonce"], b["pw_ct"] = a["pw_nonce"], a["pw_ct"]
    with pytest.raises(VaultIntegrityError):
        bob_vault.reveal("gmail")


def test_access_denied_is_logged(alice_vault, bob, log_path):
    add(alice_vault, "gmail")
    alice_vault.session = bob
    with pytest.raises(AccessDeniedError):
        alice_vault.list_names()
    events = [json.loads(line) for line in log_path.read_text().splitlines()]
    denied = [e for e in events if e["event"] == "access_denied"]
    assert denied and denied[-1]["user"] == "bob" and denied[-1]["reason"] == "not_vault_owner"
