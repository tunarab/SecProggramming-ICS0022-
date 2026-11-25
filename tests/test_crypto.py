"""Encryption and decryption correctness."""

import os

import pytest

import crypto_utils
from conftest import FAST_KDF, REAL_DEFAULT_KDF, secret
from crypto_utils import InvalidTag, decrypt, derive_key, encrypt, generate_salt
from secure_memory import SecretBytes


def new_key() -> SecretBytes:
    return SecretBytes.copy_of(os.urandom(32))


def test_roundtrip():
    key = new_key()
    nonce, ct = encrypt(key, b"hello vault", b"aad")
    with decrypt(key, nonce, ct, b"aad") as pt:
        assert bytes(pt.buffer) == b"hello vault"


def test_roundtrip_empty_and_unicode():
    key = new_key()
    for msg in (b"", "pässwörd 🔑".encode("utf-8"), os.urandom(5000)):
        nonce, ct = encrypt(key, msg, b"x")
        with decrypt(key, nonce, ct, b"x") as pt:
            assert bytes(pt.buffer) == msg


def test_wrong_key_fails():
    nonce, ct = encrypt(new_key(), b"data", b"aad")
    with pytest.raises(InvalidTag):
        decrypt(new_key(), nonce, ct, b"aad")


@pytest.mark.parametrize("position", [0, 5, -1, -16, -17])
def test_any_flipped_bit_is_detected(position):
    key = new_key()
    nonce, ct = encrypt(key, b"some secret data here", b"aad")
    tampered = bytearray(ct)
    tampered[position] ^= 0x01
    with pytest.raises(InvalidTag):
        decrypt(key, nonce, bytes(tampered), b"aad")


def test_wrong_nonce_fails():
    key = new_key()
    nonce, ct = encrypt(key, b"data", b"aad")
    with pytest.raises(InvalidTag):
        decrypt(key, os.urandom(12), ct, b"aad")


def test_wrong_associated_data_fails():
    key = new_key()
    nonce, ct = encrypt(key, b"data", b"owner=alice")
    with pytest.raises(InvalidTag):
        decrypt(key, nonce, ct, b"owner=bob")


def test_truncated_input_fails():
    key = new_key()
    with pytest.raises(InvalidTag):
        decrypt(key, os.urandom(12), b"short", b"")
    with pytest.raises(InvalidTag):
        decrypt(key, b"bad nonce", os.urandom(40), b"")


def test_nonce_is_fresh_every_time():
    key = new_key()
    nonces = {encrypt(key, b"same message", b"")[0] for _ in range(2000)}
    assert len(nonces) == 2000


def test_same_plaintext_gives_different_ciphertext():
    key = new_key()
    assert encrypt(key, b"same", b"")[1] != encrypt(key, b"same", b"")[1]


def test_key_derivation_is_deterministic_and_salted():
    salt1, salt2 = generate_salt(), generate_salt()
    with secret("Correct-Horse-42!") as pw:
        k1 = derive_key(pw, salt1, FAST_KDF)
        k2 = derive_key(pw, salt1, FAST_KDF)
        k3 = derive_key(pw, salt2, FAST_KDF)
    assert len(k1) == 32
    assert k1.equals(k2)
    assert not k1.equals(k3)


def test_different_passwords_give_different_keys():
    salt = generate_salt()
    with secret("Correct-Horse-42!") as a, secret("Correct-Horse-43!") as b:
        assert not derive_key(a, salt, FAST_KDF).equals(derive_key(b, salt, FAST_KDF))


def test_empty_password_refused():
    with pytest.raises(ValueError):
        derive_key(SecretBytes(0), generate_salt(), FAST_KDF)


def test_default_kdf_meets_owasp_minimum():
    # OWASP Password Storage Cheat Sheet: Argon2id with at least
    # 19 MiB memory, 2 iterations, 1 degree of parallelism
    assert REAL_DEFAULT_KDF.memory_cost >= 19 * 1024
    assert REAL_DEFAULT_KDF.time_cost >= 2
    assert REAL_DEFAULT_KDF.parallelism >= 1


def test_real_default_parameters_work():
    with secret("Correct-Horse-42!") as pw:
        key = derive_key(pw, generate_salt(), REAL_DEFAULT_KDF)
    assert len(key) == 32


def _track_secretbytes(monkeypatch):
    created = []

    class Tracked(SecretBytes):
        __slots__ = ()

        def __init__(self, size=0):
            super().__init__(size)
            created.append(self)

    monkeypatch.setattr(crypto_utils, "SecretBytes", Tracked)
    return created


def test_failed_decrypt_wipes_every_buffer(monkeypatch):
    """GCM's update_into writes plaintext before the tag is checked.
    When the tag fails, that buffer must be zeroed."""
    key = new_key()
    nonce, ct = encrypt(key, b"top secret", b"right")
    created = _track_secretbytes(monkeypatch)
    with pytest.raises(InvalidTag):
        decrypt(key, nonce, ct, b"wrong")
    assert created, "decrypt should use a SecretBytes scratch buffer"
    assert all(buf.wiped for buf in created)


def test_successful_decrypt_wipes_scratch_buffer(monkeypatch):
    key = new_key()
    nonce, ct = encrypt(key, b"top secret", b"aad")
    created = _track_secretbytes(monkeypatch)
    result = decrypt(key, nonce, ct, b"aad")
    leftovers = [buf for buf in created if not buf.wiped]
    assert leftovers == [result]  # only the returned buffer is still alive
    result.wipe()
