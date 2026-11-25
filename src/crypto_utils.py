"""
crypto_utils.py  (encryption module)

  * Argon2id turns the master password into a 256-bit key.
  * AES-256-GCM encrypts data and authenticates it together with some
    "associated data" (AAD). The AAD is not encrypted, but if it does not
    match at decryption time, decryption fails. We use it to bind a
    ciphertext to its owner and its record, so ciphertexts cannot be
    swapped between users or between records.

Compared to Checkpoint 2, the key and every decrypted plaintext are now
written straight into SecretBytes buffers (Argon2's C core writes into our
bytearray, AES-GCM uses update_into), so we never create an extra immutable
copy of them that we could not wipe.
"""

from __future__ import annotations

import os

from argon2.low_level import ARGON2_VERSION, Type, core, ffi, lib
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import config
from config import KdfParams
from secure_memory import SecretBytes

__all__ = ["InvalidTag", "generate_salt", "derive_key", "encrypt", "decrypt"]


def generate_salt() -> bytes:
    return os.urandom(config.SALT_LENGTH)


def derive_key(password: SecretBytes, salt: bytes, params: KdfParams) -> SecretBytes:
    """Run Argon2id and write the key directly into a SecretBytes buffer."""
    if len(password) == 0:
        raise ValueError("empty password")
    key = SecretBytes(config.KEY_LENGTH)
    c_out = ffi.from_buffer("uint8_t[]", key.buffer, require_writable=True)
    c_pwd = ffi.from_buffer("uint8_t[]", password.buffer)
    c_salt = ffi.new("uint8_t[]", salt)
    ctx = ffi.new("argon2_context *", dict(
        version=ARGON2_VERSION,
        out=c_out, outlen=config.KEY_LENGTH,
        pwd=c_pwd, pwdlen=len(password),
        salt=c_salt, saltlen=len(salt),
        secret=ffi.NULL, secretlen=0, ad=ffi.NULL, adlen=0,
        t_cost=params.time_cost, m_cost=params.memory_cost,
        lanes=params.parallelism, threads=params.parallelism,
        allocate_cbk=ffi.NULL, free_cbk=ffi.NULL,
        flags=lib.ARGON2_DEFAULT_FLAGS,
    ))
    rc = core(ctx, Type.ID.value)
    # release the C views of our buffers before anyone tries to wipe them
    del ctx, c_out, c_pwd
    if rc != lib.ARGON2_OK:
        key.wipe()
        raise ValueError("key derivation failed")
    return key


def encrypt(key: SecretBytes, plaintext, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt with AES-256-GCM. Returns (nonce, ciphertext || tag).

    A fresh random nonce every call. Reusing a nonce with the same key
    breaks GCM completely, so the nonce is never passed in by the caller."""
    nonce = os.urandom(config.NONCE_LENGTH)
    enc = Cipher(algorithms.AES(key.buffer), modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(aad)
    ciphertext = enc.update(plaintext) + enc.finalize()
    return nonce, ciphertext + enc.tag


def decrypt(key: SecretBytes, nonce: bytes, data: bytes, aad: bytes) -> SecretBytes:
    """Decrypt AES-256-GCM into a SecretBytes buffer.

    Raises InvalidTag if the key is wrong, the data was modified, or the
    AAD does not match.

    Note: update_into() writes plaintext into the buffer before finalize()
    checks the tag, so on failure the buffer briefly holds unverified data.
    It is wiped before the exception leaves this function."""
    if len(nonce) != config.NONCE_LENGTH or len(data) < config.TAG_LENGTH:
        raise InvalidTag()
    ciphertext, tag = data[:-config.TAG_LENGTH], data[-config.TAG_LENGTH:]
    dec = Cipher(algorithms.AES(key.buffer), modes.GCM(nonce, tag)).decryptor()
    dec.authenticate_additional_data(aad)

    scratch = SecretBytes(len(ciphertext) + 15)  # update_into needs block_size - 1 spare bytes
    try:
        written = dec.update_into(ciphertext, scratch.buffer)
        dec.finalize()
        return SecretBytes.copy_of(memoryview(scratch.buffer)[:written])
    finally:
        scratch.wipe()
