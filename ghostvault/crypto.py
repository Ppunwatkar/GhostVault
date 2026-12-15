"""Cryptographic primitives. Everything here is a thin wrapper around libsodium
(via PyNaCl). No custom cryptography is implemented in this project.

- Key derivation: Argon2id (memory-hard, resists GPU/ASIC cracking)
- Encryption:     XChaCha20-Poly1305 (authenticated: tampering is detected)
"""

import unicodedata

import nacl.bindings as sodium
import nacl.exceptions
import nacl.pwhash
import nacl.utils

SALT_LEN = nacl.pwhash.argon2id.SALTBYTES          # 16
KEY_LEN = 32
NONCE_LEN = sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES  # 24
TAG_LEN = sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES       # 16

# KDF cost. These are fixed by the format version on purpose: storing them in
# a header would make the file recognisable. "Moderate" = 3 passes, 256 MiB.
# Tests lower these through this dict to run quickly.
KDF = {
    "ops": nacl.pwhash.argon2id.OPSLIMIT_MODERATE,
    "mem": nacl.pwhash.argon2id.MEMLIMIT_MODERATE,
}


def random_bytes(n: int) -> bytes:
    return nacl.utils.random(n)


def normalize_password(password: str) -> bytes:
    # NFC normalisation so the same password typed on different OSes/keyboards
    # produces the same bytes.
    return unicodedata.normalize("NFC", password).encode("utf-8")


def derive_key(password: str, salt: bytes) -> bytes:
    return nacl.pwhash.argon2id.kdf(
        KEY_LEN,
        normalize_password(password),
        salt,
        opslimit=KDF["ops"],
        memlimit=KDF["mem"],
    )


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Returns nonce || ciphertext || tag."""
    nonce = random_bytes(NONCE_LEN)
    ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, nonce, key)
    return nonce + ct


def decrypt(key: bytes, blob: bytes, aad: bytes):
    """Returns plaintext, or None if the key is wrong or the data was altered."""
    nonce, ct = blob[:NONCE_LEN], blob[NONCE_LEN:]
    try:
        return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(ct, aad, nonce, key)
    except nacl.exceptions.CryptoError:
        return None
