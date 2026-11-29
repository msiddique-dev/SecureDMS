"""
Cryptographic primitives for SecureDMS.

All primitives come from vetted libraries (pyca/cryptography and argon2-cffi).
Nothing here implements an algorithm from scratch; this module only *composes*
library primitives into the envelope-encryption scheme described in
docs/04_cryptographic_design.md.

Summary of the scheme
---------------------
* Passwords     -> Argon2id hash (verification) + separate Argon2id KDF (key unlock)
* User keys     -> X25519 (key agreement) + Ed25519 (signatures), private halves
                   encrypted with AES-256-GCM under the password-derived key
* Documents     -> random 256-bit DEK per document version, AES-256-GCM,
                   AAD binds ciphertext to (doc_id, version)
* DEK sharing   -> DEK wrapped separately for every authorised user with an
                   ECIES-style construction: ephemeral X25519 + HKDF-SHA256 + AES-256-GCM
* Integrity     -> GCM tag (per decrypt) + SHA-256 of stored blob + Ed25519 signature
                   over a canonical manifest (doc_id, version, blob hash, size, signer)
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

NONCE_LEN = 12
KEY_LEN = 32

__all__ = [
    "InvalidTag",
    "InvalidSignature",
    "UserKeys",
    "aead_encrypt",
    "aead_decrypt",
    "derive_password_key",
    "generate_user_keys",
    "seal_user_keys",
    "open_user_keys",
    "new_dek",
    "wrap_dek",
    "unwrap_dek",
    "sha256_hex",
    "manifest",
    "sign",
    "verify_signature",
    "hmac_sha256_hex",
]


# --------------------------------------------------------------------------- AEAD
def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """AES-256-GCM. Output = nonce(12) || ciphertext || tag(16).

    A fresh random 96-bit nonce is used for every call. Because every DEK is
    random and used for a single document version, nonce reuse risk is negligible.
    """
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    """Raises cryptography.exceptions.InvalidTag if key, data or AAD is wrong."""
    if len(blob) < NONCE_LEN + 16:
        raise InvalidTag()
    return AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)


# ---------------------------------------------------------------- password KDF
def derive_password_key(password: str, salt: bytes, params: dict) -> bytes:
    """Argon2id key derivation used to unlock a user's private keys.

    This is deliberately separate from the Argon2id *verification* hash stored
    in users.pw_hash (different salt, different purpose) so the stored hash can
    never be used directly as a decryption key.
    """
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=params["time_cost"],
        memory_cost=params["memory_cost"],
        parallelism=params["parallelism"],
        hash_len=KEY_LEN,
        type=Type.ID,
    )


# ------------------------------------------------------------------- user keys
@dataclass
class UserKeys:
    enc_private: X25519PrivateKey
    sig_private: Ed25519PrivateKey

    @property
    def enc_public_bytes(self) -> bytes:
        return _raw_pub(self.enc_private.public_key())

    @property
    def sig_public_bytes(self) -> bytes:
        return _raw_pub(self.sig_private.public_key())


def _raw_pub(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _raw_priv(priv) -> bytes:
    return priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def generate_user_keys() -> UserKeys:
    return UserKeys(X25519PrivateKey.generate(), Ed25519PrivateKey.generate())


def seal_user_keys(keys: UserKeys, password_key: bytes, user_id: str) -> bytes:
    """Encrypt both private keys under the password-derived key."""
    raw = _raw_priv(keys.enc_private) + _raw_priv(keys.sig_private)
    return aead_encrypt(password_key, raw, b"sdms-userkeys|" + user_id.encode())


def open_user_keys(blob: bytes, password_key: bytes, user_id: str) -> UserKeys:
    raw = aead_decrypt(password_key, blob, b"sdms-userkeys|" + user_id.encode())
    return UserKeys(
        X25519PrivateKey.from_private_bytes(raw[:32]),
        Ed25519PrivateKey.from_private_bytes(raw[32:64]),
    )


# ------------------------------------------------------------------- DEK wrap
def new_dek() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def _wrap_kdf(shared: bytes, eph_pub: bytes, rcpt_pub: bytes, context: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=eph_pub + rcpt_pub,
        info=b"sdms-dek-wrap-v1|" + context,
    ).derive(shared)


def wrap_dek(dek: bytes, recipient_enc_pub: bytes, context: bytes) -> bytes:
    """ECIES-style wrap: ephemeral X25519 -> HKDF-SHA256 -> AES-256-GCM.

    context binds the wrapped key to (doc_id, version, recipient_id) so a wrapped
    key copied into another permission row will fail to unwrap.
    Output = eph_pub(32) || nonce(12) || ct(32) || tag(16)
    """
    eph = X25519PrivateKey.generate()
    eph_pub = _raw_pub(eph.public_key())
    shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient_enc_pub))
    kek = _wrap_kdf(shared, eph_pub, recipient_enc_pub, context)
    return eph_pub + aead_encrypt(kek, dek, context)


def unwrap_dek(wrapped: bytes, keys: UserKeys, context: bytes) -> bytes:
    eph_pub, rest = wrapped[:32], wrapped[32:]
    my_pub = keys.enc_public_bytes
    shared = keys.enc_private.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    kek = _wrap_kdf(shared, eph_pub, my_pub, context)
    return aead_decrypt(kek, rest, context)


# ------------------------------------------------------------ hashing/signing
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def manifest(doc_id: str, version: int, blob_sha256: str, size: int, signer_id: str) -> bytes:
    """Canonical byte string that the uploader signs."""
    return f"sdms-manifest-v1|{doc_id}|{version}|{blob_sha256}|{size}|{signer_id}".encode()


def sign(keys: UserKeys, message: bytes) -> bytes:
    return keys.sig_private.sign(message)


def verify_signature(sig_pub: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(sig_pub).verify(signature, message)
        return True
    except InvalidSignature:
        return False


def hmac_sha256_hex(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()
