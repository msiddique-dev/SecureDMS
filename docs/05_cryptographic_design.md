# Cryptographic Design

## 1. Libraries

| Library | Used for | Why trusted |
|---|---|---|
| `cryptography` (pyca), backed by OpenSSL | AES-GCM, X25519, Ed25519, HKDF, SHA-256 | Maintained by the Python Cryptographic Authority, widely audited, high-level "hazmat" APIs used only as documented |
| `argon2-cffi` | Argon2id password hashing and key derivation | Reference implementation of the Password Hashing Competition winner (RFC 9106) |
| Python `secrets` / `os.urandom` | Tokens, salts, IDs, nonces | OS cryptographically secure RNG |

No algorithm is implemented by us. `app/crypto.py` only combines library calls.

## 2. Algorithms and parameters

| Purpose | Algorithm | Parameters | Rationale |
|---|---|---|---|
| Document encryption | AES-256-GCM | 256-bit DEK, 96-bit random nonce, 128-bit tag, AAD=`sdms-doc\|doc_id\|version` | Authenticated encryption gives confidentiality + integrity in one step; hardware-accelerated; AAD stops ciphertext being swapped between documents/versions |
| Metadata encryption | AES-256-GCM | same DEK, AAD=`sdms-meta\|doc_id\|version` | Hides filenames and types |
| DEK wrapping (sharing) | X25519 ECDH + HKDF-SHA256 + AES-256-GCM | Fresh ephemeral key per wrap; context binds document ID, version and recipient | A later compromise of the recipient private key can expose historical DEKs if old wraps were retained |
| Signatures | Ed25519 | 32-byte public keys, 64-byte signatures | Authenticity depends on the trusted server and SQLite signer-key binding |
| Password verification | Argon2id | m=64 MiB, t=3, p=4, 16-byte salt | Memory-hard, resists GPUs/ASICs; RFC 9106 recommended profile |
| Private-key sealing | Argon2id (KDF) → AES-256-GCM | Separate 16-byte salt; AAD=`sdms-userkeys\|user_id` | The stored verification hash cannot double as a decryption key |
| Blob integrity | SHA-256 | — | Supports a keyless internal blob check combined with signature verification |
| Audit chain and anchor | HMAC-SHA256 | 256-bit secret outside SQLite and a domain-separated anchor key | Protects event authentication and the stored head |

Alternatives considered: AES-CBC + HMAC (more parts to get wrong; GCM is a single AEAD), ChaCha20-Poly1305 (a good alternative; AES-GCM chosen for hardware acceleration and course familiarity), RSA-OAEP for wrapping (larger keys, slower; X25519 is simpler to use safely), bcrypt/PBKDF2 (weaker against GPU attacks than Argon2id).

## 3. Key hierarchy

```
user password
   ├─ Argon2id(salt1) ──> pw_hash                     (verification only)
   └─ Argon2id(salt2) ──> password key (KEK_user)
                              └─ AES-GCM seals ──> X25519 priv + Ed25519 priv
                                                        │
DEK (per document version) ── wrapped with X25519 ──────┘ (one wrapped copy per authorised user)
   └─ AES-GCM encrypts ──> document blob + encrypted metadata

audit key (file, 0600) ── HMAC-SHA256 ──> audit chain
```

## 4. Key lifecycle

| Key | Created | Stored | In use | Rotated / destroyed |
|---|---|---|---|---|
| User X25519/Ed25519 | Registration | Sealed in `users.priv_blob` | Unlocked during login | Password change re-seals the same key pairs. Logout and expiry cleanup release session references. |
| Password-derived key | Each login / password change | Never | Momentarily | Discarded right after use |
| DEK | Upload, replacement and healthy rekey | Wrapped per user | Share, download and revoke | Fresh key after successful rekey. Cleanup of prior ciphertext and wraps cannot remove backup copies. |
| Ephemeral X25519 (wrap) | Each wrap | Public part only (in the wrapped blob) | Once | Private part discarded immediately |
| Audit HMAC key | First start | `instance_secrets/audit_hmac.key` | Every log write/verify | Manual rotation (start a new chain segment) — future work |

## 5. Trust assumptions and their limits

1. **The running server is trusted.** Plaintext and the private keys of logged-in users exist in its memory. Someone controlling the live process (or the code) could capture them. Full client-side end-to-end encryption would remove this assumption, at the cost of browser key management. This is the main documented trade-off.
2. **SQLite policy and key bindings are trusted.** A database writer can change roles or grants, redirect future wraps, substitute signer keys, or restore an earlier matching document version. Independent identity binding and rollback detection are deferred.
3. **TLS protects data in transit** (deployment responsibility).
4. **Nonces:** random 96-bit GCM nonces are safe here because every DEK encrypts only two messages (content and metadata) before being replaced.
5. **Length leakage:** GCM does not hide plaintext length. Padding to size buckets was considered but not implemented.
