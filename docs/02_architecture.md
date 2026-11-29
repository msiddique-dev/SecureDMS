# System Architecture

![Architecture](diagrams/architecture.png)

## Components

| Component | File | Responsibility |
|---|---|---|
| Web layer | `app/routes.py`, `app/templates/`, `app/static/` | Input validation, bounded memory-backed uploads, server-rendered pages, responsive tables and security status. |
| Authentication | `app/auth.py` | Argon2id, lockout, request throttles, signed anonymous form tokens, session CSRF and expiry. |
| Authorization | `app/access.py` | Central `authorize(user, doc_id, action)` policy for existing-document actions. |
| Document service | `app/documents.py` | Envelope encryption, blob storage, sharing, re-keying on revocation, integrity verification, deletion. |
| Crypto | `app/crypto.py` | Thin wrappers around `cryptography` / `argon2-cffi`. No home-made algorithms. |
| Audit | `app/audit.py` | HMAC chain, authenticated head, audited SQLite transactions and full-chain verification. |
| Persistence | `app/db.py` | SQLite schema, append-only triggers. |

## Main data flows

1. **Login**: signed browser-bound form token and rate check → Argon2id verification and separate KDF → unlocked keys in process session → opaque `HttpOnly; SameSite=Strict` cookie.
2. **Upload**: bounded memory-backed multipart parsing → encrypt content and metadata → sign manifest and write ciphertext blob → commit document, owner wrap and audit event together.
3. **Download**: authorize → verify one ciphertext read → unwrap DEK and authenticate/decrypt the same buffer → check plaintext hash → record event → return a buffered attachment.
4. **Share**: authorize owner → wrap current DEK to the recipient → commit grant and audit event together.
5. **Revoke**: authorize owner → remove grant and rekey if healthy. On stored-content failure, remove the grant and set `rekey_required` to pause release until owner replacement.
6. **Audit**: authenticate and compare the previous head → commit SQLite business state and event together → replace the authenticated anchor file. An anchor-write failure blocks subsequent mutations.

## Deployment notes

- The bundled server is Flask's development server bound to `127.0.0.1`. In production, run it behind a TLS-terminating reverse proxy (nginx/Caddy) and set `SDMS_COOKIE_SECURE=1`. This enables `Secure` cookies and HSTS.
- Run one threaded process. The process-local lock serializes document and audit operations. The `python run.py` entry point sweeps expired sessions every 30 seconds. Cleanup releases key references without guaranteeing zeroization.
- Paths are configurable through `SDMS_DATA_DIR` and `SDMS_SECRETS_DIR`, so the secrets directory can live on a different volume or mount from the data.
