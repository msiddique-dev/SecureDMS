# Threat Model

Method: data-flow diagram with trust boundaries, then STRIDE per asset.

![Threat model](diagrams/threat_model.png)

## Assets

| ID | Asset | Security property |
|---|---|---|
| A1 | Document contents | Confidentiality, integrity |
| A2 | Document metadata (names, types) | Confidentiality |
| A3 | User credentials (passwords) | Confidentiality |
| A4 | User private keys and DEKs | Confidentiality |
| A5 | Permission/ACL records | Integrity |
| A6 | Audit trail | Integrity, availability |
| A7 | Service availability | Availability |

## Trust boundaries

- **TB1** Browser ↔ server (network): everything from the client is untrusted.
- **TB2** Application process: trusted for plaintext and unlocked keys. Upload parts are buffered in memory. Host paging and crash dumps remain deployment concerns.
- **TB3** Persistence (DB + blob storage): **assumed to be stealable** (backups, disk images, misconfigured buckets).
- **TB4** Secrets (audit key + anchor): separate location with tighter permissions.

## Adversaries

1. **External attacker**: no account, or a phished/stuffed one.
2. **Malicious insider user**: a valid account trying to exceed its rights.
3. **Storage thief / rogue operator**: read and write access to the DB/storage files, but not to the running process memory or the secrets directory.
4. **Malicious administrator**: a legitimate admin account trying to read user data.

## STRIDE analysis and mitigations

| # | STRIDE | Threat | Asset | Mitigation in SecureDMS | Residual risk |
|---|---|---|---|---|---|
| T1 | Spoofing | Credential guessing and stuffing | A3 | Argon2id, lockout, uniform errors, dummy verification and request limits | No MFA; shared process/IP limits and account lockout can affect legitimate users |
| T2 | Spoofing | Session hijacking | A1 | 256-bit random token, HttpOnly, SameSite=Strict, Secure (with TLS), idle 15 min and absolute 8 h timeouts, logout destroys server-side state | XSS on another app of the same site |
| T3 | Tampering | CSRF forces actions | A1, A5 | Session token for authenticated POSTs. Signed, expiring browser-bound token for anonymous login and registration. SameSite=Strict cookies. | Live browser and server remain trusted |
| T4 | Elevation | IDOR: change a document ID | A1 | Central `authorize()`; 404 for no permission; random UUIDs | — |
| T5 | Elevation | Viewer performs editor/owner/admin actions | A1, A5 | Policy table, server-side checks, role fixed server-side at registration | — |
| T6 | Info. disclosure | Theft of DB + storage | A1, A2, A4 | Envelope encryption; filenames encrypted; DEKs wrapped per user; private keys sealed by Argon2id-derived key | Sizes, counts, sharing graph visible; offline password guessing |
| T7 | Tampering | Modify / swap ciphertext on disk | A1 | GCM tag with AAD binding; SHA-256 check; Ed25519 manifest signature; download refused (409) and ALERT logged | Deletion of a blob = availability loss (needs backups) |
| T8 | Tampering | Change DB metadata (hash, signer) | A1 | Manifest signature verified against the signer's public key | Attacker who replaces a user's *public key* in the DB as well (needs key transparency/pinning) |
| T9 | Info. disclosure | Revoked user keeps reading | A1 | Remove grant, then rekey healthy content or pause release pending owner replacement | Previously obtained plaintext and historical keys remain outside application control |
| T10 | Info. disclosure | Administrator reads user documents | A1, A2 | Admin role has no document rights and holds no wrapped DEKs | An application admin can read a separately granted document. A server operator can access plaintext and unlocked keys. |
| T11 | Repudiation | User denies uploading/changing a version | A1 | Ed25519 manifest verification against the configured signer and server audit evidence | — |
| T12 | Repudiation / tampering | Audit records edited or deleted | A6 | HMAC chain, guarded appends, authenticated head and audited SQLite mutations | Same-host rollback of both files and audit-key compromise |
| T13 | Info. disclosure | Secrets leaking into logs | A3, A4 | New events omit raw filter values, failed credential inputs, malformed identifiers and exception text | Historical records are retained; audit still contains identifiers and IP addresses |
| T14 | Info. disclosure | Stored XSS via uploaded HTML/SVG | A3 | Always `application/octet-stream` + `attachment` + `nosniff`; strict CSP; Jinja auto-escaping | — |
| T15 | Info. disclosure | Shared-link leakage (history, Referer) | A1 | No bearer links; `Referrer-Policy: no-referrer`; `Cache-Control: no-store` | — |
| T16 | DoS | Large uploads and authentication requests | A7 | Body, multipart and concurrency limits plus in-process authentication throttling | Buffering consumes memory and budgets are process-local |
| T17 | Tampering | Path traversal via filename or ID | A1 | IDs validated as canonical UUIDs; blob IDs hex-only; uploaded names reduced to a safe basename | — |

## Assumptions

- The server host and the running process are trusted during operation (TB2).
- TLS is provided by the deployment (reverse proxy).
- Library implementations (pyca/cryptography over OpenSSL, argon2-cffi) are correct.
- The OS random number generator (`os.urandom` / `secrets`) is secure.
