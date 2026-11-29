# Part 1 — Security Research and Design

For each problem area we record the **alternatives considered**, the **selected approach**, the **reasons**, and the **limitations**. Question numbers follow the project brief.

## 1. Data Storage and Confidentiality

**1.1 How will uploaded documents be stored?**
Alternatives: (a) BLOBs inside the database; (b) plain files on the server's disk; (c) object storage (S3/MinIO); (d) encrypted files in a dedicated blob directory.
**Selected: (d)** — each document version is one file in `data/storage/`, named by a random 128-bit hex ID (`secrets.token_hex(16)`), containing only AES-256-GCM ciphertext. File permissions are `0600`.
Reasons: keeps the database small; separates the two stores so that one compromise alone gives less; random names reveal nothing about owner or title; the design ports directly to object storage later.
Limitation: two stores must stay consistent. We write the blob first and only then commit the database row; on failure the new blob is deleted (no orphaned readable data, since blobs are ciphertext anyway).

**1.2 Original form, protected form, or a combination?**
The application parses uploads in bounded memory-backed streams and encrypts them before blob persistence. The 20 MiB request limit includes multipart overhead. Form memory, part count and concurrent multipart requests are also limited. Host paging and crash dumps remain deployment concerns.

**1.3 At what point does protection happen?**
Alternatives: client-side in the browser (true end-to-end), server-side before writing, or storage-layer only (full-disk / database encryption).
**Selected: server-side envelope encryption before blob persistence.** Volume encryption complements this design against theft of a powered-off disk. Client-side E2EE reduces server trust but requires browser key management and recovery. The running server remains trusted.

**1.4 What goes in the database, and what is stored separately?**

| Location | Contents |
|---|---|
| Database (`data/sdms.db`) | users (Argon2id hash, public keys, *sealed* private keys), documents (**encrypted** filename/MIME, ciphertext hash, signature, version), permissions (per-user **wrapped** DEKs, role, expiry), audit log |
| Blob store (`data/storage/`) | ciphertext only |
| Secrets dir (`instance_secrets/`) | audit HMAC key, audit head anchor — never in the DB or storage |
| Server memory only | unlocked user private keys for active sessions, plaintext during a request |

**1.5 If an attacker gains the document storage, what can they learn?**
Blob storage exposes file sizes, counts and timestamps. A database copy adds users, sharing relationships, audit history and password verifiers susceptible to offline guessing. Database writes and live server compromise are distinct risks.

## 2. Cryptographic Protection

**2.1 Only authorised users can read.** Each document version gets a fresh random 256-bit DEK and is encrypted with AES-256-GCM. The DEK is never stored in the clear: it is *wrapped* separately for each authorised user with an ECIES-style construction (ephemeral X25519 → HKDF-SHA256 → AES-256-GCM). Only a user who can unlock their own X25519 private key (i.e. knows their password) can unwrap it. Access control is therefore enforced **twice**: by the server's authorization check, and cryptographically by who holds a wrapped key.
Alternatives rejected: one server-wide master key (a single key leak exposes everything, and administrators could read everything); one key per user, re-encrypting the whole file for every recipient (expensive for large files and many recipients); password-based encryption of each file (sharing would require sharing passwords).

**2.2 Detecting unauthorised modification.** Three layers:
1. **AES-GCM authentication tag**: any change to the ciphertext, or moving it to another document/version (the AAD binds `doc_id|version`), makes decryption fail.
2. **SHA-256 of the stored ciphertext**, recorded in the DB: lets anyone (including an admin with no keys) check blobs without decrypting.
3. **Ed25519 signature** by the uploader over a canonical manifest `(doc_id, version, blob_sha256, size, signer_id)`: catches an attacker who changes both the blob *and* the recorded hash, and authenticates the manifest relative to the configured signer key.
A plain hash alone was rejected because an attacker who can change the file can usually change the hash too; an HMAC was rejected for authorship because it gives no per-user proof.

**2.3 Managing cryptographic material.**
- Per user: an X25519 key pair (encryption) and an Ed25519 key pair (signing), generated at registration with `cryptography`. Private keys are sealed with AES-256-GCM under a key derived from the password by Argon2id (salt separate from the login hash's salt).
- Private keys are unlocked into the server session. Idle and absolute deadlines are 15 minutes and 8 hours. The standard server periodically drops expired sessions and their key references.
- Per document: a DEK per version, generated afresh on every new version and on every revocation (re-keying).
- Audit HMAC key: 256-bit random, generated on first start, stored outside the DB and storage directories with mode `0600`.

**2.4 Compromised or lost credentials/keys.**
- *Password compromised*: the user changes the password. Private keys are re-sealed under the new password and all other sessions are terminated. Because the attacker could have unwrapped DEKs, owners should re-key affected documents (revoking and re-granting forces a new DEK). A full key-rotation feature is listed as future work.
- *Password lost*: by design **no one, including the administrator, can recover the documents**. This is the deliberate trade-off for "admins cannot read user data". Mitigations would be an optional recovery key printed at registration, or escrow with M-of-N administrators (future work).
- *Audit key lost*: past records can no longer be verified, though they can still be read. It should be backed up offline.

**2.5 Client vs server operations.** The client does only TLS. The server does all cryptographic operations, inside the trust boundary, using vetted libraries. The justification and the remaining trust placed in the server are covered in Cryptographic design §5.

## 3. Authentication and Authorization

**3.1 Verifying identity.** Username + password, verified against an **Argon2id** hash (memory-hard, RFC 9106 parameters m=64 MiB, t=3, p=4, unique salt). This was chosen over bcrypt/PBKDF2 because it resists GPU cracking better. Hardening:
- account lockout after 5 consecutive failures for 15 minutes (logged as an `ALERT`);
- a uniform "Invalid username or password" message for rejected credentials;
- dummy verification for unknown, locked and disabled accounts to reduce timing differences, plus per-IP and process-wide authentication throttling;
- a minimum password length of 10 with both letters and digits.
MFA (TOTP) was considered and left for future work because of the time available.

**3.2 Distinguishing administrators, owners, editors, viewers.** A hybrid model:
- **RBAC** at system level: `admin` or `user`.
- **DAC** at document level: the owner grants `editor` or `viewer`, stored in the `permissions` table.

**3.3 Preventing access to other users' documents.** Existing-document actions call `authorize(user, doc_id, action)` before performing the requested operation. The decision comes only from the server-side `permissions` table, never from anything the client sends. Document IDs are random UUIDv4, but **we do not rely on unguessability**: knowing an ID gives nothing without a permission row (scenario 2).

**3.4 Checking permissions on every operation.** All of this lives in `app/access.py`, one central policy table:

| action | owner | editor | viewer | admin (system) |
|---|---|---|---|---|
| read / download / verify | ✔ | ✔ | ✔ | ✘ |
| upload new version | ✔ | ✔ | ✘ | ✘ |
| share | ✔ | ✘ | ✘ | ✘ |
| revoke | ✔ | ✘ | ✘ | ✘ |
| delete | ✔ | ✘ | ✘ | ✘ |

Template controls reflect permissions and paused state. The tests also call the endpoints directly to verify enforcement.

**3.5 Can an owner revoke access?** Healthy revocation removes the grant and rotates the DEK. If stored content fails integrity or is unreadable, grant removal still commits. Owner replacement is required before downloads resume.

## 4. Secure Document Sharing

**4.1 How sharing works.** The owner enters a username and a role, with an optional expiry in hours. The server unwraps the DEK with the owner's session key and wraps it to the recipient's X25519 public key. No file is copied and the recipient's password is never needed. Only the owner can share (least privilege); editors cannot re-share.

**4.2 Enforcing sharing permissions.** Server-side `authorize()` on every request, plus the cryptographic gate described in 2.1.

**4.3 Access after revocation.** Former recipients get 404 and a denial is logged. A healthy rekey protects the new blob from the old DEK. Damaged content remains paused pending owner replacement.

**4.4 Risks of download links / shared URLs.** Bearer links ("anyone with the link") can be forwarded, end up in browser history, proxy logs and `Referer` headers, and usually cannot be tied to a person or revoked per recipient. **We deliberately do not offer bearer links.** Every URL needs an authenticated session plus a permission. We also send `Referrer-Policy: no-referrer`, so document IDs do not leak to third parties. Time-limited access is provided by **per-user expiry** instead.

**4.5 Downloads and temporary copies.**
- The server verifies and decrypts one ciphertext buffer and returns a buffered attachment. Multipart parsing uses bounded in-memory file streams.
- Responses carry `Cache-Control: no-store`, `Content-Disposition: attachment` and `Content-Type: application/octet-stream`, together with `X-Content-Type-Options: nosniff`, so the browser cannot render an uploaded HTML/SVG file as a page (this prevents stored XSS).
- **Limitation:** once a user downloads a file, the copy on their device is outside our control. Revocation cannot reach it. Mitigations would be DRM/view-only rendering or watermarking, which are out of scope.

## 5. Auditing and Accountability

**5.1 Activities recorded.**
- Logins (success/failure with reason), lockouts, logouts, registrations, password changes.
- Every document view, download, upload, update, share, revoke, delete and verify.
- Authorization denials and handled document integrity failures.
- CSRF rejections, admin actions, and audit views/verifications.

Each record holds: sequence number, timestamp, actor id + name, action, target, outcome, IP address and a short detail.

**5.2 Protecting audit records.** Three layers:
1. SQLite triggers reject `UPDATE` and `DELETE` on `audit_log` (append-only for the application).
2. A **hash chain**: `entry_hash = HMAC-SHA256(audit_key, prev_hash ‖ record)`. Editing a record breaks its HMAC; deleting one leaves a gap in the sequence; forging one requires the key, which is not stored in the database.
3. The **authenticated anchor** is checked before append. Business state and audit events commit together. Anchor replacement follows the commit. Its failure blocks further mutations, and a matching rollback of both stores remains possible.

The admin "Verify hash chain" page and `flask verify-audit` check all three.

**5.3 What an administrator can investigate.** Logs can be filtered by user, action, outcome and target. There is a 24-hour "suspicious activity" summary of DENIED/FAILURE/ALERT counts per user. Admins can also see user status and document *metadata* (ID, owner, version, size, number of grantees).

**5.4 Should an administrator read every user's documents?** **No.** Least privilege and separation of duties apply here. An administrator manages accounts and investigates logs, but holds no wrapped DEKs, so the restriction is cryptographic as well as a policy check. Admins cannot even see filenames. This is tested (scenario 5).

**5.5 Legitimate vs suspicious activity.** An investigator looks for:
- bursts of `DENIED` events on documents the user never had (IDOR probing);
- repeated login failures and lockouts;
- `ALERT` integrity failures;
- mass downloads just before a revocation;
- access at unusual times or from unusual IPs.

Because the log records the outcome and reason of every check, normal use (all `SUCCESS` on granted documents) is easy to tell apart from probing.

**Audit data minimization.** New events avoid raw filter values, failed credential inputs, malformed identifiers and exception text. Identifiers and IPs are retained for accountability. Historical chained records remain intact.
