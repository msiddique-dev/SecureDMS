# Design Decision Records

Each record lists: the problem, the alternatives considered, the decision and its justification, the supporting Information Security concepts, and the limitations, risks and trade-offs.

---

## DDR-1: Document storage and protection

**Problem.** Uploaded documents must stay confidential even if the storage or database is copied, and their names must not leak.

**Alternatives considered.**
1. Plaintext files with OS permissions only.
2. Full-disk / database transparent encryption only.
3. BLOBs in the DB, encrypted with one server master key.
4. **Application-level envelope encryption: ciphertext files in a separate blob store + encrypted metadata in the DB.**

**Decision and justification.** Option 4. Bounded memory-backed multipart parsing avoids application plaintext spool files. Encryption precedes blob storage. Separating both stores limits what either one exposes.

**Concepts.** Confidentiality, data-at-rest protection, defence in depth, encryption boundary, storage separation, data minimisation.

**Limitations / risks / trade-offs.**
- Sizes and counts leak.
- Every read and write costs a decryption or encryption (negligible at 20 MB).
- Fresh ciphertext is written before the audited SQLite commit. Cleanup is best effort. Document operations are serialized in one process.
- Overwrite and removal of wraps do not erase SSD remnants, backups, or snapshots.

---

## DDR-2: Cryptographic approach and key management

**Problem.** Choose algorithms and a key hierarchy so that only authorised users can decrypt, modification is detectable, and administrators cannot read documents.

**Alternatives considered.**
1. Single server master key (KEK) wrapping all DEKs.
2. Per-user symmetric keys derived from passwords, encrypting each file once per user.
3. **Per-document DEK (AES-256-GCM), wrapped per user with X25519 public keys; private keys sealed under an Argon2id password-derived key; Ed25519 signatures per version.**
4. Full client-side E2EE in the browser (WebCrypto).

**Decision and justification.** Option 3.
- Sharing needs only the recipient's *public* key and never re-encrypts the file.
- Wrapped DEKs make access cryptographic as well as policy-based.
- Private-key sealing protects a read-only database and storage copy subject to password strength. The admin role grants no implicit document access.
- AES-GCM gives authenticated encryption; AAD binds the ciphertext to its document and version.
- Ed25519 verifies the signed manifest against the configured signer key. Attribution relies on the trusted server and SQLite key binding.

Option 1 gives admins and the server unlimited access. Option 2 does not scale for sharing. Option 4 is the strongest but needs browser key management, backup and multi-device support, which we judged too risky to build correctly within the deadline.

**Concepts.**
- Symmetric vs asymmetric cryptography, authenticated encryption (AEAD), hybrid/envelope encryption.
- Key wrapping, KDFs (Argon2id, HKDF), digital signatures and non-repudiation.
- Key lifecycle, crypto-shredding.
- Kerckhoffs's principle: we use vetted libraries, not our own algorithms.

**Limitations / risks / trade-offs.**
- The live server sees plaintext and the keys of logged-in users (trusted-server assumption).
- A forgotten password means permanent loss of that user's access (no recovery by design).
- Public-key substitution in the DB could redirect future shares (mitigation: fingerprints / key transparency).
- Argon2id at 64 MiB adds about 0.1–0.3 s per login (acceptable and intentional).

---

## DDR-3: Authentication and access-control model

**Problem.** Verify users, separate administrators from document roles, and enforce permissions on every operation, including against requests forged by hand.

**Alternatives considered.**
- *Authentication:* bcrypt/PBKDF2 vs **Argon2id**; stateless JWT vs **server-side sessions**; MFA.
- *Authorization:*
  - pure RBAC (global roles only — too coarse for per-document sharing);
  - pure ACL/DAC;
  - ABAC (policies over attributes — flexible but complex to get right);
  - **hybrid RBAC (system) + DAC (per document)**.

**Decision and justification.**
- **Argon2id**, uniform credential errors, dummy verification, serialized counter updates, and bounded per-IP and process-wide authentication rates.
- **Server-side sessions** support revocation and hold unlocked keys in process memory. Deadlines use a monotonic clock and the standard server sweeps abandoned sessions. Signed anonymous CSRF tokens protect login and registration.
- **Hybrid RBAC + DAC**, with **one central `authorize()`** and a declarative policy table, used by existing-document actions.
- 404 for "no permission" to avoid an explicit existence signal; 403 for an insufficient role.
- `admin` grants no document rights (least privilege, separation of duties).

**Concepts.** Identification/authentication/authorization, password storage, session management, CSRF, RBAC, DAC, least privilege, complete mediation, fail-safe defaults, IDOR.

**Limitations / risks / trade-offs.**
- No MFA (future work: TOTP).
- In-memory sessions mean a single process and logout on restart.
- Rate limiting is process-local. Shared IPs and intentional account lockouts create availability trade-offs.

---

## DDR-4: Document sharing and permission revocation

**Problem.** Let an owner share with specific users, with optional expiry, and make revocation meaningful.

**Alternatives considered.**
1. Public/bearer share links (with or without expiry).
2. Share by copying the file re-encrypted for each recipient.
3. **Per-user grant: wrap the DEK to the recipient's public key; on revoke delete the grant and re-key the document.**
4. Revoke by deleting the grant only, without re-keying.

**Decision and justification.** Option 3.
- Bearer links are forwardable, leak through history, logs and Referer headers, and cannot be tied to a person.
- Copies multiply storage and complicate integrity.
- Revoking without re-keying (option 4) leaves a revoked insider who saved their DEK able to decrypt any later copy of the blob they obtain (a backup, for example). Re-keying makes that DEK useless.
- Only owners share. If the current content cannot be verified or read, grant removal still commits and release pauses until owner replacement.

**Concepts.** Need-to-know, least privilege, discretionary access control, revocation, key rotation, protection of the replacement version, session/link security.

**Limitations / risks / trade-offs.**
- Already-downloaded copies cannot be revoked.
- A re-key costs one full decrypt and re-encrypt (fine for ≤20 MB documents; large files would need chunked encryption).
- An expired grant keeps its wrapped key until the next re-key, but is refused by the server.
- Recipients must already have an account.

---

## DDR-5: Audit logging and protection of audit records

**Problem.** Record security-relevant actions so an investigator can tell legitimate access from attacks, and make the log hard to alter without detection.

**Alternatives considered.**
1. Plain text log file.
2. Plain DB table.
3. **DB table + append-only triggers + HMAC hash chain + external head anchor.**
4. External SIEM / WORM storage (S3 Object Lock, remote syslog).
5. Public blockchain anchoring.

**Decision and justification.** Option 3, which is self-contained and demonstrable.
- Triggers stop accidental or app-level edits.
- Full verification uses keyed hashes and sequence checks to detect inconsistent stored records.
- Sequence numbers expose gaps.
- The authenticated anchor is checked before appending. Audit and business rows commit together. Anchor replacement follows the commit. Its failure blocks later mutations.

Option 4 is the recommended production addition. Option 5 is overkill.

New audit events retain accountability fields and omit raw filter values, invalid identifiers, failed credential inputs, and exception text. Admins can investigate events. Document access requires a separate grant.

**Concepts.** Accountability, integrity (keyed hashing), tamper-evidence vs tamper-proofing, separation of duties, security monitoring, privacy in logging.

**Limitations / risks / trade-offs.**
- A matching restore of the database and same-host anchor can evade detection. Audit-key compromise enables forgery. Independent checkpoints remain future work.
- Logs grow without bound; a rotation/archiving policy is needed.
- Logging the IP and usernames is personal data, so a retention policy is needed.

---

## DDR-6 (extra): Safe file delivery

**Problem.** Uploaded files are attacker-controlled. Serving them could execute script in our origin (stored XSS) or leave cached copies behind.

**Decision.** Always send `application/octet-stream` + `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`. Add a strict CSP (`script-src 'none'`) and `Cache-Control: no-store`. Sanitise filenames, and never use the user-supplied name on the server's disk.

**Trade-off.** No in-browser preview.
