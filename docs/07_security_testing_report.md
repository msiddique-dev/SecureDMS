# Security Testing Report

All tests were run **only against our own application**, using a throw-away data directory and synthetic accounts (`alice`, `bob`, `carol`, `admin`) with fake documents. No real secrets are used.

**How to reproduce**

```bash
python -m pytest -v                 # full automated suite
python scripts/attack_demo.py       # narrated run -> evidence/attack_demo_output.txt
python scripts/capture_screenshots.py   # optional, needs Playwright -> screenshots/
```

**Result summary:** 67/67 pytest tests passed in 54.62 s on Windows. Final evidence collection carried this result forward with unchanged application source. The isolated demo passed 30/30 counted checks and all 33 printed checks across the seven mandatory scenarios. See `evidence/pytest_output.txt` and `evidence/attack_demo_output.txt`.

---

## Scenario 1 — Unauthorized document access

- **Threat / asset:** An authenticated user reads a document that was never shared with them. Asset: confidentiality of the document.
- **Steps:** alice uploads `merger-plan-BLUEFALCON.txt`. bob, who has no grant, requests `/documents/<id>`, `/download` and `/verify`. An unauthenticated client requests `/download`.
- **Expected:** 404 with no content for bob; a redirect to login for the anonymous client; the attempts logged.
- **Actual:** 404 ×3 with the secret absent from every body; anonymous → 302 `/login`; `DOC_READ DENIED` records in the audit log.
- **Evidence:** `test_s1_*`, demo scenario 1, `screenshots/08_revoked_user_gets_404.png`, `screenshots/14_audit_log.png`.
- **Limitation:** none found.

## Scenario 2 — Identifier manipulation (IDOR)

- **Threat / asset:** bob edits the document ID in a URL or a hidden form field to reach someone else's document. Asset: every user's documents.
- **Steps:** bob downloads his own document, then replaces the ID with alice's ID, a random UUID, `1`, and `../../data/sdms.db`. In a second test, bob (editor) submits the owner-only revoke form with carol's user ID.
- **Expected:** 404 for every tampered ID, with "forbidden" indistinguishable from "missing"; 403 for the forged revoke.
- **Actual:** all tested IDs returned 404. The response bodies matched for the tested existing-but-forbidden and missing-document pair. The forged revoke returned 403 and the remaining recipient retained access.
- **Evidence:** `test_s2_identifier_manipulation`, `test_s2_hidden_form_field_tampering_on_revoke`, demo scenario 2.
- **Limitation:** none found. Note that we don't rely on UUID secrecy; the protection is the server-side check.

## Scenario 3 — Storage exposure

- **Threat / asset:** An attacker copies the entire `data/` directory (DB + blobs). Assets: contents, names, keys.
- **Steps:** search every byte of every file for plaintext markers (`BLUEFALCON`, `merger`, `CONFIDENTIAL`, the password). Inspect blob names and entropy, and the users/permissions tables.
- **Expected:** no plaintext, filename or password present; only ciphertext, hashes and wrapped keys.
- **Actual:** no markers found. Blob names are random hex, and the blob content is high-entropy (close to the maximum possible for its length). `pw_hash` is an Argon2id PHC string; `priv_blob` and `wrapped_dek` are 92-byte AEAD ciphertexts.
- **What *can* be learned:** usernames, document counts and approximate sizes, timestamps, the sharing graph, and audit history.
- **What the scan establishes:** the known synthetic plaintext, filename and password markers were absent from the scanned directory. Offline guessing and active database writes remain outside this marker check.
- **Evidence:** `test_s3_storage_exposure_reveals_no_plaintext`, demo scenario 3.
- **Limitation:** metadata and length leakage. Possible fixes: pad blobs to size buckets; encrypt the sharing graph (harder, because the server needs it to enforce access).

## Scenario 4 — Document modification outside the application

- **Threat / asset:** Someone with file-system access edits stored data. Asset: document integrity.
- **Steps:**
  - \(a) flip a single bit in the ciphertext file;
  - \(b) also recompute and store the new SHA-256 in the DB;
  - \(c) swap ciphertext files between two documents;
  - \(d) change `signer_id` in the DB.
- **Expected:** detected on verification and on download; content not released; ALERT logged.
- **Actual:**
  - \(a) verify → 409 "hash does not match"; download → 409, no content released.
  - (b) 409: the Ed25519 manifest check rejects the change. This case does not independently exercise GCM.
  - \(c) 409.
  - \(d) 409, signature invalid.
  - Every case was logged as `ALERT`.
- **Evidence:** `test_s4_*`, demo scenario 4, `screenshots/10_tampered_document_detected.png`, `screenshots/11_tampered_download_blocked.png`.
- **Limitation:** detection is not recovery. A tampered or deleted blob is unavailable until it is restored from backup. Fix: versioned off-site backups, plus a scheduled job that runs `verify_stored()` over every document.

## Scenario 5 — Privilege misuse

- **Threat / asset:** A user goes beyond their role. Assets: integrity, sharing control, admin functions.
- **Steps:**
  - bob, a *viewer*, tries to upload a new version, re-share to carol, and delete;
  - bob opens `/admin` and posts to `/admin/users/<alice>/disable`;
  - mallory registers with an injected `role=admin` field;
  - the *admin* tries to download alice's document;
  - an editor shares (should fail) and updates (should succeed).
- **Expected:** 403 for each role violation; the role stays `user`; admin → 404; editor update succeeds and editor share returns 403.
- **Actual:** exactly as expected. The blocked attempts did not change content. A permitted editor update is verified separately.
- **Evidence:** `test_s5_*`, demo scenario 5, `screenshots/09_user_blocked_from_admin_403.png`, `screenshots/13_admin_cannot_open_user_document.png`, `screenshots/12_admin_users_and_metadata_only.png`.
- **Limitation:** an administrator with OS-level access to the server could modify the code (see Threat model T10). Fix: separation of duties between app admins and system operators; code signing and deployment controls.

## Scenario 6 — Permission revocation

- **Threat / asset:** A revoked user keeps reading. Asset: ongoing confidentiality.
- **Steps:** alice shares with bob (viewer). bob downloads, *and* (simulating a malicious insider) extracts his unwrapped DEK. alice revokes bob. bob then retries the download and tries his stolen DEK against the stored blob. A further test covers an expired grant and a disabled account.
- **Expected:**
  - after revocation: 404;
  - the document is re-keyed (version increments, new blob);
  - the old DEK fails to decrypt;
  - the expired grant returns 404;
  - the disabled user's session is killed.
- **Actual:** healthy revocation changed version 3 to 4 and the old DEK failed with `InvalidTag`. The suite also verifies expiry, account disable, and damaged-document grant removal and recovery.
- **Evidence:** `test_s6_*`, demo scenario 6, `screenshots/07_revocation_rekeyed.png`, `screenshots/08_revoked_user_gets_404.png`.
- **Limitation (important):** a copy downloaded **before** revocation stays readable on bob's device. No server-side mechanism can take back information already disclosed. Mitigations: viewer-only in-browser rendering without download, watermarking to deter and trace leaks, short expiry times, and auditing (the log shows exactly which versions bob downloaded and when).

## Scenario 7 — Audit tampering

- **Threat / asset:** An insider hides their tracks. Asset: accountability.
- **Steps:**
  - \(a) `UPDATE audit_log` through SQL;
  - \(b) `DELETE FROM audit_log`;
  - \(c) with raw file access, drop the triggers and quietly change one of bob's `DENIED` records to `SUCCESS`;
  - \(d) delete a record in the middle;
  - \(e) delete the newest record;
  - finally, the admin runs "Verify hash chain".
- **Expected:** (a) and (b) rejected; (c), (d) and (e) detected; the admin page shows TAMPERING DETECTED.
- **Actual:**
  - (a), (b): `audit_log is append-only`.
  - (c): "Record #6: HMAC mismatch".
  - (d): "Sequence gap: expected #7, found #8".
  - (e): "Head mismatch with external anchor".
  - Admin page → 409 TAMPERING DETECTED.
- **Evidence:** `test_s7_*`, demo scenario 7, `screenshots/15_audit_chain_ok.png`, `screenshots/16_audit_tampering_detected.png`.
- **Limitation:** restoring the database and anchor to a matching older pair can evade freshness checks. Audit-key compromise can permit forgery. An independent remote checkpoint remains future work.

---

## Additional checks

| Test | Result |
|---|---|
| CSRF: POST without token | 400, action not performed |
| Account lockout after 5 failures | Locked, ALERT logged |
| Cookie flags | `HttpOnly`, `SameSite=Strict` (+`Secure` with TLS) |
| Security headers | CSP, X-Frame-Options, nosniff, no-store, no-referrer |
| Password change keeps documents readable | Pass (keys re-sealed) |
| No secrets in audit log | Pass |
| Delete removes ciphertext from disk | Pass |

## Final regression and browser evidence

The final suite covers memory-backed multipart limits, concurrent updates, missing or malformed anchors, audit rollback and anchor-write failures, legacy migration, damaged-document revocation, session cleanup, pre-authentication CSRF, throttling, audit privacy, and malformed inputs.

Chrome checked the dashboard, document, admin overview and audit log at 1200 px and 390 px. No page-level horizontal overflow was observed. Wide tables scroll within their cards. On mobile the document access table requires scrolling to reach Revoke. Screenshots 01–16 are desktop and 17–20 are mobile.
