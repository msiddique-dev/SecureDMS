# Database and Storage Design

## Where things live and why

| Data | Stored in | Form | Why there |
|---|---|---|---|
| Document contents | `data/storage/<random>.bin` | AES-256-GCM ciphertext | Large binary data stays out of the DB; separation means a DB dump alone holds no contents |
| Filename, MIME type, plaintext SHA-256 | `documents.meta_ct` | AES-256-GCM under the same DEK | Names are often sensitive ("layoffs-2027.xlsx") |
| DEK | `permissions.wrapped_dek` | Wrapped per user (X25519+HKDF+AES-GCM) | Access = possession of a wrapped key |
| Password verifier | `users.pw_hash` | Argon2id PHC string | Slow, salted, memory-hard |
| User private keys | `users.priv_blob` | AES-GCM under an Argon2id-derived key | Server cannot use them unless the user logs in |
| User public keys | `users.enc_pub`, `users.sig_pub` | Raw 32-byte keys | Needed to share with / verify a user while they are offline |
| Integrity data | `documents.blob_sha256`, `signature`, `signer_id`, `version` | Plain | Supports server-side keyless ciphertext verification. The document verify page requires a grant. |
| Audit trail | `audit_log` | Plain + HMAC chain | Must stay readable to investigators |
| Audit HMAC key and head anchor | `instance_secrets/` | Separate key and authenticated JSON head | A database-only tail mismatch blocks appends. A matching database and anchor rollback remains possible. |
| Unlocked private keys and authenticated-session CSRF token | Process memory | Session state | The standard server entry point sweeps expired sessions. Anonymous forms use a separate signed, expiring browser cookie. |

## Schema (SQLite)

```
users(id UUID PK, username UNIQUE, pw_hash, role[admin|user], kdf_salt, enc_pub, sig_pub,
      priv_blob, failed_logins, locked_until, disabled, created_at)

documents(id UUID PK, owner_id FK, version, meta_ct, blob_id, blob_sha256, size,
          signer_id FK, signature, created_at, updated_at, deleted, rekey_required DEFAULT 0)

permissions(doc_id FK, user_id FK, role[owner|editor|viewer], wrapped_dek,
            granted_by FK, granted_at, expires_at NULL, PK(doc_id,user_id))

audit_log(seq PK AUTOINCREMENT, ts, actor_id, actor_name, action, target, outcome,
          ip, details, prev_hash, entry_hash)
  + triggers audit_no_update / audit_no_delete (RAISE ABORT)
```

Design notes:
- **UUIDv4 identifiers** do not encode creation order. Database rows still expose counts and timestamps. Grants control access.
- **Soft delete** clears selected metadata and removes active wraps. Blob overwrite and unlink are best effort. Backups and filesystem snapshots may retain older material.
- **One current version** per document. The additive `rekey_required` column defaults to false for existing rows. If stored content fails during revocation, the grant is removed and release is paused until owner replacement.
- **All SQL is parameterised** (`?` placeholders). The only dynamic column names in a query come from a fixed whitelist.

The audit-anchor upgrade preserves the existing records and head. On a legacy installation, run `flask --app run upgrade-audit-anchor` after taking a backup. The command verifies the old chain and matching head before authenticating the anchor. Missing or mismatched evidence requires investigation.

## Compromise analysis

| Attacker obtains | Learns | Protection and limits |
|---|---|---|
| Blob storage only | Number of files, sizes, mtimes | Anything else |
| DB only | Usernames, roles, document counts and sizes, sharing graph, audit history and Argon2id verifiers | Plaintext contents and sealed keys under the stated password assumptions |
| DB + storage | Both of the above | Protected contents remain subject to offline password guessing, retained keys, and the trust boundary |
| DB + storage + secrets dir | Can additionally rewrite audit history consistently | Contents |
| Running server memory | Plaintext and keys present in process memory, subject to timing | Exposure depends on what the process held and on host paging or crash dump behavior |
