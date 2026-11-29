# Access-Control Design

## Model

**Hybrid RBAC + DAC, enforced on the server and backed by cryptography.**

- **System roles (RBAC):** `user` and `admin`. The role is set on the server (registration always creates `user`; admins are created only through the CLI `flask create-admin`). A `role` field sent by a client is ignored (tested).
- **Document roles (DAC):** `owner`, `editor`, `viewer`, stored per (document, user) in `permissions`, with an optional `expires_at`.
- **Least privilege:** `admin` grants **no** document rights. Editors cannot share; viewers can only read. Only the owner can change the access list.

## Permission matrix

| Operation | Endpoint | owner | editor | viewer | no grant | admin* |
|---|---|---|---|---|---|---|
| View details | `GET /documents/<id>` | ✔ | ✔ | ✔ | 404 | 404 |
| Download | `GET /documents/<id>/download` | ✔ | ✔ | ✔ | 404 | 404 |
| Verify integrity | `GET /documents/<id>/verify` | ✔ | ✔ | ✔ | 404 | 404 |
| New version | `POST /documents/<id>/update` | ✔ | ✔ | 403 | 404 | 404 |
| Share | `POST /documents/<id>/share` | ✔ | 403 | 403 | 404 | 404 |
| Revoke | `POST /documents/<id>/revoke` | ✔ | 403 | 403 | 404 | 404 |
| Delete | `POST /documents/<id>/delete` | ✔ | 403 | 403 | 404 | 404 |
| Admin pages | `/admin*` | 403 | 403 | 403 | 403 | ✔ |

\* unless the admin has also been granted the document personally, like any other user.

## Enforcement points (in request order)

1. `auth.load_session()`: resolves the cookie to a server-side session. Expired or disabled accounts get no session.
2. `auth.check_csrf()`: authenticated POSTs require the session token. Anonymous login and registration require a signed, expiring token bound to the browser cookie.
3. `login_required` / `admin_required` decorators.
4. `_doc_or_404()`: the ID must be a canonical UUID and must exist.
5. **`access.authorize(user, doc_id, action)`**: looks up the user's **active** permission (taking expiry into account) and checks it against the `POLICY` table.
   - No permission → **404**: the document's existence is not revealed.
   - Insufficient role → **403**: this is privilege misuse.
   - Every denial is audit-logged.
6. **Cryptographic gate:** even if steps 1–5 were bypassed, decryption needs a wrapped DEK for *this* user (bound to doc, version and user ID) and that user's unlocked private key.

## Revocation semantics

- Healthy revocation removes the grant and rotates the DEK. When stored content cannot be verified or read, the same audited transaction removes the grant and pauses release. Only the owner can replace the content to clear the pause.
- Expiry blocks online access and is labeled in the owner view. Expired wraps remain until a subsequent version replacement or explicit revocation. Expiry alone does not rekey the document.
- Disabling an account (admin) → all of that user's sessions are terminated immediately.
- Password change → all of the user's other sessions are terminated.
