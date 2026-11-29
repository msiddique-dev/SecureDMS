"""
Authorization - the single place every document operation is checked.

Model: RBAC at the system level (admin | user) combined with per-document
discretionary roles (owner | editor | viewer). Least privilege: the system
'admin' role grants *no* document rights. Admins manage accounts and audit
logs; they hold no wrapped DEK and therefore cannot read content even if the
check below were bypassed.
"""
import time

from flask import abort

from . import audit
from .db import get_db

# action -> document roles allowed to perform it
POLICY = {
    "read":        {"owner", "editor", "viewer"},   # download, view details, verify
    "update":      {"owner", "editor"},             # upload a new version
    "share":       {"owner"},
    "revoke":      {"owner"},
    "delete":      {"owner"},
    "list_access": {"owner"},
}


def permission_for(doc_id: str, user_id: str):
    """Active (non-expired) permission row, or None."""
    row = get_db().execute(
        "SELECT p.* FROM permissions p JOIN documents d ON d.id = p.doc_id"
        " WHERE p.doc_id = ? AND p.user_id = ? AND d.deleted = 0",
        (doc_id, user_id),
    ).fetchone()
    if row is None:
        return None
    if row["expires_at"] is not None and row["expires_at"] <= time.time():
        return None
    return row


def authorize(user: dict, doc_id: str, action: str):
    """Abort the request unless `user` may perform `action` on `doc_id`.

    * No permission at all -> 404 (do not confirm that the document exists;
      prevents enumeration / IDOR probing).
    * Some permission, but not enough -> 403 (privilege misuse).
    Every denial is written to the audit log.
    """
    if action not in POLICY:
        raise ValueError(f"unknown action {action}")
    perm = permission_for(doc_id, user["id"])
    if perm is None:
        audit.log(f"DOC_{action.upper()}", "DENIED", target=f"doc:{doc_id}", details="no permission on document")
        abort(404)
    if perm["role"] not in POLICY[action]:
        audit.log(f"DOC_{action.upper()}", "DENIED", target=f"doc:{doc_id}",
                  details=f"role '{perm['role']}' may not '{action}'")
        abort(403)
    return perm
