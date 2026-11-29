"""
Document service: encryption, storage, sharing, revocation (with re-keying),
integrity verification and deletion.

Storage separation
------------------
* Blob store (STORAGE_DIR): only AES-GCM ciphertext, named by random IDs.
  No filenames, owners or plaintext ever touch this directory.
* Database (DB_PATH): metadata. Filenames and MIME types are *encrypted*
  with the document DEK; DEKs exist only in wrapped (per-user) form.
* Audit key (AUDIT_KEY_PATH): kept outside both of the above.
"""
import json
import os
import secrets
import time
import uuid
from functools import partial, wraps

from flask import current_app

from . import crypto
from .db import after_transaction, get_db, operation_lock, write_transaction


class IntegrityFailure(Exception):
    """Raised when a stored document fails an integrity check."""


class DocumentChanged(Exception):
    """The operation was based on a stale document row."""


class StorageUnavailable(Exception):
    """The blob store could not complete a filesystem operation."""


def serialized(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        with operation_lock:
            return view(*args, **kwargs)
    return wrapper


# ------------------------------------------------------------- blob store
def _blob_path(blob_id: str) -> str:
    if not isinstance(blob_id, str) or not blob_id or not all(c in "0123456789abcdef" for c in blob_id):
        raise ValueError("bad blob id")
    return os.path.join(current_app.config["STORAGE_DIR"], blob_id + ".bin")


def _write_blob(data: bytes) -> str:
    blob_id = secrets.token_hex(16)
    path = _blob_path(blob_id)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        raise StorageUnavailable() from exc
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except OSError as exc:
        _delete_blob(blob_id)
        raise StorageUnavailable() from exc
    return blob_id


def _read_blob(blob_id: str) -> bytes:
    with open(_blob_path(blob_id), "rb") as f:
        return f.read(current_app.config["MAX_CONTENT_LENGTH"] + 29)


def _delete_blob(blob_id: str | None):
    """Best-effort overwrite then unlink. (On SSDs/copy-on-write filesystems an
    overwrite is not guaranteed to destroy old sectors - but the data was only
    ever ciphertext, and its DEK is discarded, which is the real protection.)"""
    if not blob_id:
        return
    try:
        path = _blob_path(blob_id)
        size = os.path.getsize(path)
        with open(path, "r+b") as f:
            remaining = size
            while remaining:
                chunk_size = min(remaining, 64 * 1024)
                f.write(os.urandom(chunk_size))
                remaining -= chunk_size
            f.flush()
            os.fsync(f.fileno())
        os.remove(path)
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        current_app.logger.warning("Encrypted blob cleanup failed; the committed document state was preserved")


# ------------------------------------------------------------- helpers
def _aad_content(doc_id, version):
    return f"sdms-doc|{doc_id}|{version}".encode()


def _aad_meta(doc_id, version):
    return f"sdms-meta|{doc_id}|{version}".encode()


def _wrap_ctx(doc_id, version, user_id):
    return f"{doc_id}|{version}|{user_id}".encode()


def _active_grantees(doc_id: str):
    now = time.time()
    return get_db().execute(
        "SELECT p.user_id, p.role, p.granted_by, p.granted_at, p.expires_at, u.enc_pub"
        " FROM permissions p JOIN users u ON u.id = p.user_id"
        " WHERE p.doc_id = ? AND (p.expires_at IS NULL OR p.expires_at > ?)",
        (doc_id, now),
    ).fetchall()


def _seal_version(doc_id, version, plaintext, name, mime, signer_id, signer_keys):
    """Encrypt a document version under a brand-new DEK. Returns (dek, fields)."""
    dek = crypto.new_dek()
    ct = crypto.aead_encrypt(dek, plaintext, _aad_content(doc_id, version))
    meta = json.dumps({"name": name, "mime": mime, "sha256": crypto.sha256_hex(plaintext)}).encode()
    meta_ct = crypto.aead_encrypt(dek, meta, _aad_meta(doc_id, version))
    blob_sha = crypto.sha256_hex(ct)
    sig = crypto.sign(signer_keys, crypto.manifest(doc_id, version, blob_sha, len(ct), signer_id))
    blob_id = _write_blob(ct)
    return dek, {"blob_id": blob_id, "blob_sha256": blob_sha, "size": len(ct),
                 "meta_ct": meta_ct, "signature": sig, "signer_id": signer_id}


def _replace_version(doc, new_version, dek, fields, grantees):
    """Atomically switch a document to a new version + new wrapped keys."""
    with write_transaction(rollback_cleanup=partial(_delete_blob, fields["blob_id"])) as db:
        result = db.execute(
            "UPDATE documents SET version=?, meta_ct=?, blob_id=?, blob_sha256=?, size=?, signer_id=?,"
            " signature=?, updated_at=?, rekey_required=0 WHERE id=? AND version=? AND deleted=0"
            " AND rekey_required=?",
            (new_version, fields["meta_ct"], fields["blob_id"], fields["blob_sha256"], fields["size"],
             fields["signer_id"], fields["signature"], time.time(), doc["id"], doc["version"], doc["rekey_required"]),
        )
        if result.rowcount != 1:
            raise DocumentChanged()
        keep = {grant["user_id"] for grant in grantees}
        for row in db.execute("SELECT user_id FROM permissions WHERE doc_id=?", (doc["id"],)).fetchall():
            if row["user_id"] not in keep:
                db.execute("DELETE FROM permissions WHERE doc_id=? AND user_id=?", (doc["id"], row["user_id"]))
        for grant in grantees:
            wrapped = _wrap_for(dek, grant["enc_pub"], doc["id"], new_version, grant["user_id"])
            db.execute("UPDATE permissions SET wrapped_dek=? WHERE doc_id=? AND user_id=?",
                       (wrapped, doc["id"], grant["user_id"]))
    after_transaction(committed=partial(_delete_blob, doc["blob_id"]))


# ------------------------------------------------------------- operations
def get_document(doc_id: str):
    return get_db().execute("SELECT * FROM documents WHERE id = ? AND deleted = 0", (doc_id,)).fetchone()


def upload(user: dict, keys, filename: str, mime: str, data: bytes) -> str:
    doc_id = str(uuid.uuid4())
    version = 1
    dek, f = _seal_version(doc_id, version, data, filename, mime, user["id"], keys)
    now = time.time()
    with write_transaction(rollback_cleanup=partial(_delete_blob, f["blob_id"])) as db:
        db.execute(
            "INSERT INTO documents (id, owner_id, version, meta_ct, blob_id, blob_sha256, size, signer_id,"
            " signature, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (doc_id, user["id"], version, f["meta_ct"], f["blob_id"], f["blob_sha256"], f["size"],
             f["signer_id"], f["signature"], now, now),
        )
        db.execute(
            "INSERT INTO permissions (doc_id, user_id, role, wrapped_dek, granted_by, granted_at)"
            " VALUES (?,?,?,?,?,?)",
            (doc_id, user["id"], "owner",
             crypto.wrap_dek(dek, keys.enc_public_bytes, _wrap_ctx(doc_id, version, user["id"])),
             user["id"], now),
        )
    return doc_id


def unwrap_for(doc, perm, keys) -> bytes:
    try:
        return crypto.unwrap_dek(perm["wrapped_dek"], keys, _wrap_ctx(doc["id"], doc["version"], perm["user_id"]))
    except (crypto.InvalidTag, TypeError, ValueError) as exc:
        raise IntegrityFailure("wrapped key failed authentication") from exc


def read_meta(doc, perm, keys) -> dict:
    return _decrypt_meta(doc, unwrap_for(doc, perm, keys))


def _decrypt_meta(doc, dek) -> dict:
    try:
        meta = json.loads(crypto.aead_decrypt(dek, doc["meta_ct"], _aad_meta(doc["id"], doc["version"])))
    except (crypto.InvalidTag, TypeError, ValueError) as exc:
        raise IntegrityFailure("encrypted metadata failed authentication") from exc
    if not isinstance(meta, dict) or any(not isinstance(meta.get(k), str) for k in ("name", "mime", "sha256")):
        raise IntegrityFailure("encrypted metadata is malformed")
    return meta


def decrypt(doc, perm, keys):
    """Full integrity pipeline, then decrypt. Returns (meta, plaintext)."""
    require_released(doc)
    report, ct = _inspect_stored(doc)
    if not report["ok"]:
        raise IntegrityFailure("; ".join(report["problems"]))
    return _decrypt_verified(doc, perm, keys, ct)


def _decrypt_verified(doc, perm, keys, ct):
    dek = unwrap_for(doc, perm, keys)
    try:
        pt = crypto.aead_decrypt(dek, ct, _aad_content(doc["id"], doc["version"]))
    except crypto.InvalidTag:
        raise IntegrityFailure("AES-GCM authentication tag invalid - ciphertext was modified")
    meta = _decrypt_meta(doc, dek)
    if crypto.sha256_hex(pt) != meta["sha256"]:
        raise IntegrityFailure("plaintext hash mismatch")
    return meta, pt


def verify_stored(doc) -> dict:
    """Verify the stored ciphertext and signed manifest without decrypting."""
    report, _ = _inspect_stored(doc)
    return report


def verify_document(doc, perm, keys) -> dict:
    report, ct = _inspect_stored(doc)
    if report["ok"]:
        try:
            _decrypt_verified(doc, perm, keys, ct)
            report["checks"]["aead_tag_valid"] = True
        except IntegrityFailure as exc:
            report["checks"]["aead_tag_valid"] = False
            report["problems"].append(str(exc))
    if doc["rekey_required"]:
        report["problems"].append("Access is paused until the owner uploads a replacement version.")
    report["ok"] = not report["problems"]
    return report


def _inspect_stored(doc):
    problems = []
    checks = {}
    signer = get_db().execute("SELECT username, sig_pub FROM users WHERE id=?", (doc["signer_id"],)).fetchone()
    try:
        ct = _read_blob(doc["blob_id"])
        checks["blob_present"] = True
    except FileNotFoundError:
        ct = None
        checks["blob_present"] = False
        problems.append("ciphertext blob is missing from storage")
    except ValueError:
        ct = None
        checks["blob_present"] = False
        problems.append("ciphertext blob reference is invalid")
    except OSError as exc:
        raise StorageUnavailable() from exc
    if ct is not None:
        actual = crypto.sha256_hex(ct)
        checks["hash_match"] = actual == doc["blob_sha256"] and len(ct) == doc["size"]
        if not checks["hash_match"]:
            problems.append("stored blob SHA-256 does not match recorded hash (modified outside the application)")
    msg = crypto.manifest(doc["id"], doc["version"], doc["blob_sha256"], doc["size"], doc["signer_id"])
    try:
        checks["signature_valid"] = bool(signer) and crypto.verify_signature(signer["sig_pub"], doc["signature"], msg)
    except (TypeError, ValueError):
        checks["signature_valid"] = False
    if not checks["signature_valid"]:
        problems.append("Ed25519 signature over the document manifest is invalid (database record was altered)")
    return {"ok": not problems, "checks": checks, "problems": problems,
            "signer": signer["username"] if signer else None, "version": doc["version"],
            "blob_sha256": doc["blob_sha256"]}, ct


def require_released(doc):
    if doc["rekey_required"]:
        raise IntegrityFailure("Access is paused until the owner uploads a replacement version.")


def _wrap_for(dek, public_key, doc_id, version, user_id):
    try:
        return crypto.wrap_dek(dek, public_key, _wrap_ctx(doc_id, version, user_id))
    except (TypeError, ValueError) as exc:
        raise IntegrityFailure("Recipient encryption key is invalid.") from exc


def share(doc, owner_perm, owner_keys, owner: dict, target, role: str, expires_at: float | None):
    require_released(doc)
    if role not in ("editor", "viewer"):
        raise ValueError("role must be editor or viewer")
    if target["id"] == owner["id"]:
        raise ValueError("cannot share with yourself")
    dek = unwrap_for(doc, owner_perm, owner_keys)
    wrapped = _wrap_for(dek, target["enc_pub"], doc["id"], doc["version"], target["id"])
    with write_transaction() as db:
        db.execute(
            "INSERT INTO permissions (doc_id, user_id, role, wrapped_dek, granted_by, granted_at, expires_at)"
            " VALUES (?,?,?,?,?,?,?) ON CONFLICT(doc_id, user_id) DO UPDATE SET role=excluded.role,"
            " wrapped_dek=excluded.wrapped_dek, granted_by=excluded.granted_by, granted_at=excluded.granted_at,"
            " expires_at=excluded.expires_at",
            (doc["id"], target["id"], role, wrapped, owner["id"], time.time(), expires_at),
        )


def revoke(doc, owner_perm, owner_keys, owner: dict, target_id: str) -> bool:
    """Remove access. Return whether rekeying could be completed immediately."""
    if target_id == owner["id"]:
        raise ValueError("owner cannot revoke themselves")
    try:
        meta, pt = decrypt(doc, owner_perm, owner_keys)
    except (IntegrityFailure, StorageUnavailable):
        with write_transaction() as db:
            result = db.execute("UPDATE documents SET rekey_required=1, updated_at=?"
                                " WHERE id=? AND version=? AND deleted=0", (time.time(), doc["id"], doc["version"]))
            if result.rowcount != 1:
                raise DocumentChanged()
            db.execute("DELETE FROM permissions WHERE doc_id=? AND user_id=?", (doc["id"], target_id))
        return False
    grantees = [g_ for g_ in _active_grantees(doc["id"]) if g_["user_id"] != target_id]
    new_version = doc["version"] + 1
    dek, fields = _seal_version(doc["id"], new_version, pt, meta["name"], meta["mime"], owner["id"], owner_keys)
    _replace_version(doc, new_version, dek, fields, grantees)
    return True


def update_content(doc, user: dict, keys, filename: str, mime: str, data: bytes):
    """Editor/owner uploads new content -> new DEK, rewrapped for all grantees
    (only their public keys are needed, so editors never need the old DEK)."""
    grantees = _active_grantees(doc["id"])
    new_version = doc["version"] + 1
    dek, fields = _seal_version(doc["id"], new_version, data, filename, mime, user["id"], keys)
    _replace_version(doc, new_version, dek, fields, grantees)


def delete(doc):
    with write_transaction() as db:
        result = db.execute("UPDATE documents SET deleted=1, meta_ct=NULL, blob_id=NULL, signature=NULL, updated_at=?"
                            " WHERE id=? AND version=? AND deleted=0", (time.time(), doc["id"], doc["version"]))
        if result.rowcount != 1:
            raise DocumentChanged()
        db.execute("DELETE FROM permissions WHERE doc_id = ?", (doc["id"],))
    after_transaction(committed=partial(_delete_blob, doc["blob_id"]))


def list_for_user(user: dict, keys):
    db = get_db()
    now = time.time()
    rows = db.execute(
        "SELECT d.*, p.role AS my_role, p.wrapped_dek, p.user_id, p.expires_at, o.username AS owner_name"
        " FROM permissions p JOIN documents d ON d.id = p.doc_id JOIN users o ON o.id = d.owner_id"
        " WHERE p.user_id = ? AND d.deleted = 0 AND (p.expires_at IS NULL OR p.expires_at > ?)"
        " ORDER BY d.updated_at DESC",
        (user["id"], now),
    ).fetchall()
    out = []
    for r in rows:
        try:
            name = read_meta(r, r, keys)["name"]
        except IntegrityFailure:
            name = "[integrity error]"
        out.append({"id": r["id"], "name": name, "role": r["my_role"], "owner": r["owner_name"],
                    "size": r["size"], "version": r["version"], "updated_at": r["updated_at"],
                    "expires_at": r["expires_at"]})
    return out


def list_access(doc_id: str):
    return get_db().execute(
        "SELECT p.user_id, u.username, p.role, p.granted_at, p.expires_at,"
        " (p.expires_at IS NOT NULL AND p.expires_at <= ?) AS expired FROM permissions p"
        " JOIN users u ON u.id = p.user_id WHERE p.doc_id = ? ORDER BY p.role, u.username",
        (time.time(), doc_id),
    ).fetchall()
