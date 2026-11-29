"""SQLite persistence layer. Holds metadata only - never plaintext documents."""
import sqlite3
import threading
from contextlib import contextmanager

from flask import current_app, g

operation_lock = threading.RLock()

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id              TEXT PRIMARY KEY,           -- random UUID (not sequential)
    username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    pw_hash         TEXT NOT NULL,              -- Argon2id verification hash
    role            TEXT NOT NULL CHECK (role IN ('admin', 'user')),
    kdf_salt        BLOB NOT NULL,              -- salt for key-unlock KDF
    enc_pub         BLOB NOT NULL,              -- X25519 public key
    sig_pub         BLOB NOT NULL,              -- Ed25519 public key
    priv_blob       BLOB NOT NULL,              -- AES-GCM(password_key, x25519_priv || ed25519_priv)
    failed_logins   INTEGER NOT NULL DEFAULT 0,
    locked_until    REAL NOT NULL DEFAULT 0,
    disabled        INTEGER NOT NULL DEFAULT 0,
    created_at      REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS documents (
    id              TEXT PRIMARY KEY,           -- random UUID -> not guessable
    owner_id        TEXT NOT NULL REFERENCES users(id),
    version         INTEGER NOT NULL,           -- bumps on new content or re-key
    meta_ct         BLOB,                       -- AES-GCM(DEK, {name, mime, plaintext sha256})
    blob_id         TEXT,                       -- random file name in storage dir
    blob_sha256     TEXT,                       -- hash of the *ciphertext* blob
    size            INTEGER,                    -- ciphertext size in bytes
    signer_id       TEXT REFERENCES users(id),  -- who produced this version
    signature       BLOB,                       -- Ed25519 over manifest()
    created_at      REAL NOT NULL,
    updated_at      REAL NOT NULL,
    deleted         INTEGER NOT NULL DEFAULT 0,
    rekey_required  INTEGER NOT NULL DEFAULT 0 CHECK (rekey_required IN (0, 1))
);

CREATE TABLE IF NOT EXISTS permissions (
    doc_id          TEXT NOT NULL REFERENCES documents(id),
    user_id         TEXT NOT NULL REFERENCES users(id),
    role            TEXT NOT NULL CHECK (role IN ('owner', 'editor', 'viewer')),
    wrapped_dek     BLOB NOT NULL,              -- DEK wrapped to this user's X25519 key
    granted_by      TEXT NOT NULL REFERENCES users(id),
    granted_at      REAL NOT NULL,
    expires_at      REAL,                       -- NULL = no expiry
    PRIMARY KEY (doc_id, user_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              REAL NOT NULL,
    actor_id        TEXT,
    actor_name      TEXT,
    action          TEXT NOT NULL,
    target          TEXT,
    outcome         TEXT NOT NULL,              -- SUCCESS | DENIED | FAILURE | ALERT
    ip              TEXT,
    details         TEXT,
    prev_hash       TEXT NOT NULL,
    entry_hash      TEXT NOT NULL               -- HMAC-SHA256(audit_key, prev_hash || entry)
);

-- Defence in depth: the application database refuses edits to audit rows.
-- (Someone with raw file access can drop these triggers; the HMAC chain is what
--  actually *detects* tampering - see app/audit.py.)
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

CREATE INDEX IF NOT EXISTS idx_perm_user ON permissions(user_id);
"""


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DB_PATH"])
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def commit():
    if g.get("audited_mutation") is None:
        get_db().commit()


@contextmanager
def write_transaction(*, rollback_cleanup=None):
    conn = get_db()
    if g.get("audited_mutation") is not None:
        after_transaction(rolled_back=rollback_cleanup)
        yield conn
        return
    with operation_lock:
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            if rollback_cleanup is not None:
                rollback_cleanup()
            raise


def after_transaction(*, committed=None, rolled_back=None):
    mutation = g.get("audited_mutation")
    if mutation is None:
        if committed is not None:
            committed()
    else:
        if committed is not None:
            mutation.on_commit.append(committed)
        if rolled_back is not None:
            mutation.on_rollback.append(rolled_back)


def init_schema(path: str):
    conn = connect(path)
    try:
        conn.executescript(SCHEMA)
        conn.execute("BEGIN IMMEDIATE")
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(documents)")}
        if "rekey_required" not in columns:
            conn.execute("ALTER TABLE documents ADD COLUMN rekey_required INTEGER NOT NULL DEFAULT 0"
                         " CHECK (rekey_required IN (0, 1))")
        conn.commit()
    finally:
        conn.close()
