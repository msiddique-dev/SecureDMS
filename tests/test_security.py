"""
Security test-suite. Each test maps to a scenario in Part 3 of the project brief
(see docs/06_security_testing_report.md for the written report).

Run:  python -m pytest -v
"""
import io
import os
import sqlite3
import time
import uuid

import pytest

from app import audit, crypto, documents
from tests.harness import CSRF_RE, User, make_app, post_form

SECRET = b"CONFIDENTIAL: Q4 merger plan - codename BLUEFALCON - do not distribute"


@pytest.fixture()
def env(tmp_path):
    app = make_app(str(tmp_path))
    alice = User(app, "alice", "alicepass123").login()
    bob = User(app, "bob", "bobpass12345").login()
    carol = User(app, "carol", "carolpass123").login()
    admin = User(app, "admin", "adminpass123", role="admin").login()
    return app, alice, bob, carol, admin


def db(app):
    c = sqlite3.connect(app.config["DB_PATH"])
    c.row_factory = sqlite3.Row
    return c


# ----------------------------------------------------------------- functional
def test_upload_download_roundtrip(env):
    _, alice, *_ = env
    doc = alice.upload(SECRET, "merger.txt")
    r = alice.get(f"/documents/{doc}/download")
    assert r.status_code == 200 and r.data == SECRET
    assert r.headers["Content-Type"] == "application/octet-stream"
    assert "attachment" in r.headers["Content-Disposition"]


def test_share_then_recipient_can_read(env):
    _, alice, bob, *_ = env
    doc = alice.upload(SECRET)
    assert alice.share(doc, "bob").status_code == 302
    assert bob.get(f"/documents/{doc}/download").data == SECRET


def test_delete_removes_blob(env):
    app, alice, *_ = env
    doc = alice.upload(SECRET)
    blob = db(app).execute("SELECT blob_id FROM documents WHERE id=?", (doc,)).fetchone()[0]
    path = os.path.join(app.config["STORAGE_DIR"], blob + ".bin")
    assert os.path.exists(path)
    assert alice.post(f"/documents/{doc}/delete").status_code == 302
    assert not os.path.exists(path)
    assert alice.get(f"/documents/{doc}").status_code == 404


def test_security_headers_and_cookie_flags(env):
    app, *_ = env
    c = app.test_client()
    r = post_form(c, "/login", {"username": "alice", "password": "alicepass123"})
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    for h in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"):
        assert h in r.headers
    assert r.headers["Cache-Control"] == "no-store"


def test_csrf_required(env):
    _, alice, *_ = env
    doc = alice.upload(SECRET)
    r = alice.client.post(f"/documents/{doc}/delete", data={})  # no token
    assert r.status_code == 400
    assert alice.get(f"/documents/{doc}").status_code == 200


def test_account_lockout(env):
    app, *_ = env
    c = app.test_client()
    for _ in range(5):
        post_form(c, "/login", {"username": "bob", "password": "wrong-password1"})
    r = post_form(c, "/login", {"username": "bob", "password": "bobpass12345"})
    assert r.status_code == 200 and "Invalid username or password." in r.text
    with db(app) as conn:
        assert conn.execute("SELECT locked_until FROM users WHERE username='bob'").fetchone()[0] > time.time()
        assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='ACCOUNT_LOCKED'").fetchone()[0] == 1
        assert conn.execute("SELECT details FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()[0] == "account_locked"


def test_password_change_keeps_documents_readable(env):
    app, alice, *_ = env
    doc = alice.upload(SECRET)
    r = alice.post("/account/password", {"old": "alicepass123", "new": "newalicepass9", "confirm": "newalicepass9"})
    assert r.status_code == 302
    fresh = app.test_client()
    post_form(fresh, "/login", {"username": "alice", "password": "newalicepass9"})
    assert fresh.get(f"/documents/{doc}/download").data == SECRET


# ----------------------------------------------------------------- Scenario 1
def test_s1_unauthorized_document_access(env):
    _, alice, bob, *_ = env
    doc = alice.upload(SECRET)
    for url in (f"/documents/{doc}", f"/documents/{doc}/download", f"/documents/{doc}/verify"):
        r = bob.get(url)
        assert r.status_code == 404
        assert SECRET not in r.data


def test_s1_unauthenticated_access_redirects(env):
    app, alice, *_ = env
    doc = alice.upload(SECRET)
    r = app.test_client().get(f"/documents/{doc}/download")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


# ----------------------------------------------------------------- Scenario 2
def test_s2_identifier_manipulation(env):
    _, alice, bob, *_ = env
    alice_doc = alice.upload(SECRET)
    bob_doc = bob.upload(b"bob's own file")
    assert bob.get(f"/documents/{bob_doc}/download").status_code == 200
    # Bob swaps his ID for Alice's, tries a random UUID and some junk IDs
    for tampered in (alice_doc, str(uuid.uuid4()), "1", "../../etc/passwd", alice_doc.upper()):
        assert bob.get(f"/documents/{tampered}/download").status_code == 404
    # Indistinguishable responses: existing-but-forbidden == non-existent
    assert bob.get(f"/documents/{alice_doc}").data == bob.get(f"/documents/{uuid.uuid4()}").data


def test_s2_hidden_form_field_tampering_on_revoke(env):
    _, alice, bob, carol, _ = env
    doc = alice.upload(SECRET)
    alice.share(doc, "bob", "editor")
    alice.share(doc, "carol", "viewer")
    # Bob (editor) forges the owner's revoke form to kick Carol out
    assert bob.revoke(doc, carol.id).status_code == 403
    assert carol.get(f"/documents/{doc}/download").status_code == 200


# ----------------------------------------------------------------- Scenario 3
def test_s3_storage_exposure_reveals_no_plaintext(env):
    app, alice, *_ = env
    doc = alice.upload(SECRET, "merger-plan-BLUEFALCON.txt")
    needles = [b"BLUEFALCON", b"merger", b"CONFIDENTIAL"]
    for root, _, files in os.walk(app.config["DATA_DIR"]):
        for f in files:
            with open(os.path.join(root, f), "rb") as fh:
                data = fh.read()
            for n in needles:
                assert n not in data, f"{n!r} leaked in {f}"
    # Even with DB + storage, the DEK cannot be recovered without a user's password
    c = db(app)
    perm = c.execute("SELECT * FROM permissions WHERE doc_id=?", (doc,)).fetchone()
    assert len(perm["wrapped_dek"]) == 32 + 12 + 32 + 16


# ----------------------------------------------------------------- Scenario 4
def test_s4_modified_blob_is_detected_and_not_released(env):
    app, alice, *_ = env
    doc = alice.upload(SECRET)
    blob = db(app).execute("SELECT blob_id FROM documents WHERE id=?", (doc,)).fetchone()[0]
    path = os.path.join(app.config["STORAGE_DIR"], blob + ".bin")
    with open(path, "r+b") as f:
        f.seek(20)
        b = f.read(1)
        f.seek(20)
        f.write(bytes([b[0] ^ 0x01]))  # flip one bit
    assert alice.get(f"/documents/{doc}/verify").status_code == 409
    r = alice.get(f"/documents/{doc}/download")
    assert r.status_code == 409 and SECRET not in r.data


def test_s4_blob_swap_between_documents_detected(env):
    app, alice, *_ = env
    d1 = alice.upload(SECRET)
    d2 = alice.upload(b"harmless")
    c = db(app)
    b1 = c.execute("SELECT blob_id FROM documents WHERE id=?", (d1,)).fetchone()[0]
    b2 = c.execute("SELECT blob_id FROM documents WHERE id=?", (d2,)).fetchone()[0]
    s = app.config["STORAGE_DIR"]
    os.replace(os.path.join(s, b2 + ".bin"), os.path.join(s, b1 + ".bin"))
    assert alice.get(f"/documents/{d1}/download").status_code == 409


def test_s4_db_tampering_detected_by_signature(env):
    app, alice, *_ = env
    doc = alice.upload(SECRET)
    c = db(app)
    c.execute("UPDATE documents SET signer_id=(SELECT id FROM users WHERE username='bob') WHERE id=?", (doc,))
    c.commit()
    assert alice.get(f"/documents/{doc}/verify").status_code == 409


def test_s4_aead_detects_modification_even_if_hash_recomputed(env):
    """Attacker modifies blob AND updates the stored hash -> signature + GCM still catch it."""
    app, alice, *_ = env
    doc = alice.upload(SECRET)
    c = db(app)
    blob = c.execute("SELECT blob_id FROM documents WHERE id=?", (doc,)).fetchone()[0]
    path = os.path.join(app.config["STORAGE_DIR"], blob + ".bin")
    data = bytearray(open(path, "rb").read())
    data[-1] ^= 0xFF
    open(path, "wb").write(bytes(data))
    c.execute("UPDATE documents SET blob_sha256=? WHERE id=?", (crypto.sha256_hex(bytes(data)), doc))
    c.commit()
    assert alice.get(f"/documents/{doc}/download").status_code == 409


# ----------------------------------------------------------------- Scenario 5
def test_s5_privilege_misuse(env):
    app, alice, bob, carol, _ = env
    doc = alice.upload(SECRET)
    alice.share(doc, "bob", "viewer")
    # viewer tries editor/owner operations
    up = bob.post(f"/documents/{doc}/update", {"file": (io.BytesIO(b"evil"), "x.txt")},
                  content_type="multipart/form-data")
    assert up.status_code == 403
    assert bob.share(doc, "carol").status_code == 403
    assert bob.post(f"/documents/{doc}/delete").status_code == 403
    # ordinary user tries admin functions
    assert bob.get("/admin").status_code == 403
    assert bob.get("/admin/audit").status_code == 403
    assert bob.post(f"/admin/users/{alice.id}/disable").status_code == 403
    # content unchanged
    assert alice.get(f"/documents/{doc}/download").data == SECRET


def test_s5_role_injection_at_registration(env):
    app, *_ = env
    c = app.test_client()
    post_form(c, "/register", {"username": "mallory", "password": "mallorypass1",
                              "confirm": "mallorypass1", "role": "admin"})
    role = db(app).execute("SELECT role FROM users WHERE username='mallory'").fetchone()[0]
    assert role == "user"


def test_s5_admin_cannot_read_user_documents(env):
    app, alice, _, _, admin = env
    doc = alice.upload(SECRET)
    assert admin.get(f"/documents/{doc}/download").status_code == 404
    assert SECRET not in admin.get("/admin").data


def test_s5_editor_can_update_but_not_share(env):
    _, alice, bob, *_ = env
    doc = alice.upload(SECRET)
    alice.share(doc, "bob", "editor")
    r = bob.post(f"/documents/{doc}/update", {"file": (io.BytesIO(b"v2 by bob"), "v2.txt")},
                 content_type="multipart/form-data")
    assert r.status_code == 302
    assert alice.get(f"/documents/{doc}/download").data == b"v2 by bob"
    assert bob.share(doc, "carol").status_code == 403


# ----------------------------------------------------------------- Scenario 6
def test_s6_revoked_user_loses_access_and_old_key_is_useless(env):
    app, alice, bob, *_ = env
    doc = alice.upload(SECRET)
    alice.share(doc, "bob")
    assert bob.get(f"/documents/{doc}/download").data == SECRET

    # Bob (malicious insider) secretly extracts his DEK before revocation
    with app.app_context():
        from app.db import get_db
        d = documents.get_document(doc)
        perm = get_db().execute("SELECT * FROM permissions WHERE doc_id=? AND user_id=?", (doc, bob.id)).fetchone()
        from app import auth as A
        u = A.get_user(bob.id)
        keys = crypto.open_user_keys(u["priv_blob"], crypto.derive_password_key(
            "bobpass12345", u["kdf_salt"], app.config["ARGON2"]), bob.id)
        stolen_dek = documents.unwrap_for(d, perm, keys)

    assert alice.revoke(doc, bob.id).status_code == 302
    assert bob.get(f"/documents/{doc}/download").status_code == 404

    # The stolen DEK no longer decrypts the (re-keyed) stored document
    c = db(app)
    row = c.execute("SELECT blob_id, version FROM documents WHERE id=?", (doc,)).fetchone()
    ct = open(os.path.join(app.config["STORAGE_DIR"], row["blob_id"] + ".bin"), "rb").read()
    with pytest.raises(crypto.InvalidTag):
        crypto.aead_decrypt(stolen_dek, ct, f"sdms-doc|{doc}|{row['version']}".encode())
    # Owner still has access
    assert alice.get(f"/documents/{doc}/download").data == SECRET


def test_s6_expired_share(env):
    app, alice, bob, *_ = env
    doc = alice.upload(SECRET)
    alice.share(doc, "bob", hours="1")
    assert bob.get(f"/documents/{doc}/download").status_code == 200
    c = db(app)
    c.execute("UPDATE permissions SET expires_at=? WHERE user_id=?", (time.time() - 1, bob.id))
    c.commit()
    assert bob.get(f"/documents/{doc}/download").status_code == 404


def test_s6_disabled_user_session_killed(env):
    _, alice, bob, _, admin = env
    doc = alice.upload(SECRET)
    alice.share(doc, "bob")
    admin.post(f"/admin/users/{bob.id}/disable")
    r = bob.get(f"/documents/{doc}/download")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


# ----------------------------------------------------------------- Scenario 7
def _verify(app):
    with app.app_context():
        return audit.verify_chain()


def test_s7_app_level_audit_modification_blocked(env):
    app, alice, *_ = env
    alice.upload(SECRET)
    c = db(app)
    with pytest.raises(sqlite3.IntegrityError):
        c.execute("UPDATE audit_log SET outcome='SUCCESS' WHERE outcome='DENIED' OR 1=1")
    with pytest.raises(sqlite3.IntegrityError):
        c.execute("DELETE FROM audit_log")
    assert _verify(app)["ok"]


def test_s7_raw_edit_detected(env):
    app, alice, bob, *_ = env
    doc = alice.upload(SECRET)
    bob.get(f"/documents/{doc}/download")  # DENIED event
    c = db(app)
    c.execute("DROP TRIGGER audit_no_update")
    c.execute("UPDATE audit_log SET outcome='SUCCESS', details='nothing to see' WHERE outcome='DENIED'")
    c.commit()
    r = _verify(app)
    assert not r["ok"] and any("HMAC mismatch" in p for p in r["problems"])


def test_s7_middle_deletion_detected(env):
    app, alice, *_ = env
    alice.upload(SECRET)
    alice.upload(SECRET)
    c = db(app)
    c.execute("DROP TRIGGER audit_no_delete")
    c.execute("DELETE FROM audit_log WHERE seq = 3")
    c.commit()
    r = _verify(app)
    assert not r["ok"] and any("gap" in p for p in r["problems"])


def test_s7_tail_truncation_detected(env):
    app, alice, *_ = env
    alice.upload(SECRET)
    c = db(app)
    c.execute("DROP TRIGGER audit_no_delete")
    c.execute("DELETE FROM audit_log WHERE seq = (SELECT MAX(seq) FROM audit_log)")
    c.commit()
    r = _verify(app)
    assert not r["ok"] and any("anchor" in p for p in r["problems"])


def test_s7_admin_verify_page(env):
    app, alice, _, _, admin = env
    assert admin.get("/admin/audit/verify").status_code == 200
    c = db(app)
    c.execute("DROP TRIGGER audit_no_update")
    c.execute("UPDATE audit_log SET actor_name='someone-else' WHERE seq=2")
    c.commit()
    assert admin.get("/admin/audit/verify").status_code == 409


def test_audit_never_contains_secrets(env):
    app, alice, *_ = env
    alice.upload(SECRET, "merger-plan-BLUEFALCON.txt")
    rows = db(app).execute("SELECT * FROM audit_log").fetchall()
    blob = " ".join(str(dict(r)) for r in rows)
    assert "alicepass123" not in blob and "BLUEFALCON" not in blob
