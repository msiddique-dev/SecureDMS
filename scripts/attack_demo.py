"""
Controlled adversarial demonstration (Part 3 of the brief).

Runs all seven attack scenarios against a throw-away instance with synthetic
accounts and prints evidence. Output is also saved to evidence/attack_demo_output.txt.

    python scripts/attack_demo.py
"""
import io
import math
import os
import sqlite3
import sys
import tempfile
import time
import uuid
from collections import Counter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from app import audit, auth, crypto, documents  # noqa: E402
from app.db import get_db  # noqa: E402
from tests.harness import User, make_app, post_form  # noqa: E402

SECRET = b"CONFIDENTIAL: Q4 merger plan - codename BLUEFALCON - acquisition price PKR 4.2bn"
OUT = []


def say(s=""):
    print(s)
    OUT.append(s)


def head(n, title, threat, asset):
    say("\n" + "=" * 78)
    say(f"SCENARIO {n}: {title}")
    say(f"  Threat : {threat}")
    say(f"  Asset  : {asset}")
    say("-" * 78)


def result(label, expected, actual, ok):
    say(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    say(f"         expected: {expected}")
    say(f"         actual  : {actual}")
    return ok


def entropy(data: bytes) -> float:
    c = Counter(data)
    return -sum(v / len(data) * math.log2(v / len(data)) for v in c.values())


def dbc(app):
    c = sqlite3.connect(app.config["DB_PATH"])
    c.row_factory = sqlite3.Row
    return c


def main():
    tmp = tempfile.mkdtemp(prefix="sdms-demo-")
    app = make_app(tmp)
    say("SecureDMS - controlled security test run")
    say(f"Date        : {time.strftime('%Y-%m-%d %H:%M:%S')}")
    say(f"Test data   : synthetic accounts in throw-away directory {tmp}")
    alice = User(app, "alice", "alicepass123").login()
    bob = User(app, "bob", "bobpass12345").login()
    carol = User(app, "carol", "carolpass123").login()
    admin = User(app, "admin", "adminpass123", role="admin").login()
    say("Accounts    : alice (owner), bob, carol (users), admin (administrator)")
    doc = alice.upload(SECRET, "merger-plan-BLUEFALCON.txt")
    say(f"Setup       : alice uploaded 'merger-plan-BLUEFALCON.txt' -> doc id {doc}")
    passed = []

    # ---------------------------------------------------------------- 1
    head(1, "Unauthorized document access", "Authenticated user reads a document not shared with them",
         "Confidentiality of alice's document")
    say("  Steps: bob (no permission) requests the view, download and verify URLs of alice's document.")
    for path in ("", "/download", "/verify"):
        r = bob.get(f"/documents/{doc}{path}")
        passed.append(result(f"GET /documents/<id>{path} as bob", "404 Not Found, no content",
                             f"{r.status_code}, secret in body = {SECRET in r.data}",
                             r.status_code == 404 and SECRET not in r.data))
    r = app.test_client().get(f"/documents/{doc}/download")
    passed.append(result("Same URL without logging in", "302 redirect to /login",
                         f"{r.status_code} -> {r.headers.get('Location')}", r.status_code == 302))

    # ---------------------------------------------------------------- 2
    head(2, "Identifier manipulation (IDOR)", "User edits the document ID in a request URL / form",
         "Other users' documents")
    bob_doc = bob.upload(b"bob's quarterly notes", "notes.txt")
    say(f"  Steps: bob downloads his own doc {bob_doc}, then replaces the ID with alice's ID,")
    say("         a random UUID, a sequential number and a path-traversal string.")
    r = bob.get(f"/documents/{bob_doc}/download")
    result("bob downloads his own document", "200", r.status_code, r.status_code == 200)
    for t in (doc, str(uuid.uuid4()), "1", "..%2F..%2Fdata%2Fsdms.db"):
        r = bob.get(f"/documents/{t}/download")
        passed.append(result(f"ID tampered to {t[:40]}", "404", r.status_code, r.status_code == 404))
    same = bob.get(f"/documents/{doc}").data == bob.get(f"/documents/{uuid.uuid4()}").data
    passed.append(result("Response for 'exists but forbidden' vs 'does not exist'", "identical (no oracle)",
                         "identical" if same else "different", same))
    alice.share(doc, "carol", "viewer")
    alice.share(doc, "bob", "editor")
    r = bob.revoke(doc, carol.id)
    passed.append(result("bob (editor) forges the owner-only revoke form for carol", "403 Forbidden",
                         r.status_code, r.status_code == 403))
    alice.revoke(doc, bob.id)
    alice.revoke(doc, carol.id)

    # ---------------------------------------------------------------- 3
    head(3, "Storage exposure", "Attacker copies the whole data directory (DB + blob storage)",
         "Document contents, filenames, keys")
    say("  Steps: walk every file under data/, search for plaintext markers, inspect blobs and tables.")
    leaks = []
    for root, _, files in os.walk(app.config["DATA_DIR"]):
        for f in files:
            data = open(os.path.join(root, f), "rb").read()
            for n in (b"BLUEFALCON", b"merger", b"CONFIDENTIAL", b"alicepass123"):
                if n in data:
                    leaks.append((f, n))
    passed.append(result("Plaintext markers found in DB or storage", "none", leaks or "none", not leaks))
    c = dbc(app)
    d = c.execute("SELECT * FROM documents WHERE id=?", (doc,)).fetchone()
    blob = open(os.path.join(app.config["STORAGE_DIR"], d["blob_id"] + ".bin"), "rb").read()
    say(f"  Blob file name    : {d['blob_id']}.bin (random, unrelated to document name)")
    say(f"  Blob first bytes  : {blob[:24].hex()}")
    say(f"  Blob entropy      : {entropy(blob):.2f} bits/byte over {len(blob)} bytes "
        f"(max possible for this length ~{math.log2(len(blob)):.2f}; plaintext {entropy(SECRET):.2f})")
    u = c.execute("SELECT pw_hash, priv_blob FROM users WHERE username='alice'").fetchone()
    say(f"  users.pw_hash     : {u['pw_hash'][:60]}...  (Argon2id, salted)")
    say("                      (demo uses reduced test parameters; production: m=64 MiB, t=3, p=4)")
    say(f"  users.priv_blob   : {len(u['priv_blob'])} bytes AES-GCM ciphertext (key derived from password)")
    p = c.execute("SELECT length(wrapped_dek) n FROM permissions WHERE doc_id=?", (doc,)).fetchone()
    say(f"  permissions.wrapped_dek : {p['n']} bytes (DEK wrapped to owner's X25519 public key)")
    say("  CAN be learned    : usernames, number of documents, ciphertext sizes (~plaintext size),")
    say("                      timestamps, who owns / shares with whom, audit history.")
    say("  CANNOT be learned : contents, filenames, MIME types, DEKs, private keys, passwords")
    say("                      (offline Argon2id guessing is the only path; cost 64 MiB per guess).")

    # ---------------------------------------------------------------- 4
    head(4, "Document modification outside the application", "Attacker with file-system access edits a blob",
         "Integrity of stored documents")
    say("  Steps: (a) flip one bit in the stored ciphertext; (b) also recompute the stored SHA-256 in the DB;")
    say("         (c) swap ciphertext files between two documents.")
    path = os.path.join(app.config["STORAGE_DIR"], d["blob_id"] + ".bin")
    original = open(path, "rb").read()
    tampered = bytearray(original)
    tampered[30] ^= 0x01
    open(path, "wb").write(bytes(tampered))
    r = alice.get(f"/documents/{doc}/verify")
    passed.append(result("(a) Verify after 1-bit flip", "409 + 'hash does not match'", f"{r.status_code}",
                         r.status_code == 409 and b"does not match" in r.data))
    r = alice.get(f"/documents/{doc}/download")
    passed.append(result("(a) Download after 1-bit flip", "409, content withheld",
                         f"{r.status_code}, secret released = {SECRET in r.data}", r.status_code == 409))
    c.execute("UPDATE documents SET blob_sha256=? WHERE id=?", (crypto.sha256_hex(bytes(tampered)), doc))
    c.commit()
    r = alice.get(f"/documents/{doc}/verify")
    passed.append(result("(b) Hash also forged in DB", "409 - Ed25519 signature over manifest fails",
                         f"{r.status_code}; signature check failed = {b'signature' in r.data}",
                         r.status_code == 409))
    open(path, "wb").write(original)
    c.execute("UPDATE documents SET blob_sha256=? WHERE id=?", (crypto.sha256_hex(original), doc))
    c.commit()
    r = alice.get(f"/documents/{doc}/verify")
    result("Restore original bytes", "200 intact", r.status_code, r.status_code == 200)
    other = alice.upload(b"harmless memo", "memo.txt")
    ob = c.execute("SELECT blob_id FROM documents WHERE id=?", (other,)).fetchone()[0]
    os.replace(os.path.join(app.config["STORAGE_DIR"], ob + ".bin"), path)
    r = alice.get(f"/documents/{doc}/download")
    passed.append(result("(c) Blob swapped with another document", "409", r.status_code, r.status_code == 409))
    open(path, "wb").write(original)
    alerts = c.execute("SELECT COUNT(*) FROM audit_log WHERE outcome='ALERT'").fetchone()[0]
    say(f"  Audit log recorded {alerts} ALERT event(s) for the integrity failures.")

    # ---------------------------------------------------------------- 5
    head(5, "Privilege misuse", "User attempts operations beyond their role",
         "Document integrity, sharing control, admin functions")
    alice.share(doc, "bob", "viewer")
    say("  Steps: alice grants bob VIEWER. bob then tries editor/owner/admin operations.")
    r = bob.post(f"/documents/{doc}/update", {"file": (io.BytesIO(b"evil"), "x.txt")},
                 content_type="multipart/form-data")
    passed.append(result("viewer uploads new version", "403", r.status_code, r.status_code == 403))
    r = bob.share(doc, "carol")
    passed.append(result("viewer re-shares to carol", "403", r.status_code, r.status_code == 403))
    r = bob.post(f"/documents/{doc}/delete")
    passed.append(result("viewer deletes document", "403", r.status_code, r.status_code == 403))
    r = bob.get("/admin")
    passed.append(result("user opens /admin", "403", r.status_code, r.status_code == 403))
    r = bob.post(f"/admin/users/{alice.id}/disable")
    passed.append(result("user disables alice via admin endpoint", "403", r.status_code, r.status_code == 403))
    r = post_form(app.test_client(), "/register", {"username": "mallory", "password": "mallorypass1",
                                                    "confirm": "mallorypass1", "role": "admin"})
    role = c.execute("SELECT role FROM users WHERE username='mallory'").fetchone()[0]
    passed.append(result("register with injected role=admin", "role stays 'user'", role, role == "user"))
    r = admin.get(f"/documents/{doc}/download")
    passed.append(result("ADMIN downloads alice's document", "404 (admins hold no DEK)", r.status_code,
                         r.status_code == 404))

    # ---------------------------------------------------------------- 6
    head(6, "Permission revocation", "Revoked user (possibly malicious insider) keeps reading",
         "Ongoing confidentiality after revocation")
    say("  Steps: bob (viewer) downloads the doc and secretly extracts his unwrapped DEK.")
    say("         alice revokes bob. bob retries; bob tries his stolen DEK on the stored blob.")
    r = bob.get(f"/documents/{doc}/download")
    result("bob downloads before revocation", "200", r.status_code, r.status_code == 200)
    with app.app_context():
        dd = documents.get_document(doc)
        perm = get_db().execute("SELECT * FROM permissions WHERE doc_id=? AND user_id=?", (doc, bob.id)).fetchone()
        ub = auth.get_user(bob.id)
        keys = crypto.open_user_keys(ub["priv_blob"], crypto.derive_password_key(
            "bobpass12345", ub["kdf_salt"], app.config["ARGON2"]), bob.id)
        stolen = documents.unwrap_for(dd, perm, keys)
    v_before = dd["version"]
    alice.revoke(doc, bob.id)
    r = bob.get(f"/documents/{doc}/download")
    passed.append(result("bob downloads after revocation", "404", r.status_code, r.status_code == 404))
    row = c.execute("SELECT blob_id, version FROM documents WHERE id=?", (doc,)).fetchone()
    say(f"  Document re-keyed: version {v_before} -> {row['version']}, new blob {row['blob_id']}.bin")
    ct = open(os.path.join(app.config["STORAGE_DIR"], row["blob_id"] + ".bin"), "rb").read()
    try:
        crypto.aead_decrypt(stolen, ct, f"sdms-doc|{doc}|{row['version']}".encode())
        ok, txt = False, "decrypted!"
    except crypto.InvalidTag:
        ok, txt = True, "InvalidTag - cannot decrypt"
    passed.append(result("bob's stolen old DEK vs re-keyed blob", "decryption fails", txt, ok))
    say("  LIMITATION: the copy bob downloaded before revocation remains readable on his machine.")
    say("              Cryptography cannot un-share data already disclosed (see report).")

    # ---------------------------------------------------------------- 7
    head(7, "Audit tampering", "Insider hides their tracks by editing or deleting log records",
         "Accountability / audit trail")
    with app.app_context():
        say(f"  Baseline chain verification: {audit.verify_chain()['checked']} records, "
            f"ok={audit.verify_chain()['ok']}")
    try:
        c.execute("UPDATE audit_log SET outcome='SUCCESS' WHERE outcome='DENIED'")
        txt, ok = "update succeeded", False
    except sqlite3.IntegrityError as e:
        txt, ok = f"blocked: {e}", True
    passed.append(result("(a) UPDATE via SQL", "rejected by append-only trigger", txt, ok))
    c.rollback()
    try:
        c.execute("DELETE FROM audit_log WHERE actor_name='bob'")
        txt, ok = "delete succeeded", False
    except sqlite3.IntegrityError as e:
        txt, ok = f"blocked: {e}", True
    passed.append(result("(b) DELETE via SQL", "rejected by append-only trigger", txt, ok))
    c.rollback()
    say("  Attacker with raw file access drops the triggers and edits a DENIED record of bob...")
    c.execute("DROP TRIGGER audit_no_update")
    c.execute("DROP TRIGGER audit_no_delete")
    target = c.execute("SELECT seq FROM audit_log WHERE actor_name='bob' AND outcome='DENIED' LIMIT 1").fetchone()[0]
    c.execute("UPDATE audit_log SET outcome='SUCCESS', details='routine access' WHERE seq=?", (target,))
    c.commit()
    with app.app_context():
        r = audit.verify_chain()
    passed.append(result(f"(c) record #{target} silently edited", "HMAC mismatch reported",
                         r["problems"][:1], not r["ok"]))
    c.execute("DELETE FROM audit_log WHERE seq=?", (target + 1,))
    c.commit()
    with app.app_context():
        r = audit.verify_chain()
    passed.append(result(f"(d) record #{target + 1} deleted", "sequence gap reported",
                         [p for p in r["problems"] if "gap" in p][:1], any("gap" in p for p in r["problems"])))
    c.execute("DELETE FROM audit_log WHERE seq=(SELECT MAX(seq) FROM audit_log)")
    c.commit()
    with app.app_context():
        r = audit.verify_chain()
    passed.append(result("(e) newest record deleted (truncation)", "anchor mismatch reported",
                         [p for p in r["problems"] if "anchor" in p][:1],
                         any("anchor" in p for p in r["problems"])))
    r = admin.get("/admin/audit/verify")
    passed.append(result("Admin 'Verify hash chain' page", "409 TAMPERING DETECTED", r.status_code,
                         r.status_code == 409 and b"TAMPERING DETECTED" in r.data))

    say("\n" + "=" * 78)
    say(f"SUMMARY: {sum(passed)}/{len(passed)} security checks behaved as expected.")
    os.makedirs(os.path.join(ROOT, "evidence"), exist_ok=True)
    with open(os.path.join(ROOT, "evidence", "attack_demo_output.txt"), "w") as f:
        f.write("\n".join(OUT) + "\n")
    return 0 if all(passed) else 1


if __name__ == "__main__":
    sys.exit(main())
