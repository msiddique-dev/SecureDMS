"""
Capture demonstration screenshots of the running application with a headless
browser (Playwright). Uses a throw-away data directory and synthetic accounts.

    pip install playwright && python -m playwright install chromium
    python scripts/capture_screenshots.py
"""
import os
import sqlite3
import sys
import tempfile
import threading

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from playwright.sync_api import sync_playwright  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from app import auth, create_app  # noqa: E402

OUT = os.path.join(ROOT, "screenshots")
PORT = 5077
BASE = f"http://127.0.0.1:{PORT}"


def main():
    os.makedirs(OUT, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="sdms-shots-")
    app = create_app({"DATA_DIR": f"{tmp}/data", "SECRETS_DIR": f"{tmp}/secrets"})
    with app.app_context():
        for name, pw, role in (("alice", "alicepass123", "user"), ("bob", "bobpass12345", "user"),
                               ("carol", "carolpass123", "user"), ("admin", "adminpass123", "admin")):
            auth.create_user(name, pw, role)
    sample = os.path.join(tmp, "Q4-merger-plan.txt")
    open(sample, "w").write("CONFIDENTIAL: Q4 merger plan - codename BLUEFALCON\n")
    sample2 = os.path.join(tmp, "budget-2027.csv")
    open(sample2, "w").write("dept,amount\nIT,1200000\n")

    server = make_server("127.0.0.1", PORT, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def shot(page, name):
        page.screenshot(path=os.path.join(OUT, name), full_page=True)
        print("saved", name)

    with sync_playwright() as p:
        browser = p.chromium.launch()

        def login(user, pw):
            ctx = browser.new_context(viewport={"width": 1200, "height": 800})
            page = ctx.new_page()
            page.goto(f"{BASE}/login")
            page.fill("input[name=username]", user)
            page.fill("input[name=password]", pw)
            page.click("button:has-text('Sign in')")
            return page

        anon = browser.new_page(viewport={"width": 1200, "height": 700})
        anon.goto(f"{BASE}/login")
        anon.fill("input[name=username]", "bob")
        anon.fill("input[name=password]", "wrong-password")
        anon.click("button:has-text('Sign in')")
        shot(anon, "01_login_failed_generic_message.png")

        alice = login("alice", "alicepass123")
        alice.set_input_files("input[type=file]", sample)
        alice.click("button:has-text('Encrypt')")
        doc_url = alice.url
        doc_id = doc_url.rsplit("/", 1)[-1]
        alice.fill("input[name=username]", "bob")
        alice.select_option("select[name=role]", "viewer")
        alice.click("button:has-text('Share')")
        alice.fill("input[name=username]", "carol")
        alice.select_option("select[name=role]", "editor")
        alice.fill("input[name=expires_hours]", "48")
        alice.click("button:has-text('Share')")
        shot(alice, "02_owner_document_page_sharing.png")
        alice.goto(f"{BASE}/dashboard")
        alice.set_input_files("input[type=file]", sample2)
        alice.click("button:has-text('Encrypt')")
        alice.goto(f"{BASE}/dashboard")
        shot(alice, "03_owner_dashboard.png")
        alice.goto(f"{doc_url}/verify")
        shot(alice, "04_integrity_verified.png")

        bob = login("bob", "bobpass12345")
        shot(bob, "05_viewer_dashboard_shared_with_me.png")
        bob.goto(doc_url)
        shot(bob, "06_viewer_document_page_no_owner_controls.png")
        alice.goto(doc_url)
        alice.click("tr:has-text('bob') >> button:has-text('Revoke')")
        shot(alice, "07_revocation_rekeyed.png")
        bob.goto(doc_url)
        shot(bob, "08_revoked_user_gets_404.png")
        bob.goto(f"{BASE}/admin")
        shot(bob, "09_user_blocked_from_admin_403.png")

        # Tamper with the stored ciphertext outside the application
        c = sqlite3.connect(app.config["DB_PATH"])
        blob = c.execute("SELECT blob_id FROM documents WHERE id=?", (doc_id,)).fetchone()[0]
        path = os.path.join(app.config["STORAGE_DIR"], blob + ".bin")
        data = bytearray(open(path, "rb").read())
        data[25] ^= 1
        open(path, "wb").write(bytes(data))
        alice.goto(f"{doc_url}/verify")
        shot(alice, "10_tampered_document_detected.png")
        alice.goto(f"{doc_url}/download")
        shot(alice, "11_tampered_download_blocked.png")

        admin = login("admin", "adminpass123")
        admin.goto(f"{BASE}/admin")
        shot(admin, "12_admin_users_and_metadata_only.png")
        admin.goto(doc_url)
        shot(admin, "13_admin_cannot_open_user_document.png")
        admin.goto(f"{BASE}/admin/audit")
        shot(admin, "14_audit_log.png")
        admin.goto(f"{BASE}/admin/audit/verify")
        shot(admin, "15_audit_chain_ok.png")
        c.execute("DROP TRIGGER audit_no_update")
        c.execute("UPDATE audit_log SET outcome='SUCCESS', details='routine' WHERE outcome='DENIED'")
        c.commit()
        admin.goto(f"{BASE}/admin/audit/verify")
        shot(admin, "16_audit_tampering_detected.png")
        browser.close()
    server.shutdown()


if __name__ == "__main__":
    main()
