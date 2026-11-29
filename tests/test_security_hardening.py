"""Focused coverage for session lifetime, authentication inputs, and safe audit events."""
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest
from itsdangerous import TimestampSigner

from app import audit, auth, create_app, documents
from tests.harness import FAST_ARGON2, User, form_token, post_form


@pytest.fixture
def app(tmp_path):
    return create_app({"DATA_DIR": tmp_path / "data", "SECRETS_DIR": tmp_path / "secrets",
                       "ARGON2": FAST_ARGON2})


def _query(app, sql, args=()):
    with closing(sqlite3.connect(app.config["DB_PATH"])) as conn:
        return conn.execute(sql, args).fetchall()


@pytest.mark.parametrize("url", ["/login", "/register"])
def test_anonymous_form_rejects_missing_wrong_browser_and_expired_token(app, monkeypatch, url):
    timestamp = 10_000
    monkeypatch.setattr(TimestampSigner, "get_timestamp", lambda self: timestamp)
    client, other = app.test_client(), app.test_client()
    token = form_token(client, url)
    foreign_token = form_token(other, url)
    assert client.post(url, data={}).status_code == 400
    assert client.post(url, data={"csrf_token": foreign_token}).status_code == 400
    assert client.post(url, data={"csrf_token": "\xe9"}).status_code == 400

    timestamp += app.config["FORM_TOKEN_SECONDS"] + 1
    assert client.post(url, data={"csrf_token": token}).status_code == 400
    assert form_token(client, url) != token
    assert _query(app, "SELECT COUNT(*) FROM users") == [(0,)]


def test_valid_registration_and_login_rotate_browser_credentials(app):
    client = app.test_client()
    username, password = "synthetic", "synthetic-Password123"
    fields = {"username": username, "password": password, "confirm": password}
    assert post_form(client, "/register", fields).status_code == 302
    cookie = client.get_cookie(auth.FORM_COOKIE)
    assert cookie.http_only and cookie.same_site == "Strict"
    assert post_form(client, "/login", fields).status_code == 302
    assert client.get_cookie(auth.FORM_COOKIE) is None
    assert client.get_cookie(auth.SESSION_COOKIE) is not None
    assert client.get("/dashboard").status_code == 200


def test_cleanup_worker_removes_idle_and_absolute_sessions_without_client_requests(app, monkeypatch):
    now = 0
    cleaned = threading.Event()
    monkeypatch.setattr(auth, "monotonic", lambda: now)
    app.config.update(SESSION_IDLE_SECONDS=5, SESSION_MAX_SECONDS=12)
    user = {"id": "synthetic"}
    original = auth.sweep_sessions
    with app.app_context():
        idle = auth.start_session(user, object())
        now = 7
        absolute = auth.start_session(user, object())
        with auth._sessions_lock:
            auth._sessions[absolute]["last_seen"] = 17
        now = 18
        active = auth.start_session(user, object())

    def sweep():
        original()
        cleaned.set()

    monkeypatch.setattr(auth, "sweep_sessions", sweep)
    now = 19
    try:
        with auth.session_cleanup_worker(interval=0.01):
            assert cleaned.wait(3)
            with auth._sessions_lock:
                assert idle not in auth._sessions and absolute not in auth._sessions
                assert active in auth._sessions
    finally:
        auth.end_session(active)
    assert all(t.name != "sdms-session-cleanup" for t in threading.enumerate())


def test_concurrent_login_failures_lock_account_without_disclosing_status(app):
    victim = User(app, "synthetic", "synthetic-Password123")
    with ThreadPoolExecutor(max_workers=5) as pool:
        replies = list(pool.map(lambda _: post_form(app.test_client(), "/login",
                                {"username": victim.username, "password": "wrong"}), range(5)))
    locked = post_form(app.test_client(), "/login", {"username": victim.username, "password": victim.password})
    unknown = post_form(app.test_client(), "/login", {"username": "unknown", "password": victim.password})
    assert all(r.status_code == 200 and "Invalid username or password." in r.text for r in [*replies, locked, unknown])
    assert _query(app, "SELECT COUNT(*) FROM audit_log WHERE action='ACCOUNT_LOCKED'") == [(1,)]
    assert _query(app, "SELECT COUNT(*) FROM audit_log WHERE action='LOGIN' AND outcome='SUCCESS'") == [(0,)]


def test_auth_limit_runs_before_expensive_password_work(app, monkeypatch):
    app.config["AUTH_ATTEMPTS_PER_IP"] = 1
    client = app.test_client()
    assert post_form(client, "/login", {"username": "unknown", "password": "synthetic"}).status_code == 200

    def unexpected(*args):
        pytest.fail("Rate-limited request reached password verification")

    monkeypatch.setattr(auth, "_verify_password", unexpected)
    assert post_form(client, "/login", {"username": "unknown", "password": "synthetic"}).status_code == 429


def test_audit_excludes_filter_values_invalid_identifiers_and_failed_credentials(app):
    admin = User(app, "test-admin", "synthetic-AdminPassword123", role="admin").login()
    marker = "synthetic-private-query-marker"
    assert admin.get("/admin/audit", query_string={"actor_name": marker, "unused": marker}).status_code == 200
    assert admin.get(f"/documents/{marker}").status_code == 404
    assert admin.post(f"/documents/{marker}/delete", {"csrf_token": marker}).status_code == 400
    assert post_form(app.test_client(), "/login", {"username": marker, "password": marker}).status_code == 200
    rows = _query(app, "SELECT actor_name, target, details FROM audit_log")
    assert marker not in str(rows)
    assert _query(app, "SELECT details FROM audit_log WHERE action='AUDIT_VIEW'") == [("filters=actor_name",)]
    with app.app_context():
        assert audit.verify_chain()["ok"]


@pytest.mark.parametrize("hours", ["\xb2", "99999"])
def test_invalid_expiry_does_not_create_grant(app, hours):
    owner = User(app, "test-owner", "synthetic-OwnerPassword123").login()
    recipient = User(app, "test-reader", "synthetic-ReaderPassword123")
    doc = owner.upload(b"synthetic content")
    assert owner.share(doc, recipient.username, hours=hours).status_code == 302
    assert _query(app, "SELECT COUNT(*) FROM permissions WHERE doc_id=?", (doc,)) == [(1,)]
    assert _query(app, "SELECT details FROM audit_log WHERE action='DOC_SHARE'") == [("invalid_expiry",)]


def test_invalid_stored_credentials_do_not_create_session(app):
    user = User(app, "synthetic", "synthetic-Password123")
    with closing(sqlite3.connect(app.config["DB_PATH"])) as conn, conn:
        conn.execute("UPDATE users SET priv_blob=? WHERE id=?", (b"invalid", user.id))
    response = post_form(user.client, "/login", {"username": user.username, "password": user.password})
    assert response.status_code == 200 and "Invalid username or password." in response.text
    assert user.client.get_cookie(auth.SESSION_COOKIE) is None
    assert _query(app, "SELECT details FROM audit_log WHERE action='LOGIN'") == [("credential_store_error",)]


def test_transient_storage_error_is_sanitized_and_does_not_release_document(app, monkeypatch):
    owner = User(app, "test-owner", "synthetic-OwnerPassword123").login()
    doc = owner.upload(b"synthetic confidential file")
    private = "synthetic-private-filesystem-detail"

    def unavailable(*args):
        raise PermissionError(private)

    monkeypatch.setattr(documents, "_read_blob", unavailable)
    response = owner.get(f"/documents/{doc}/download")
    assert response.status_code == 503
    assert private not in response.text and b"synthetic confidential file" not in response.data
    assert private not in str(_query(app, "SELECT details FROM audit_log"))
