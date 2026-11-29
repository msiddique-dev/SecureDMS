"""
Identity, authentication and server-side sessions.

* Passwords: Argon2id (argon2-cffi PasswordHasher, RFC 9106 parameters)
* Sessions:  random 256-bit token in an HttpOnly + SameSite=Strict cookie.
             Session state (including the user's *unlocked* private keys) lives
             only in server memory and is discarded on logout / timeout.
* Lockout:   5 failed logins -> account locked for 15 minutes.
* CSRF:      per-session synchronizer token required on every POST.
"""
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
import uuid
from contextlib import contextmanager
from functools import partial, wraps
from time import monotonic

from argon2 import PasswordHasher
from argon2.exceptions import HashingError, InvalidHashError, VerificationError, VerifyMismatchError
from flask import abort, current_app, g, redirect, request, url_for
from itsdangerous import BadData, URLSafeTimedSerializer

from . import audit, crypto
from .db import after_transaction, commit, get_db

SESSION_COOKIE = "sdms_session"
FORM_COOKIE = "sdms_form"
ANONYMOUS_FORMS = {"main.login", "main.register"}
AUTH_FORMS = ANONYMOUS_FORMS | {"main.change_password"}
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{43}")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MAX_FAILED = 5
LOCK_SECONDS = 15 * 60

_sessions: dict[str, dict] = {}
_sessions_lock = threading.Lock()


def _ph() -> PasswordHasher:
    p = current_app.config["ARGON2"]
    return PasswordHasher(time_cost=p["time_cost"], memory_cost=p["memory_cost"], parallelism=p["parallelism"])


def validate_password(pw: str) -> str | None:
    if len(pw) < 10:
        return "Password must be at least 10 characters."
    if len(pw) > 128:
        return "Password too long."
    if not (re.search(r"[A-Za-z]", pw) and re.search(r"\d", pw)):
        return "Password must contain letters and digits."
    return None


# ------------------------------------------------------------------ users
def create_user(username: str, password: str, role: str = "user") -> str:
    if not USERNAME_RE.fullmatch(username):
        raise ValueError("Username must be 3-32 chars: letters, digits, _ . -")
    err = validate_password(password)
    if err:
        raise ValueError(err)
    if role not in ("user", "admin"):
        raise ValueError("invalid role")
    db = get_db()
    if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        raise ValueError("Username is not available.")

    user_id = str(uuid.uuid4())
    salt = os.urandom(16)
    pkey = crypto.derive_password_key(password, salt, current_app.config["ARGON2"])
    keys = crypto.generate_user_keys()
    db.execute(
        "INSERT INTO users (id, username, pw_hash, role, kdf_salt, enc_pub, sig_pub, priv_blob, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?)",
        (user_id, username, _ph().hash(password), role, salt, keys.enc_public_bytes, keys.sig_public_bytes,
         crypto.seal_user_keys(keys, pkey, user_id), time.time()),
    )
    commit()
    return user_id


def get_user(user_id: str):
    return get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def get_user_by_name(username: str):
    return get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def _verify_password(hasher, verifier, password):
    try:
        return hasher.verify(verifier, password)
    except VerifyMismatchError:
        return False
    except (InvalidHashError, VerificationError, TypeError):
        return None


def _unlock(user, password):
    key = crypto.derive_password_key(password, user["kdf_salt"], current_app.config["ARGON2"])
    return crypto.open_user_keys(user["priv_blob"], key, user["id"])


def authenticate(username: str, password: str):
    """Returns (user_row, UserKeys) on success, or (None, reason)."""
    db = get_db()
    user = get_user_by_name(username) if USERNAME_RE.fullmatch(username) else None
    now = time.time()
    if len(password) > 128:
        return None, "invalid_credentials"
    reason = None
    if user is None:
        reason = "unknown_user"
    elif user["disabled"]:
        reason = "account_disabled"
    elif user["locked_until"] > now:
        reason = "account_locked"
    hasher = _ph()
    verified = _verify_password(hasher, current_app.config["DUMMY_HASH"] if reason else user["pw_hash"], password)
    if reason:
        return None, reason
    if verified is None:
        return None, "credential_store_error"
    if not verified:
        # The audited login transaction serializes this read and update.
        failed = user["failed_logins"] + 1
        locked_until = now + LOCK_SECONDS if failed >= MAX_FAILED else 0
        db.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                   (0 if locked_until else failed, locked_until, user["id"]))
        commit()
        if locked_until:
            audit.log("ACCOUNT_LOCKED", "ALERT", target=f"user:{user['id']}",
                      details="failure_threshold_reached",
                      actor={"id": user["id"], "username": user["username"]})
        return None, "invalid_credentials"

    try:
        keys = _unlock(user, password)
    except (crypto.InvalidTag, HashingError, TypeError, ValueError):
        return None, "credential_store_error"
    db.execute("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (user["id"],))
    if hasher.check_needs_rehash(user["pw_hash"]):
        db.execute("UPDATE users SET pw_hash = ? WHERE id = ?", (hasher.hash(password), user["id"]))
    commit()
    return user, keys


def change_password(user_id: str, old: str, new: str) -> str | None:
    db = get_db()
    user = get_user(user_id)
    if len(old) > 128 or not _verify_password(_ph(), user["pw_hash"], old):
        return "Current password is incorrect."
    err = validate_password(new)
    if err:
        return err
    cfg = current_app.config["ARGON2"]
    try:
        keys = _unlock(user, old)
    except (crypto.InvalidTag, HashingError, TypeError, ValueError):
        return "Account credentials could not be opened."
    salt = os.urandom(16)
    blob = crypto.seal_user_keys(keys, crypto.derive_password_key(new, salt, cfg), user_id)
    db.execute("UPDATE users SET pw_hash = ?, kdf_salt = ?, priv_blob = ? WHERE id = ?",
               (_ph().hash(new), salt, blob, user_id))
    commit()
    return None


# --------------------------------------------------------------- sessions
def start_session(user, keys) -> str:
    token = secrets.token_urlsafe(32)
    now = monotonic()
    with _sessions_lock:
        _sessions[token] = {
            "user_id": user["id"],
            "store": current_app.config["DB_PATH"],
            "keys": keys,
            "csrf": secrets.token_urlsafe(32),
            "created": now,
            "last_seen": now,
            "idle_limit": current_app.config["SESSION_IDLE_SECONDS"],
            "deadline": now + current_app.config["SESSION_MAX_SECONDS"],
        }
    return token


def end_session(token: str | None):
    if token:
        with _sessions_lock:
            _sessions.pop(token, None)


def end_all_sessions_for(user_id: str, except_token: str | None = None):
    store = current_app.config["DB_PATH"]
    with _sessions_lock:
        for t in [t for t, s in _sessions.items()
                  if s["store"] == store and s["user_id"] == user_id and t != except_token]:
            del _sessions[t]


def _expired(session, now):
    return now >= session["deadline"] or now - session["last_seen"] >= session["idle_limit"]


def sweep_sessions():
    now = monotonic()
    with _sessions_lock:
        for token in [token for token, session in _sessions.items() if _expired(session, now)]:
            del _sessions[token]


@contextmanager
def session_cleanup_worker(interval=30):
    stop = threading.Event()

    def sweep_periodically():
        while not stop.wait(interval):
            sweep_sessions()

    worker = threading.Thread(target=sweep_periodically, name="sdms-session-cleanup", daemon=True)
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join()


def load_session():
    """Called before every request; populates g.user / g.keys / g.csrf."""
    g.user = None
    g.keys = None
    g.csrf = None
    g.session_token = None
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return
    now = monotonic()
    with _sessions_lock:
        s = _sessions.get(token)
        if s is None or s["store"] != current_app.config["DB_PATH"]:
            return
        if _expired(s, now):
            del _sessions[token]
            return
        s["last_seen"] = now
    user = get_user(s["user_id"])
    if user is None or user["disabled"]:
        end_session(token)
        return
    g.user = dict(user)
    g.keys = s["keys"]
    g.csrf = s["csrf"]
    g.session_token = token


def flash(message: str, kind: str = "info"):
    """Server-side flash messages (no client-side session cookie needed)."""
    after_transaction(committed=partial(_add_flash, g.get("session_token"), message, kind))


def _add_flash(token, message, kind):
    with _sessions_lock:
        s = _sessions.get(token or "")
        if s is not None:
            s.setdefault("flash", []).append((kind, message))


def pop_flashes():
    with _sessions_lock:
        s = _sessions.get(g.get("session_token") or "")
        return s.pop("flash", []) if s else []


def _form_signer():
    return URLSafeTimedSerializer(current_app.config["FORM_SIGNING_KEY"], salt="sdms-anonymous-form-v1",
                                  signer_kwargs={"digest_method": hashlib.sha256})


def _anonymous_token():
    cookie = request.cookies.get(FORM_COOKIE, "")
    if not cookie or len(cookie) > 256:
        return None
    try:
        token = _form_signer().loads(cookie, max_age=current_app.config["FORM_TOKEN_SECONDS"])
    except BadData:
        return None
    return token if isinstance(token, str) and TOKEN_RE.fullmatch(token) else None


def prepare_form():
    if request.endpoint in ANONYMOUS_FORMS and g.user is None and request.method == "GET":
        g.csrf = _anonymous_token()
        if g.csrf is None:
            g.csrf = secrets.token_urlsafe(32)
            g.form_cookie = _form_signer().dumps(g.csrf)


def check_csrf():
    if request.method != "POST" or (g.user is None and request.endpoint not in ANONYMOUS_FORMS):
        return
    expected = g.csrf if g.user is not None else _anonymous_token()
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
    if not expected or not TOKEN_RE.fullmatch(sent) or not hmac.compare_digest(sent, expected):
        audit.log("CSRF_REJECTED", "DENIED", target=request.endpoint, details="invalid_csrf")
        abort(400, "Invalid or missing CSRF token.")
    g.csrf = expected


def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        # Recheck after an audited or serialized route acquires its operation lock.
        load_session()
        if g.user is None:
            return redirect(url_for("main.login", next=request.path))
        return view(*a, **kw)
    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*a, **kw):
        if g.user["role"] != "admin":
            audit.log("ADMIN_ACCESS", "DENIED", target=request.endpoint, details="admin_role_required")
            abort(403)
        return view(*a, **kw)
    return wrapper
