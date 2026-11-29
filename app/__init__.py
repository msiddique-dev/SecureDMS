import os
import secrets
import threading
from io import BytesIO
from time import monotonic

import click
from argon2 import PasswordHasher
from argon2.exceptions import HashingError
from flask import Flask, Request, abort, g, render_template, request

from . import audit, auth, db

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

# RFC 9106 "second recommended" Argon2id profile (64 MiB, t=3, p=4)
DEFAULT_ARGON2 = {"time_cost": 3, "memory_cost": 64 * 1024, "parallelism": 4}


class MemoryUploadRequest(Request):
    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        return BytesIO()


def _load_or_create_key(path: str, *, fresh: bool) -> bytes | None:
    if os.path.exists(path):
        try:
            with open(path, "rb") as f:
                key = f.read(33)
        except OSError:
            return None
        return key if len(key) == 32 else None
    if not fresh:
        return None
    os.makedirs(os.path.dirname(path), exist_ok=True)
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.request_class = MemoryUploadRequest
    overrides = overrides or {}
    data_dir = overrides.get("DATA_DIR") or os.environ.get("SDMS_DATA_DIR", os.path.join(BASE_DIR, "data"))
    secrets_dir = overrides.get("SECRETS_DIR") or os.environ.get(
        "SDMS_SECRETS_DIR", os.path.join(BASE_DIR, "instance_secrets"))
    app.config.update(
        DATA_DIR=data_dir,
        DB_PATH=os.path.join(data_dir, "sdms.db"),
        STORAGE_DIR=os.path.join(data_dir, "storage"),
        SECRETS_DIR=secrets_dir,
        AUDIT_KEY_PATH=os.path.join(secrets_dir, "audit_hmac.key"),
        AUDIT_ANCHOR_PATH=os.path.join(secrets_dir, "audit_anchor.json"),
        ARGON2=DEFAULT_ARGON2,
        MAX_CONTENT_LENGTH=20 * 1024 * 1024,
        MAX_FORM_MEMORY_SIZE=128 * 1024,
        MAX_FORM_PARTS=16,
        MAX_CONCURRENT_MULTIPART=2,
        SESSION_IDLE_SECONDS=15 * 60,
        SESSION_MAX_SECONDS=8 * 3600,
        FORM_TOKEN_SECONDS=15 * 60,
        FORM_SIGNING_KEY=secrets.token_bytes(32),
        AUTH_ATTEMPTS_PER_IP=60,
        AUTH_ATTEMPTS_TOTAL=240,
        COOKIE_SECURE=os.environ.get("SDMS_COOKIE_SECURE", "0") == "1",
        ALLOW_REGISTRATION=True,
    )
    app.config.update(overrides)
    upload_slots = threading.BoundedSemaphore(app.config["MAX_CONCURRENT_MULTIPART"])
    auth_limit_lock = threading.Lock()
    auth_attempts = {}
    auth_window = monotonic()
    auth_total = 0

    os.makedirs(app.config["STORAGE_DIR"], exist_ok=True)
    os.makedirs(app.config["SECRETS_DIR"], exist_ok=True)
    with db.operation_lock:
        fresh = not any(os.path.lexists(app.config[k]) for k in ("DB_PATH", "AUDIT_KEY_PATH", "AUDIT_ANCHOR_PATH"))
        if fresh and os.listdir(app.config["STORAGE_DIR"]):
            raise RuntimeError("Existing storage requires its original database and audit files")
        app.config["AUDIT_KEY"] = _load_or_create_key(app.config["AUDIT_KEY_PATH"], fresh=fresh)
        db.init_schema(app.config["DB_PATH"])
        app.teardown_appcontext(db.close_db)
        with app.app_context():
            audit.initialize(fresh=fresh)
    p = app.config["ARGON2"]
    app.config["DUMMY_HASH"] = PasswordHasher(p["time_cost"], p["memory_cost"], p["parallelism"]).hash(
        secrets.token_hex(16))
    @app.before_request
    def _before():
        nonlocal auth_window, auth_total
        if request.mimetype == "multipart/form-data":
            if not upload_slots.acquire(blocking=False):
                abort(503, "Too many uploads are being processed. Try again shortly.")
            g.multipart_slot = True
            request.max_form_memory_size = app.config["MAX_FORM_MEMORY_SIZE"]
            request.max_form_parts = app.config["MAX_FORM_PARTS"]
        auth.load_session()
        if request.method == "POST" and request.endpoint in auth.AUTH_FORMS:
            with auth_limit_lock:
                now = monotonic()
                if now - auth_window >= 60:
                    auth_window, auth_total = now, 0
                    auth_attempts.clear()
                ip = request.remote_addr
                attempts = auth_attempts.get(ip, 0)
                if attempts >= app.config["AUTH_ATTEMPTS_PER_IP"] or auth_total >= app.config["AUTH_ATTEMPTS_TOTAL"]:
                    abort(429, "Too many authentication requests. Try again shortly.")
                auth_attempts[ip] = attempts + 1
                auth_total += 1
        auth.check_csrf()
        auth.prepare_form()

    @app.teardown_request
    def _release_upload_slot(_error):
        if g.pop("multipart_slot", False):
            try:
                request.close()
            finally:
                upload_slots.release()

    @app.errorhandler(audit.AuditUnavailable)
    def _audit_unavailable(_error):
        return render_template("error.html", code=503, title="Audit service unavailable",
                               message="The audit service needs attention. Check the audit trail before retrying."), 503

    @app.errorhandler(HashingError)
    def _hashing_unavailable(_error):
        return render_template("error.html", code=503, title="Authentication unavailable",
                               message="Try again shortly."), 503

    @app.after_request
    def _headers(resp):
        if g.get("form_cookie"):
            resp.set_cookie(auth.FORM_COOKIE, g.form_cookie, httponly=True, samesite="Strict", path="/",
                            secure=app.config["COOKIE_SECURE"], max_age=app.config["FORM_TOKEN_SECONDS"])
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'none'; img-src 'self'; "
            "object-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Pragma"] = "no-cache"
        if app.config["COOKIE_SECURE"]:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        return resp

    @app.context_processor
    def _ctx():
        return {"current_user": g.get("user"), "csrf_token": g.get("csrf"), "get_flashes": auth.pop_flashes}

    from .routes import bp
    app.register_blueprint(bp)

    # ------------------------------------------------------------- CLI
    @app.cli.command("create-admin")
    @click.argument("username")
    @click.password_option()
    def create_admin(username, password):
        """Create an administrator account."""
        @audit.mutation
        def create():
            uid = auth.create_user(username, password, role="admin")
            audit.log("ADMIN_CREATED", target=f"user:{uid}", actor={"id": None, "username": "cli"})

        try:
            create()
        except audit.AuditUnavailable as exc:
            raise click.ClickException("Administrator creation could not be confirmed. Check the audit trail.") from exc
        click.echo(f"Admin '{username}' created.")

    @app.cli.command("verify-audit")
    def verify_audit():
        """Verify the audit log hash chain."""
        r = audit.verify_chain()
        click.echo(f"Checked {r['checked']} records: {'OK' if r['ok'] else 'TAMPERING DETECTED'}")
        for p_ in r["problems"]:
            click.echo(f"  - {p_}")
        if not r["ok"]:
            raise click.ClickException("Audit verification failed")

    @app.cli.command("upgrade-audit-anchor")
    def upgrade_audit_anchor():
        """Verify the existing legacy trail and authenticate its unchanged head."""
        try:
            audit.upgrade_anchor()
        except (audit.AuditUnavailable, OSError) as exc:
            raise click.ClickException("Could not verify or authenticate the existing audit anchor") from exc
        click.echo("Audit anchor authenticated. Existing audit records were preserved.")

    return app
