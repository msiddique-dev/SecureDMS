import datetime as dt
import re
import time
import unicodedata
import uuid
from functools import partial
from urllib.parse import quote, unquote

from flask import (Blueprint, Response, abort, current_app, g, make_response, redirect, render_template,
                   request, url_for)

from . import audit, auth, documents
from .access import authorize
from .db import after_transaction, get_db

bp = Blueprint("main", __name__)


def _valid_uuid(value: str) -> bool:
    if not isinstance(value, str) or len(value) != 36:
        return False
    try:
        return str(uuid.UUID(value)) == value
    except (ValueError, TypeError):
        return False


def _doc_or_404(doc_id: str):
    if not _valid_uuid(doc_id):
        audit.log("DOC_LOOKUP", "DENIED", target=request.endpoint, details="invalid_document_id")
        abort(404)
    doc = documents.get_document(doc_id)
    if doc is None:
        audit.log("DOC_LOOKUP", "DENIED", target=f"doc:{doc_id}", details="document does not exist")
        abort(404)
    return doc


def _safe_filename(name: str) -> str:
    name = unicodedata.normalize("NFKC", name or "").replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f\"<>:|?*]", "_", name).strip(" .")
    return name[:200] or "document"


def _safe_next(target: str | None) -> str:
    decoded = unquote(target or "")
    if target and target.startswith("/") and not decoded.startswith("//") and not re.search(r"[\\\x00-\x1f\x7f]", decoded):
        return target
    return url_for("main.dashboard")


@bp.app_template_filter("ts")
def _fmt_ts(value):
    if not value:
        return "-"
    return dt.datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M:%S")


@bp.app_template_filter("size")
def _fmt_size(n):
    n = n or 0
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


# ---------------------------------------------------------------- auth
@bp.route("/")
def index():
    return redirect(url_for("main.dashboard" if g.user else "main.login"))


@bp.route("/register", methods=["GET", "POST"])
@audit.mutation
def register():
    if not current_app.config["ALLOW_REGISTRATION"]:
        abort(404)
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if password != request.form.get("confirm", ""):
            error = "Passwords do not match."
        else:
            try:
                # Role is fixed server-side: a client-supplied 'role' field is ignored.
                uid = auth.create_user(username, password, role="user")
                audit.log("USER_REGISTERED", target=f"user:{uid}", actor={"id": uid, "username": username})
                return redirect(url_for("main.login", registered=1))
            except ValueError as e:
                error = str(e)
        audit.log("USER_REGISTERED", "FAILURE", details="registration_rejected")
    return render_template("register.html", error=error)


@bp.route("/login", methods=["GET", "POST"])
@audit.mutation
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user, keys = auth.authenticate(username, password)
        if user is None:
            reason = keys
            audit.log("LOGIN", "FAILURE", details=reason)
            error = "Invalid username or password."
        else:
            token = auth.start_session(user, keys)
            after_transaction(rolled_back=partial(auth.end_session, token))
            after_transaction(committed=partial(auth.end_session, g.session_token))
            audit.log("LOGIN", actor=dict(user))
            resp = make_response(redirect(_safe_next(request.args.get("next"))))
            resp.set_cookie(auth.SESSION_COOKIE, token, httponly=True, samesite="Strict",
                            secure=current_app.config["COOKIE_SECURE"], path="/")
            resp.delete_cookie(auth.FORM_COOKIE, path="/", secure=current_app.config["COOKIE_SECURE"])
            return resp
    return render_template("login.html", error=error, registered=request.args.get("registered"))


@bp.route("/logout", methods=["POST"])
@audit.mutation
@auth.login_required
def logout():
    audit.log("LOGOUT")
    after_transaction(committed=partial(auth.end_session, g.session_token))
    resp = make_response(redirect(url_for("main.login")))
    resp.delete_cookie(auth.SESSION_COOKIE, path="/")
    return resp


@bp.route("/account/password", methods=["GET", "POST"])
@audit.mutation
@auth.login_required
def change_password():
    error = None
    if request.method == "POST":
        if request.form.get("new", "") != request.form.get("confirm", ""):
            error = "New passwords do not match."
        else:
            error = auth.change_password(g.user["id"], request.form.get("old", ""), request.form.get("new", ""))
        if error:
            audit.log("PASSWORD_CHANGE", "FAILURE", details="password_change_rejected")
        else:
            after_transaction(committed=partial(auth.end_all_sessions_for, g.user["id"], except_token=g.session_token))
            audit.log("PASSWORD_CHANGE", details="private keys re-encrypted; other sessions terminated")
            auth.flash("Password changed. Other sessions were signed out.", "ok")
            return redirect(url_for("main.dashboard"))
    return render_template("password.html", error=error)


# ---------------------------------------------------------------- documents
@bp.route("/dashboard")
@documents.serialized
@auth.login_required
def dashboard():
    docs = documents.list_for_user(g.user, g.keys)
    return render_template("dashboard.html", owned=[d for d in docs if d["role"] == "owner"],
                           shared=[d for d in docs if d["role"] != "owner"])


@bp.route("/upload", methods=["POST"])
@audit.mutation
@auth.login_required
def upload():
    f = request.files.get("file")
    if not f or not f.filename:
        audit.log("DOC_UPLOAD", "FAILURE", details="file_missing")
        auth.flash("Choose a file to upload.", "error")
        return redirect(url_for("main.dashboard"))
    data = f.read()
    if not data:
        audit.log("DOC_UPLOAD", "FAILURE", details="empty_file")
        auth.flash("Empty files are not accepted.", "error")
        return redirect(url_for("main.dashboard"))
    name = _safe_filename(f.filename)
    doc_id = documents.upload(g.user, g.keys, name, f.mimetype or "application/octet-stream", data)
    audit.log("DOC_UPLOAD", target=f"doc:{doc_id}", details=f"{len(data)} bytes")
    auth.flash(f"Uploaded and encrypted '{name}'.", "ok")
    return redirect(url_for("main.document", doc_id=doc_id))


@bp.route("/documents/<doc_id>")
@documents.serialized
@auth.login_required
def document(doc_id):
    doc = _doc_or_404(doc_id)
    perm = authorize(g.user, doc_id, "read")
    try:
        meta = documents.read_meta(doc, perm, g.keys)
    except documents.IntegrityFailure:
        audit.log("INTEGRITY_FAILURE", "ALERT", target=f"doc:{doc_id}", details="metadata_integrity_failure")
        meta = {"name": "[integrity error]", "mime": "?", "sha256": "?"}
    access = documents.list_access(doc_id) if perm["role"] == "owner" else None
    audit.log("DOC_VIEW", target=f"doc:{doc_id}")
    return render_template("document.html", doc=doc, perm=perm, meta=meta, access=access)


@bp.route("/documents/<doc_id>/download")
@documents.serialized
@auth.login_required
def download(doc_id):
    doc = _doc_or_404(doc_id)
    perm = authorize(g.user, doc_id, "read")
    try:
        meta, data = documents.decrypt(doc, perm, g.keys)
    except documents.IntegrityFailure as e:
        audit.log("DOC_DOWNLOAD", "ALERT", target=f"doc:{doc_id}", details="document_integrity_failure")
        return render_template("error.html", code=409, title="Integrity check failed",
                               message="This document failed integrity verification and was NOT released. "
                                       "The incident has been logged. Details: " + str(e)), 409
    audit.log("DOC_DOWNLOAD", target=f"doc:{doc_id}", details=f"version {doc['version']}")
    fname = _safe_filename(meta["name"])
    ascii_name = fname.encode("ascii", "replace").decode().replace("?", "_")
    resp = Response(data, mimetype="application/octet-stream")
    resp.headers["Content-Disposition"] = f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(fname)}"
    return resp


@bp.route("/documents/<doc_id>/verify")
@documents.serialized
@auth.login_required
def verify(doc_id):
    doc = _doc_or_404(doc_id)
    perm = authorize(g.user, doc_id, "read")
    report = documents.verify_document(doc, perm, g.keys)
    audit.log("DOC_VERIFY", "SUCCESS" if report["ok"] else "ALERT", target=f"doc:{doc_id}",
              details="intact" if report["ok"] else "document_integrity_failure")
    return render_template("verify.html", doc=doc, report=report), (200 if report["ok"] else 409)


@bp.route("/documents/<doc_id>/update", methods=["POST"])
@audit.mutation
@auth.login_required
def update(doc_id):
    doc = _doc_or_404(doc_id)
    perm = authorize(g.user, doc_id, "update")
    if doc["rekey_required"] and perm["role"] != "owner":
        audit.log("DOC_UPDATE", "DENIED", target=f"doc:{doc_id}", details="only the owner can replace paused content")
        abort(403)
    f = request.files.get("file")
    data = f.read() if f else b""
    if not data:
        audit.log("DOC_UPDATE", "FAILURE", target=f"doc:{doc_id}", details="file_missing_or_empty")
        auth.flash("Choose a non-empty file.", "error")
        return redirect(url_for("main.document", doc_id=doc_id))
    documents.update_content(doc, g.user, g.keys, _safe_filename(f.filename),
                             f.mimetype or "application/octet-stream", data)
    audit.log("DOC_UPDATE", target=f"doc:{doc_id}", details=f"new version {doc['version'] + 1}, {len(data)} bytes")
    auth.flash("New version encrypted and saved.", "ok")
    return redirect(url_for("main.document", doc_id=doc_id))


@bp.route("/documents/<doc_id>/share", methods=["POST"])
@audit.mutation
@auth.login_required
def share(doc_id):
    doc = _doc_or_404(doc_id)
    perm = authorize(g.user, doc_id, "share")
    target = auth.get_user_by_name(request.form.get("username", "").strip())
    role = request.form.get("role", "viewer")
    hours = request.form.get("expires_hours", "").strip()
    expires_at = None
    if hours:
        if not re.fullmatch(r"[0-9]{1,4}", hours) or not 1 <= int(hours) <= 24 * 90:
            audit.log("DOC_SHARE", "FAILURE", target=f"doc:{doc_id}", details="invalid_expiry")
            auth.flash("Expiry must be between 1 and 2160 hours.", "error")
            return redirect(url_for("main.document", doc_id=doc_id))
        expires_at = time.time() + int(hours) * 3600
    if target is None or target["disabled"]:
        audit.log("DOC_SHARE", "FAILURE", target=f"doc:{doc_id}", details="recipient not found")
        auth.flash("No such user.", "error")
        return redirect(url_for("main.document", doc_id=doc_id))
    try:
        documents.share(doc, perm, g.keys, g.user, target, role, expires_at)
    except documents.IntegrityFailure as exc:
        audit.log("DOC_SHARE", "DENIED", target=f"doc:{doc_id}", details="sharing_integrity_failure")
        abort(409, str(exc))
    except ValueError as e:
        audit.log("DOC_SHARE", "FAILURE", target=f"doc:{doc_id}", details="invalid_grant")
        auth.flash(str(e), "error")
        return redirect(url_for("main.document", doc_id=doc_id))
    audit.log("DOC_SHARE", target=f"doc:{doc_id}",
              details=f"granted {role} to user:{target['id']}" + (f" for {int(hours)}h" if hours else ""))
    auth.flash(f"Shared with {target['username']} as {role}.", "ok")
    return redirect(url_for("main.document", doc_id=doc_id))


@bp.route("/documents/<doc_id>/revoke", methods=["POST"])
@audit.mutation
@auth.login_required
def revoke(doc_id):
    doc = _doc_or_404(doc_id)
    perm = authorize(g.user, doc_id, "revoke")
    target_id = request.form.get("user_id", "")
    if not _valid_uuid(target_id):
        audit.log("DOC_REVOKE", "DENIED", target=f"doc:{doc_id}", details="invalid_recipient_id")
        abort(400, "Invalid recipient identifier.")
    row = get_db().execute("SELECT u.username FROM permissions p JOIN users u ON u.id=p.user_id"
                           " WHERE p.doc_id=? AND p.user_id=?", (doc_id, target_id)).fetchone()
    if row is None or target_id == g.user["id"]:
        audit.log("DOC_REVOKE", "FAILURE", target=f"doc:{doc_id}", details="no_revocable_grant")
        auth.flash("That user has no revocable access.", "error")
        return redirect(url_for("main.document", doc_id=doc_id))
    rekeyed = documents.revoke(doc, perm, g.keys, g.user, target_id)
    if not rekeyed:
        audit.log("DOC_REVOKE", "ALERT", target=f"doc:{doc_id}",
                  details=f"revoked user:{target_id}; access paused pending owner replacement")
        auth.flash(f"Access revoked for {row['username']}. Upload a replacement version to restore access for "
                   "the remaining recipients.", "error")
        return redirect(url_for("main.document", doc_id=doc_id))
    audit.log("DOC_REVOKE", target=f"doc:{doc_id}",
              details=f"revoked user:{target_id}; document re-keyed to version {doc['version'] + 1}")
    auth.flash(f"Access revoked for {row['username']}. Document re-encrypted with a new key.", "ok")
    return redirect(url_for("main.document", doc_id=doc_id))


@bp.route("/documents/<doc_id>/delete", methods=["POST"])
@audit.mutation
@auth.login_required
def delete(doc_id):
    doc = _doc_or_404(doc_id)
    authorize(g.user, doc_id, "delete")
    documents.delete(doc)
    audit.log("DOC_DELETE", target=f"doc:{doc_id}")
    auth.flash("Document deleted.", "ok")
    return redirect(url_for("main.dashboard"))


# ---------------------------------------------------------------- admin
@bp.route("/admin")
@auth.admin_required
def admin():
    db = get_db()
    users = db.execute(
        "SELECT u.id, u.username, u.role, u.disabled, u.locked_until, u.failed_logins, u.created_at,"
        " (SELECT COUNT(*) FROM documents d WHERE d.owner_id=u.id AND d.deleted=0) AS docs"
        " FROM users u ORDER BY u.created_at").fetchall()
    # Admins see document *metadata only*: no names (encrypted), no contents (no DEK).
    docs = db.execute(
        "SELECT d.id, o.username AS owner, d.version, d.size, d.updated_at,"
        " (SELECT COUNT(*) FROM permissions p WHERE p.doc_id=d.id) AS grantees"
        " FROM documents d JOIN users o ON o.id=d.owner_id WHERE d.deleted=0 ORDER BY d.updated_at DESC").fetchall()
    audit.log("ADMIN_VIEW", target="admin:overview")
    return render_template("admin.html", users=users, docs=docs, now=time.time())


@bp.route("/admin/users/<user_id>/<action>", methods=["POST"])
@audit.mutation
@auth.admin_required
def admin_user_action(user_id, action):
    if not _valid_uuid(user_id) or action not in ("disable", "enable", "unlock"):
        audit.log("ADMIN_USER_ACTION", "DENIED", target=request.endpoint, details="invalid_admin_action")
        abort(404)
    db = get_db()
    user = auth.get_user(user_id)
    if user is None:
        abort(404)
    if user_id == g.user["id"] and action == "disable":
        auth.flash("You cannot disable your own account.", "error")
        return redirect(url_for("main.admin"))
    if action == "disable":
        db.execute("UPDATE users SET disabled=1 WHERE id=?", (user_id,))
        after_transaction(committed=partial(auth.end_all_sessions_for, user_id))
    elif action == "enable":
        db.execute("UPDATE users SET disabled=0 WHERE id=?", (user_id,))
    else:
        db.execute("UPDATE users SET locked_until=0, failed_logins=0 WHERE id=?", (user_id,))
    audit.log(f"ADMIN_USER_{action.upper()}", target=f"user:{user_id}")
    auth.flash(f"{action.capitalize()}d {user['username']}.", "ok")
    return redirect(url_for("main.admin"))


@bp.route("/admin/audit")
@auth.admin_required
def admin_audit():
    q = "SELECT * FROM audit_log WHERE 1=1"
    args = []
    filters_used = []
    for field in ("actor_name", "action", "outcome"):
        v = request.args.get(field, "").strip()
        if v:
            q += f" AND {field} = ?"  # field name is from a fixed whitelist above
            args.append(v)
            filters_used.append(field)
    target = request.args.get("target", "").strip()
    if target:
        q += " AND target LIKE ?"
        args.append(f"%{target}%")
        filters_used.append("target")
    q += " ORDER BY seq DESC LIMIT 500"
    rows = get_db().execute(q, args).fetchall()
    summary = get_db().execute(
        "SELECT actor_name, COUNT(*) AS n FROM audit_log WHERE outcome IN ('DENIED','ALERT','FAILURE')"
        " AND ts > ? GROUP BY actor_name ORDER BY n DESC LIMIT 10", (time.time() - 86400,)).fetchall()
    audit.log("AUDIT_VIEW", target="audit_log", details="filters=" + ",".join(filters_used))
    return render_template("audit.html", rows=rows, summary=summary, filters=request.args)


@bp.route("/admin/audit/verify")
@documents.serialized
@auth.admin_required
def admin_audit_verify():
    result = audit.verify_chain()
    if result["ok"] and not current_app.config.get("AUDIT_BLOCKED"):
        audit.log("AUDIT_VERIFY", target="audit_log", details="chain intact")
    return render_template("audit_verify.html", result=result), (200 if result["ok"] else 409)


# ---------------------------------------------------------------- errors
@bp.app_errorhandler(400)
@bp.app_errorhandler(403)
@bp.app_errorhandler(404)
@bp.app_errorhandler(409)
@bp.app_errorhandler(413)
@bp.app_errorhandler(429)
@bp.app_errorhandler(503)
def _err(e):
    titles = {400: "Bad request", 403: "Forbidden", 404: "Not found", 409: "Conflict", 413: "File too large",
              429: "Too many requests", 503: "Service unavailable"}
    msgs = {403: "You do not have permission to perform this action.",
            404: "The requested resource does not exist or you do not have access to it.",
            413: "Uploads are limited to 20 MB."}
    return render_template("error.html", code=e.code, title=titles.get(e.code, "Error"),
                           message=msgs.get(e.code, getattr(e, "description", ""))), e.code


@bp.app_errorhandler(documents.DocumentChanged)
def _document_changed(_error):
    return render_template("error.html", code=409, title="Document changed",
                           message="Reload the document before retrying the operation."), 409


@bp.app_errorhandler(documents.StorageUnavailable)
def _storage_unavailable(_error):
    return render_template("error.html", code=503, title="Document storage unavailable",
                           message="Try the document operation again shortly."), 503


@bp.app_errorhandler(documents.IntegrityFailure)
def _stored_document_invalid(_error):
    return render_template("error.html", code=409, title="Document integrity check failed",
                           message="The operation could not be completed safely."), 409
