"""P0 regression checks, using isolated synthetic accounts and storage."""
import io
import json
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from app import MemoryUploadRequest, audit, auth, create_app, documents
from tests.harness import FAST_ARGON2, User, post_form

CONTENTS = b"test document contents" * 40
REPLACEMENT = b"synthetic replacement contents"


def _settings(path, **overrides):
    return {"DATA_DIR": path / "data", "SECRETS_DIR": path / "secrets", "ARGON2": FAST_ARGON2,
            **overrides}


@pytest.fixture
def setup(tmp_path, request):
    app = create_app(_settings(tmp_path, **getattr(request, "param", {})))
    owner = User(app, "owner", "test-only-owner-123").login()
    editor = User(app, "editor", "test-only-editor-123").login()
    recipient = User(app, "recipient", "test-only-recipient-123").login()
    return app, owner, editor, recipient


def _rows(app, sql, params=()):
    with closing(sqlite3.connect(app.config["DB_PATH"])) as conn:
        return conn.execute(sql, params).fetchall()


def _blob(app, doc_id):
    [(blob_id,)] = _rows(app, "SELECT blob_id FROM documents WHERE id=?", (doc_id,))
    return Path(app.config["STORAGE_DIR"]) / (blob_id + ".bin")


def _update(user, doc, data=REPLACEMENT):
    return user.post(f"/documents/{doc}/update", {"file": (io.BytesIO(data), "replacement.txt")})


def _verify(app):
    with app.app_context():
        return audit.verify_chain()


def test_multipart_file_parts_remain_memory_backed_for_upload_update_and_csrf_failure(setup, monkeypatch):
    app, owner, *_ = setup
    original = MemoryUploadRequest._get_file_stream
    streams = []

    def track(self, *args, **kwargs):
        stream = original(self, *args, **kwargs)
        assert isinstance(stream, io.BytesIO)
        streams.append(stream)
        return stream

    monkeypatch.setattr(MemoryUploadRequest, "_get_file_stream", track)
    payload = b"x" * (600 * 1024)
    doc = owner.upload(payload)
    assert owner.get(f"/documents/{doc}/download").data == payload
    assert _update(owner, doc, payload + b"!").status_code == 302
    rejected = owner.client.post("/upload", data={"file": (io.BytesIO(payload), "rejected.txt")})
    assert rejected.status_code == 400
    assert len(streams) == 3 and all(stream.closed for stream in streams)
    assert _rows(app, "SELECT version FROM documents") == [(2,)]
    assert len(list(Path(app.config["STORAGE_DIR"]).glob("*.bin"))) == 1


@pytest.mark.parametrize("limit", ["body", "field", "parts"])
def test_multipart_limits_reject_before_persistence(setup, limit):
    app, owner, *_ = setup
    fields = {"file": (io.BytesIO(b"test"), "limited.txt")}
    if limit == "body":
        app.config["MAX_CONTENT_LENGTH"] = 1024
        fields["file"] = (io.BytesIO(b"x" * 2048), "limited.txt")
    elif limit == "field":
        fields["extra"] = "x" * (app.config["MAX_FORM_MEMORY_SIZE"] + 1)
    else:
        fields.update({f"field{i}": "x" for i in range(app.config["MAX_FORM_PARTS"])})
    response = owner.post("/upload", fields, content_type="multipart/form-data")
    assert response.status_code == 413
    assert _rows(app, "SELECT id FROM documents") == []
    assert _rows(app, "SELECT doc_id FROM permissions") == []
    assert list(Path(app.config["STORAGE_DIR"]).iterdir()) == []


@pytest.mark.parametrize("setup", [{"MAX_CONCURRENT_MULTIPART": 1}], indirect=True)
def test_multipart_capacity_rejects_an_overlapping_upload_and_recovers(setup, monkeypatch):
    app, owner, editor, _ = setup
    entered = threading.Event()
    release = threading.Event()
    original = MemoryUploadRequest._get_file_stream

    def pause(self, *args, **kwargs):
        entered.set()
        assert release.wait(5)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(MemoryUploadRequest, "_get_file_stream", pause)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(owner.upload, CONTENTS)
        try:
            assert entered.wait(5)
            response = editor.post("/upload", {"file": (io.BytesIO(b"other"), "limited.txt")})
            assert response.status_code == 503
            assert _rows(app, "SELECT id FROM documents") == []
        finally:
            release.set()
        pending.result(timeout=5)
    editor.upload(CONTENTS)
    assert _rows(app, "SELECT count(*) FROM documents") == [(2,)]


def test_fresh_audit_has_authenticated_genesis(tmp_path):
    app = create_app(_settings(tmp_path))
    anchor = json.loads(Path(app.config["AUDIT_ANCHOR_PATH"]).read_text(encoding="ascii"))
    assert anchor["seq"] == 0
    assert anchor["entry_hash"] == audit.GENESIS
    assert len(anchor["mac"]) == 64
    assert _verify(app) == {"ok": True, "checked": 0, "problems": []}


@pytest.mark.parametrize("invalid", ["missing", "malformed", "authentication"])
def test_unusable_anchor_blocks_mutation_and_is_preserved(setup, invalid):
    app, owner, *_ = setup
    doc = owner.upload(CONTENTS)
    path = Path(app.config["AUDIT_ANCHOR_PATH"])
    if invalid == "missing":
        path.unlink()
        bad_bytes = None
    elif invalid == "malformed":
        bad_bytes = b"[invalid json"
        path.write_bytes(bad_bytes)
    else:
        anchor = json.loads(path.read_text(encoding="ascii"))
        anchor["mac"] = "0" * 64
        bad_bytes = json.dumps(anchor).encode("ascii")
        path.write_bytes(bad_bytes)

    assert owner.post(f"/documents/{doc}/delete").status_code == 503
    assert _rows(app, "SELECT deleted FROM documents WHERE id=?", (doc,)) == [(0,)]
    assert _blob(app, doc).exists()
    assert (path.read_bytes() if path.exists() else None) == bad_bytes
    assert not _verify(app)["ok"]


def test_audit_gate_preserves_current_anchor_when_database_is_restored_to_older_snapshot(setup, tmp_path):
    app, owner, *_ = setup
    doc = owner.upload(CONTENTS)
    previous = tmp_path / "older-audit-snapshot.db"
    with closing(sqlite3.connect(app.config["DB_PATH"])) as current, closing(sqlite3.connect(previous)) as archived:
        current.backup(archived)
    assert owner.get(f"/documents/{doc}").status_code == 200
    path = Path(app.config["AUDIT_ANCHOR_PATH"])
    newest_anchor = path.read_bytes()
    with closing(sqlite3.connect(app.config["DB_PATH"])) as current, closing(sqlite3.connect(previous)) as archived:
        archived.backup(current)

    assert owner.post(f"/documents/{doc}/delete").status_code == 503
    assert path.read_bytes() == newest_anchor
    assert _rows(app, "SELECT deleted FROM documents WHERE id=?", (doc,)) == [(0,)]
    assert any("Head mismatch" in issue for issue in _verify(app)["problems"])


def test_audit_insert_error_rolls_back_document_and_discards_uncommitted_blob(setup, monkeypatch):
    app, owner, editor, _ = setup
    doc = owner.upload(CONTENTS)
    owner.share(doc, editor.username, "editor")
    blob = _blob(app, doc)
    rows_before = _rows(app, "SELECT * FROM documents")
    grants_before = _rows(app, "SELECT * FROM permissions")
    anchor_path = Path(app.config["AUDIT_ANCHOR_PATH"])
    anchor_before = anchor_path.read_bytes()

    def fail_append(*args):
        raise sqlite3.OperationalError("synthetic audit insert failure")

    monkeypatch.setattr(audit, "_append", fail_append)
    assert _update(editor, doc).status_code == 503
    assert _rows(app, "SELECT * FROM documents") == rows_before
    assert _rows(app, "SELECT * FROM permissions") == grants_before
    assert list(blob.parent.glob("*.bin")) == [blob]
    assert anchor_path.read_bytes() == anchor_before
    assert _verify(app)["ok"]


def test_audit_insert_error_rolls_back_cli_admin_creation(tmp_path, monkeypatch):
    app = create_app(_settings(tmp_path))

    def fail_append(*args):
        raise sqlite3.OperationalError("synthetic audit insert failure")

    monkeypatch.setattr(audit, "_append", fail_append)
    response = app.test_cli_runner().invoke(args=["create-admin", "test-admin", "--password", "test-only-admin-123"])
    assert response.exit_code != 0 and "could not be confirmed" in response.output
    assert _rows(app, "SELECT id FROM users") == []
    assert _rows(app, "SELECT seq FROM audit_log") == []


def test_existing_installation_does_not_regenerate_a_missing_audit_key(setup, tmp_path):
    app, owner, *_ = setup
    owner.upload(CONTENTS)
    key = Path(app.config["AUDIT_KEY_PATH"])
    anchor = Path(app.config["AUDIT_ANCHOR_PATH"])
    original_anchor = anchor.read_bytes()
    key.unlink()

    reopened = create_app(_settings(tmp_path))
    assert not key.exists() and anchor.read_bytes() == original_anchor
    assert not _verify(reopened)["ok"]
    response = post_form(reopened.test_client(), "/login", {"username": owner.username, "password": owner.password})
    assert response.status_code == 503


def test_anchor_write_error_preserves_committed_event_and_blocks_followup_mutations(setup, monkeypatch):
    app, owner, *_ = setup
    doc = owner.upload(CONTENTS)
    old_blob = _blob(app, doc)
    path = Path(app.config["AUDIT_ANCHOR_PATH"])
    previous_anchor = path.read_bytes()

    def fail_write(*args):
        raise OSError("synthetic anchor write failure")

    monkeypatch.setattr(audit, "_write_anchor", fail_write)
    assert _update(owner, doc).status_code == 503
    assert _rows(app, "SELECT version FROM documents WHERE id=?", (doc,)) == [(2,)]
    assert _rows(app, "SELECT action FROM audit_log ORDER BY seq DESC LIMIT 1") == [("DOC_UPDATE",)]
    assert _blob(app, doc).is_file() and not old_blob.exists()
    assert path.read_bytes() == previous_anchor
    assert owner.post(f"/documents/{doc}/delete").status_code == 503
    assert _rows(app, "SELECT deleted FROM documents WHERE id=?", (doc,)) == [(0,)]
    assert any("Head mismatch" in issue for issue in _verify(app)["problems"])


def test_audit_verification_waits_for_in_progress_anchor_write(setup, monkeypatch):
    app, owner, *_ = setup
    doc = owner.upload(CONTENTS)
    entered = threading.Event()
    release = threading.Event()
    verifier_started = threading.Event()
    original = audit._write_anchor

    def pause(*args):
        entered.set()
        assert release.wait(5)
        original(*args)

    def verify():
        verifier_started.set()
        return _verify(app)

    monkeypatch.setattr(audit, "_write_anchor", pause)
    with ThreadPoolExecutor(max_workers=2) as pool:
        update = pool.submit(_update, owner, doc)
        try:
            assert entered.wait(5)
            review = pool.submit(verify)
            assert verifier_started.wait(5)
            assert not review.done()
        finally:
            release.set()
        assert update.result(timeout=5).status_code == 302
        assert review.result(timeout=5)["ok"]


def test_legacy_schema_and_anchor_upgrade_preserves_accounts_documents_keys_grants_and_history(setup, tmp_path):
    app, owner, _, recipient = setup
    doc = owner.upload(CONTENTS)
    owner.share(doc, recipient.username)
    path = Path(app.config["AUDIT_ANCHOR_PATH"])
    anchor = json.loads(path.read_text(encoding="ascii"))
    del anchor["mac"]
    path.write_text(json.dumps(anchor), encoding="ascii")
    with closing(sqlite3.connect(app.config["DB_PATH"])) as conn, conn:
        conn.execute("ALTER TABLE documents DROP COLUMN rekey_required")
    snapshot = {table: _rows(app, f"SELECT * FROM {table}")
                for table in ("users", "documents", "permissions", "audit_log")}
    blob_before = _blob(app, doc).read_bytes()
    key_before = Path(app.config["AUDIT_KEY_PATH"]).read_bytes()

    upgraded = create_app(_settings(tmp_path))
    assert not _verify(upgraded)["ok"]
    unauthenticated = upgraded.test_client()
    assert post_form(unauthenticated, "/login", {"username": owner.username, "password": owner.password}).status_code == 503
    result = upgraded.test_cli_runner().invoke(args=["upgrade-audit-anchor"])
    assert result.exit_code == 0
    assert _verify(upgraded)["ok"]
    for table in ("users", "permissions", "audit_log"):
        assert _rows(upgraded, f"SELECT * FROM {table}") == snapshot[table]
    assert _rows(upgraded, "SELECT * FROM documents") == [(*snapshot["documents"][0], 0)]
    assert _blob(upgraded, doc).read_bytes() == blob_before
    assert Path(upgraded.config["AUDIT_KEY_PATH"]).read_bytes() == key_before
    authenticated = upgraded.test_client()
    assert post_form(authenticated, "/login", {"username": recipient.username, "password": recipient.password}).status_code == 302
    assert authenticated.get(f"/documents/{doc}/download").data == CONTENTS


def test_upgrade_rejects_a_legacy_anchor_that_does_not_match_its_database(setup):
    app, owner, *_ = setup
    owner.upload(CONTENTS)
    path = Path(app.config["AUDIT_ANCHOR_PATH"])
    legacy = json.dumps({"seq": 0, "entry_hash": audit.GENESIS}).encode("ascii")
    path.write_bytes(legacy)
    assert app.test_cli_runner().invoke(args=["upgrade-audit-anchor"]).exit_code != 0
    assert path.read_bytes() == legacy


@pytest.mark.parametrize("damage", ["missing", "ciphertext", "wrapped_owner_key"])
def test_revocation_of_damaged_document_pauses_release_until_owner_replacement(setup, damage):
    app, owner, editor, recipient = setup
    doc = owner.upload(CONTENTS)
    owner.share(doc, editor.username, "editor")
    owner.share(doc, recipient.username)
    blob = _blob(app, doc)
    original = blob.read_bytes()
    if damage == "missing":
        blob.unlink()
    elif damage == "ciphertext":
        blob.write_bytes(b"synthetic corrupt file")
    else:
        with closing(sqlite3.connect(app.config["DB_PATH"])) as conn, conn:
            conn.execute("UPDATE permissions SET wrapped_dek=? WHERE doc_id=? AND user_id=?",
                         (b"malformed wrap", doc, owner.id))

    assert owner.revoke(doc, recipient.id).status_code == 302
    assert recipient.get(f"/documents/{doc}/download").status_code == 404
    assert _rows(app, "SELECT rekey_required, version FROM documents WHERE id=?", (doc,)) == [(1, 1)]
    [(outcome,)] = _rows(app, "SELECT outcome FROM audit_log WHERE action='DOC_REVOKE'")
    assert outcome == "ALERT"

    blob.write_bytes(original)
    paused = editor.get(f"/documents/{doc}/download")
    assert paused.status_code == 409 and CONTENTS not in paused.data
    assert editor.get(f"/documents/{doc}/verify").status_code == 409
    assert owner.share(doc, recipient.username).status_code == 409
    assert _update(editor, doc).status_code == 403
    assert _update(owner, doc).status_code == 302
    assert _rows(app, "SELECT rekey_required, version FROM documents WHERE id=?", (doc,)) == [(0, 2)]
    assert editor.get(f"/documents/{doc}/download").data == REPLACEMENT
    assert recipient.get(f"/documents/{doc}/download").status_code == 404
    assert _verify(app)["ok"]


@pytest.mark.parametrize("first_action", ["update", "two_updates", "revoke", "delete", "download"])
def test_overlapping_document_operations_use_the_committed_version_and_grants(setup, monkeypatch, first_action):
    app, owner, editor, recipient = setup
    doc = owner.upload(CONTENTS)
    owner.share(doc, editor.username, "editor")
    entered = threading.Event()
    second_ready = threading.Event()
    release = threading.Event()
    first_operation, blocked_method = {
        "update": (lambda: _update(editor, doc), "update_content"),
        "two_updates": (lambda: _update(owner, doc, b"first replacement"), "update_content"),
        "revoke": (lambda: owner.revoke(doc, editor.id), "revoke"),
        "delete": (lambda: owner.post(f"/documents/{doc}/delete"), "delete"),
        "download": (lambda: owner.get(f"/documents/{doc}/download"), "_read_blob"),
    }[first_action]
    original = getattr(documents, blocked_method)
    second_operation = (lambda: owner.share(doc, recipient.username)) if first_action == "update" else (
        lambda: _update(editor, doc))
    load_session = auth.load_session
    first_thread = None

    def pause(*args, **kwargs):
        if threading.get_ident() == first_thread:
            entered.set()
            assert release.wait(5)
        return original(*args, **kwargs)

    def run_first():
        nonlocal first_thread
        first_thread = threading.get_ident()
        return first_operation()

    def observe_second():
        load_session()
        if threading.get_ident() != first_thread:
            second_ready.set()

    monkeypatch.setattr(documents, blocked_method, pause)
    monkeypatch.setattr(auth, "load_session", observe_second)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(run_first)
        try:
            assert entered.wait(5)
            second = pool.submit(second_operation)
            assert second_ready.wait(5)
            assert not second.done()
        finally:
            release.set()
        first_response = first.result(timeout=5)
        second_response = second.result(timeout=5)

    if first_action == "update":
        assert first_response.status_code == second_response.status_code == 302
        assert recipient.get(f"/documents/{doc}/download").data == REPLACEMENT
    elif first_action == "two_updates":
        assert first_response.status_code == second_response.status_code == 302
        assert _rows(app, "SELECT version FROM documents WHERE id=?", (doc,)) == [(3,)]
        assert owner.get(f"/documents/{doc}/download").data == REPLACEMENT
        assert len(list(Path(app.config["STORAGE_DIR"]).glob("*.bin"))) == 1
    elif first_action == "revoke":
        assert first_response.status_code == 302 and second_response.status_code == 404
        assert owner.get(f"/documents/{doc}/download").data == CONTENTS
        assert editor.get(f"/documents/{doc}/download").status_code == 404
    elif first_action == "delete":
        assert first_response.status_code == 302 and second_response.status_code == 404
        assert _rows(app, "SELECT * FROM permissions WHERE doc_id=?", (doc,)) == []
        assert list(Path(app.config["STORAGE_DIR"]).glob("*.bin")) == []
    else:
        assert first_response.status_code == 200 and first_response.data == CONTENTS
        assert second_response.status_code == 302
        assert owner.get(f"/documents/{doc}/download").data == REPLACEMENT
    assert _verify(app)["ok"]


def test_download_verifies_and_decrypts_one_ciphertext_read(setup, monkeypatch):
    _, owner, *_ = setup
    doc = owner.upload(CONTENTS)
    original = documents._read_blob
    reads = []

    def record(blob_id):
        reads.append(blob_id)
        return original(blob_id)

    monkeypatch.setattr(documents, "_read_blob", record)
    assert owner.get(f"/documents/{doc}/download").data == CONTENTS
    assert len(reads) == 1


def test_old_blob_cleanup_failure_preserves_the_committed_version(setup, monkeypatch, caplog):
    app, owner, *_ = setup
    doc = owner.upload(CONTENTS)
    old_blob = _blob(app, doc)
    remove = documents.os.remove

    def fail_old_remove(path, *args, **kwargs):
        if Path(path) == old_blob:
            raise PermissionError("synthetic cleanup failure")
        return remove(path, *args, **kwargs)

    monkeypatch.setattr(documents.os, "remove", fail_old_remove)
    assert _update(owner, doc).status_code == 302
    assert "blob cleanup failed" in caplog.text
    assert _blob(app, doc) != old_blob
    assert owner.get(f"/documents/{doc}/download").data == REPLACEMENT
    assert _verify(app)["ok"]
