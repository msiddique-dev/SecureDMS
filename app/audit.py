"""Tamper-evident audit trail and transactions for audited mutations."""
import hmac
import json
import os
import re
import sqlite3
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import wraps
from pathlib import Path

from flask import current_app, g, has_request_context, request
from werkzeug.exceptions import HTTPException

from .crypto import hmac_sha256_hex
from .db import get_db, operation_lock

GENESIS = "0" * 64
_DIGEST = re.compile(r"[0-9a-f]{64}")


class AuditUnavailable(Exception):
    """The audit store cannot safely record the requested operation."""


class AuditMismatch(AuditUnavailable):
    """Stored audit data contradicts its authentication or anchored head."""


@dataclass
class Mutation:
    events: list = field(default_factory=list)
    on_commit: list = field(default_factory=list)
    on_rollback: list = field(default_factory=list)


def _canonical(row: dict) -> bytes:
    fields = ["seq", "ts", "actor_id", "actor_name", "action", "target", "outcome", "ip", "details"]
    return json.dumps({k: row.get(k) for k in fields}, sort_keys=True, separators=(",", ":")).encode()


def _key() -> bytes:
    key = current_app.config["AUDIT_KEY"]
    if key is None:
        raise AuditUnavailable("Audit key is missing or invalid")
    return key


def _anchor_mac(seq: int, entry_hash: str) -> str:
    key = bytes.fromhex(hmac_sha256_hex(_key(), b"securedms/audit-anchor-key/v1"))
    return hmac_sha256_hex(key, f"v1|{seq}|{entry_hash}".encode("ascii"))


def _write_anchor(seq: int, entry_hash: str):
    path = Path(current_app.config["AUDIT_ANCHOR_PATH"])
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", dir=path.parent,
                                         prefix=".audit-anchor-", delete=False) as f:
            tmp = Path(f.name)
            json.dump({"seq": seq, "entry_hash": entry_hash, "mac": _anchor_mac(seq, entry_hash)}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def _read_anchor(*, legacy=False) -> tuple[int, str]:
    try:
        with open(current_app.config["AUDIT_ANCHOR_PATH"], encoding="ascii") as f:
            anchor = json.loads(f.read(1025))
    except FileNotFoundError as exc:
        raise AuditUnavailable("External anchor file missing") from exc
    except (OSError, ValueError, RecursionError) as exc:
        raise AuditUnavailable("External anchor file is unreadable or malformed") from exc

    if not isinstance(anchor, dict):
        raise AuditUnavailable("External anchor file is malformed")
    seq = anchor.get("seq")
    entry_hash = anchor.get("entry_hash")
    if (type(seq) is not int or not 0 <= seq <= 2**63 - 1 or
            not isinstance(entry_hash, str) or not _DIGEST.fullmatch(entry_hash)):
        raise AuditUnavailable("External anchor file is malformed")
    mac = anchor.get("mac")
    if legacy and set(anchor) == {"seq", "entry_hash"}:
        return seq, entry_hash
    if not isinstance(mac, str) or not _DIGEST.fullmatch(mac):
        raise AuditUnavailable("External anchor is unauthenticated or malformed")
    if not hmac.compare_digest(mac, _anchor_mac(seq, entry_hash)):
        raise AuditMismatch("External anchor authentication failed")
    return seq, entry_hash


def _match_anchor(head, *, legacy=False):
    anchor = _read_anchor(legacy=legacy)
    if anchor != head:
        raise AuditMismatch(
            f"Head mismatch with external anchor (anchor says #{anchor[0]}, "
            f"log ends at #{head[0]}) - newest records truncated or replaced"
        )


def _valid_entry(row: dict) -> bool:
    previous = row["prev_hash"]
    digest = row["entry_hash"]
    if not (isinstance(previous, str) and _DIGEST.fullmatch(previous)
            and isinstance(digest, str) and _DIGEST.fullmatch(digest)):
        return False
    try:
        expected = hmac_sha256_hex(_key(), previous.encode() + _canonical(row))
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(digest, expected)


def _checked_head(conn):
    _key()
    if current_app.config.get("AUDIT_BLOCKED"):
        raise AuditUnavailable("Audit integrity verification requires operator attention")
    last = conn.execute("SELECT * FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    head = (last["seq"], last["entry_hash"]) if last else (0, GENESIS)
    _match_anchor(head)
    if last and not _valid_entry(dict(last)):
        raise AuditUnavailable("Audit head failed entry authentication")
    return head


def _append(conn, head, events):
    seq, prev_hash = head
    for fields in events:
        seq += 1
        row = {"seq": seq, **fields}
        entry_hash = hmac_sha256_hex(_key(), prev_hash.encode() + _canonical(row))
        conn.execute(
            "INSERT INTO audit_log (seq, ts, actor_id, actor_name, action, target, outcome, ip, details,"
            " prev_hash, entry_hash) VALUES (:seq, :ts, :actor_id, :actor_name, :action, :target, :outcome,"
            " :ip, :details, :prev_hash, :entry_hash)",
            {**row, "prev_hash": prev_hash, "entry_hash": entry_hash},
        )
        prev_hash = entry_hash
    return seq, prev_hash


@contextmanager
def _transaction(mutation):
    with operation_lock:
        conn = get_db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            head = _checked_head(conn)
            changes = conn.total_changes
            g.audited_mutation = mutation
            yield
            if conn.total_changes != changes and not mutation.events:
                raise AuditUnavailable("A database mutation has no corresponding audit event")
            new_head = _append(conn, head, mutation.events)
            conn.commit()
        except Exception as exc:
            conn.rollback()
            for callback in mutation.on_rollback:
                callback()
            if isinstance(exc, (sqlite3.Error, AuditUnavailable)):
                current_app.config["AUDIT_BLOCKED"] = True
            if isinstance(exc, sqlite3.Error):
                raise AuditUnavailable("Database or audit transaction failed") from exc
            raise
        finally:
            g.pop("audited_mutation", None)

        try:
            if new_head != head:
                _write_anchor(*new_head)
        except OSError as exc:
            current_app.config["AUDIT_BLOCKED"] = True
            raise AuditUnavailable("The audit event was committed but its anchor could not be written") from exc
        finally:
            for callback in mutation.on_commit:
                callback()


def mutation(view):
    """Commit a state-changing action and its audit events in the same SQLite transaction."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if has_request_context() and request.method != "POST":
            return view(*args, **kwargs)
        state = Mutation()
        with operation_lock:
            try:
                with _transaction(state):
                    return view(*args, **kwargs)
            except HTTPException:
                # Roll back business changes on an HTTP error. Preserve recorded denials.
                denials = [event for event in state.events if event["outcome"] == "DENIED"]
                if denials:
                    with _transaction(Mutation(events=denials)):
                        pass
                raise
    return wrapper


def log(action: str, outcome: str = "SUCCESS", target: str | None = None,
        details: str | None = None, actor: dict | None = None):
    if actor is None and has_request_context():
        actor = g.get("user")
    event = {
        "ts": round(time.time(), 3),
        "actor_id": actor["id"] if actor else None,
        "actor_name": actor["username"] if actor else None,
        "action": action,
        "target": target,
        "outcome": outcome,
        "ip": request.remote_addr if has_request_context() else "cli",
        "details": details,
    }
    mutation_state = g.get("audited_mutation")
    if mutation_state is None:
        with _transaction(Mutation(events=[event])):
            pass
    else:
        mutation_state.events.append(event)


def _verify_chain(*, legacy=False) -> tuple[dict, tuple[int, str]]:
    problems = []
    head = (0, GENESIS)
    checked = 0
    try:
        _key()
        for row in get_db().execute("SELECT * FROM audit_log ORDER BY seq"):
            checked += 1
            seq, prev_hash = head
            if row["seq"] != seq + 1:
                problems.append(f"Sequence gap: expected #{seq + 1}, found #{row['seq']} (record(s) deleted)")
            if row["prev_hash"] != prev_hash:
                problems.append(f"Record #{row['seq']}: chain link broken (previous record altered or removed)")
            if not _valid_entry(dict(row)):
                problems.append(f"Record #{row['seq']}: HMAC mismatch (record contents were modified)")
            head = row["seq"], row["entry_hash"]
        tampering = bool(problems)
        _match_anchor(head, legacy=legacy)
    except (AuditUnavailable, sqlite3.Error) as exc:
        tampering = bool(problems) or isinstance(exc, AuditMismatch)
        problems.append(str(exc) if isinstance(exc, AuditUnavailable) else "Audit database is unreadable")
    report = {"ok": not problems, "checked": checked, "problems": problems}
    if problems:
        report["tampering"] = tampering
    return report, head


def verify_chain() -> dict:
    with operation_lock:
        report, _ = _verify_chain()
        if not report["ok"]:
            current_app.config["AUDIT_BLOCKED"] = True
        return report


def initialize(*, fresh: bool):
    with operation_lock:
        if fresh:
            _write_anchor(0, GENESIS)
        verify_chain()


def upgrade_anchor():
    """Authenticate the existing anchor only if the entire legacy trail verifies."""
    with operation_lock:
        report, head = _verify_chain(legacy=True)
        if not report["ok"]:
            raise AuditUnavailable("; ".join(report["problems"]))
        _write_anchor(*head)
        current_app.config["AUDIT_BLOCKED"] = False
