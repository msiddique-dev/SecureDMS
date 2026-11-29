# SecureDMS — Secure Document Management System

CS3002 Information Security semester project · FAST-NUCES Chiniot–Faisalabad Campus

**Team:** Muhammad Siddique (23F-0669) · Muhammad Ibrahim Shahbaz (23F-0590)

SecureDMS is a document management web application built to stay secure **even if its database and file storage are stolen**. Documents are encrypted with per-document keys that only authorised users can unwrap. Every operation goes through one authorization check. Tampering with stored documents or with the audit log is detected.

| Requirement | How it is met |
|---|---|
| Identity & authentication | Argon2id passwords, account lockout, server-side sessions, CSRF tokens |
| Upload / storage / retrieval / deletion | Encrypted blob store + SQLite metadata; secure delete |
| Protecting confidential contents | AES-256-GCM per-document key, wrapped per user with X25519; filenames encrypted |
| Document-level access control | RBAC (admin/user) + per-document owner/editor/viewer, central `authorize()` |
| Controlled sharing | Share to named users with optional expiry; revoke = **re-key** the document |
| Modification detection | GCM tag + SHA-256 + Ed25519 signature per version; "Verify integrity" button |
| Audit trail | Append-only, HMAC hash-chained log with external anchor; admin viewer + verifier |

**Repository:** [msiddique-dev/SecureDMS](https://github.com/msiddique-dev/SecureDMS)

## Requirements

- Python **3.10+** (tested on 3.13)
- Windows, macOS or Linux

## Setup and run

```bash
# 1. create and activate a virtual environment
python -m venv .venv
# Windows:  .venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

# 2. install dependencies
pip install -r requirements.txt

# 3. create an administrator account (prompts for a password, min 10 chars, letters + digits)
flask --app run create-admin admin

# 4. start the server
python run.py
```

Open **http://127.0.0.1:5000**, register normal users (e.g. `alice`, `bob`), and sign in.

On first start the application creates:
- `data/sdms.db`: metadata database (no plaintext)
- `data/storage/`: encrypted document blobs
- `instance_secrets/audit_hmac.key`, `audit_anchor.json`: audit-log integrity key and head anchor (keep these separate and backed up)

To reset everything, stop the server and delete `data/` and `instance_secrets/`.

### Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `SDMS_DATA_DIR` | `./data` | DB + blob storage location |
| `SDMS_SECRETS_DIR` | `./instance_secrets` | Audit key location (put it on a different volume in production) |
| `SDMS_COOKIE_SECURE` | `0` | Set to `1` when served over HTTPS (enables `Secure` cookies + HSTS) |

> The bundled server is meant for demonstration. For a real deployment, put it behind an HTTPS reverse proxy and keep it to **one process**: sessions, and the unlocked keys inside them, live in memory on purpose.

## Demo walkthrough

1. Register `alice`, `bob` and `carol`; create `admin` with the CLI command.
2. As **alice**: upload a file, open it, share it with bob as *viewer* and with carol as *editor* (optionally with an expiry).
3. As **bob**: download it. Try *Upload new version* by POSTing directly (403). Copy the URL of one of your own documents and swap in alice's document ID (404).
4. As **alice**: revoke bob. The document is re-encrypted (its version number goes up). bob now gets 404.
5. Tamper with a stored blob: edit any byte of a file in `data/storage/`, then click **Verify integrity**. The verification fails and the download is blocked.
6. As **admin**: open *Audit log*, filter by `DENIED`/`ALERT`, and click **Verify hash chain**. Notice that the admin cannot open any user document.
7. Tamper with the log, for example with `sqlite3 data/sdms.db "DROP TRIGGER audit_no_update; UPDATE audit_log SET outcome='SUCCESS' WHERE seq=5;"`. Run the verifier again: TAMPERING DETECTED.

You can also verify the log from the command line: `flask --app run verify-audit`.

## Security tests

```bash
python -m pytest -v                    # 67 automated tests incl. all 7 security scenarios
python scripts/attack_demo.py          # narrated attack run -> evidence/attack_demo_output.txt
```

Optional screenshots (requires `pip install playwright && python -m playwright install chromium`):

```bash
python scripts/capture_screenshots.py  # -> screenshots/
```

All tests use temporary directories and synthetic accounts. No real secrets are included in this repository.

## Project layout

```
app/
  __init__.py        app factory, security headers, CLI commands
  auth.py            authentication, sessions, CSRF, lockout
  access.py          central authorization policy (authorize)
  documents.py       encryption, storage, sharing, re-keying, integrity
  crypto.py          library wrappers (AES-GCM, X25519, Ed25519, Argon2id, HKDF)
  audit.py           HMAC hash-chained audit log + verifier
  db.py              SQLite schema with append-only audit triggers
  routes.py          HTTP endpoints
  templates/, static/
tests/               pytest security suite + harness
scripts/             attack_demo.py, capture_screenshots.py
docs/                design documentation (Part 1, 4, 5 of the brief)
evidence/            test output used in the report
screenshots/         demonstration screenshots
```

## Documentation

| # | Deliverable | File |
|---|---|---|
| 1 | Security research & design (Part 1) | [docs/01_security_research_and_design.md](docs/01_security_research_and_design.md) |
| 2 | System architecture diagram | [docs/02_architecture.md](docs/02_architecture.md) |
| 3 | Threat model | [docs/03_threat_model.md](docs/03_threat_model.md) |
| 4 | Database & storage design | [docs/04_database_storage_design.md](docs/04_database_storage_design.md) |
| 5 | Cryptographic design | [docs/05_cryptographic_design.md](docs/05_cryptographic_design.md) |
| 6 | Access-control design | [docs/06_access_control_design.md](docs/06_access_control_design.md) |
| 7 | Security testing report | [docs/07_security_testing_report.md](docs/07_security_testing_report.md) |
| 8 | Design decision records | [docs/08_design_decision_records.md](docs/08_design_decision_records.md) |
| 9 | References | [docs/09_references.md](docs/09_references.md) |

## Known limitations

- A forgotten password means that user's documents cannot be recovered (by design: administrators cannot read user data).
- Copies downloaded before a revocation remain readable on the recipient's device.
- The running server is trusted: plaintext and the keys of logged-in users exist in its memory. Full browser-side end-to-end encryption is future work.
- No MFA yet; sessions are single-process and in-memory.
