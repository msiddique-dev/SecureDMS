"""Shared test harness: isolated app instance + logged-in client helpers.

Used by the pytest suite and by scripts/attack_demo.py. Everything runs against
a throw-away temporary data directory with synthetic accounts and documents.
"""
import io
import re
import tempfile

from app import auth, create_app

FAST_ARGON2 = {"time_cost": 1, "memory_cost": 8 * 1024, "parallelism": 1}  # tests only

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


def form_token(client, url):
    return CSRF_RE.search(client.get(url).text).group(1)


def post_form(client, url, data):
    return client.post(url, data={**data, "csrf_token": form_token(client, url)})


def make_app(tmp=None):
    tmp = tmp or tempfile.mkdtemp(prefix="sdms-test-")
    return create_app({
        "DATA_DIR": f"{tmp}/data",
        "SECRETS_DIR": f"{tmp}/secrets",
        "ARGON2": FAST_ARGON2,
    })


class User:
    def __init__(self, app, username, password, role="user"):
        self.app = app
        self.username = username
        self.password = password
        with app.app_context():
            self.id = auth.create_user(username, password, role=role)
        self.client = app.test_client()
        self.csrf = None

    def login(self):
        r = post_form(self.client, "/login", {"username": self.username, "password": self.password})
        assert r.status_code == 302, r.text
        self.csrf = CSRF_RE.search(self.client.get("/dashboard").text).group(1)
        return self

    def get(self, url, **kw):
        return self.client.get(url, **kw)

    def post(self, url, data=None, **kw):
        data = dict(data or {})
        data.setdefault("csrf_token", self.csrf)
        return self.client.post(url, data=data, **kw)

    def upload(self, content: bytes, name="report.txt") -> str:
        r = self.post("/upload", {"file": (io.BytesIO(content), name)}, content_type="multipart/form-data")
        assert r.status_code == 302, r.text
        return r.headers["Location"].rsplit("/", 1)[-1]

    def share(self, doc_id, username, role="viewer", hours=""):
        return self.post(f"/documents/{doc_id}/share", {"username": username, "role": role, "expires_hours": hours})

    def revoke(self, doc_id, user_id):
        return self.post(f"/documents/{doc_id}/revoke", {"user_id": user_id})
