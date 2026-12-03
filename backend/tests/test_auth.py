import sqlite3

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import audit_log, auth, change_lock, store
from app.main import app
from app.recommend import refresh_recommendations

DB_REC = "harden-hx-data-db"


@pytest.fixture(autouse=True)
def _fresh_throttle(monkeypatch):
    monkeypatch.setattr(auth, "PBKDF2_ITERATIONS", 1000)  # fast tests; production keeps 240k
    monkeypatch.setattr(auth, "_DUMMY_HASH", None)
    auth.reset_throttle()
    yield
    auth.reset_throttle()


@pytest.fixture
def client():
    # No `with`: the lifespan (drift monitor, advisor warm-up) isn't needed.
    return TestClient(app, base_url="http://testserver")


@pytest.fixture
def users():
    auth.create_user("boss", "correct-horse", "admin")
    auth.create_user("viewer", "battery-staple", "analyst")


def signed_in(client, username, password):
    r = client.post("/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return client


# ---------- passwords and accounts ----------
def test_password_hash_roundtrip_and_salting():
    a, b = auth.hash_password("s3cret-pass", iterations=1000), auth.hash_password("s3cret-pass", iterations=1000)
    assert a != b  # random salt
    assert auth.verify_password("s3cret-pass", a)
    assert not auth.verify_password("wrong-pass", a)
    assert not auth.verify_password("s3cret-pass", "garbage")
    assert not auth.verify_password("s3cret-pass", "md5$1$00$00")


@pytest.mark.parametrize(
    "username,password,role",
    [("A", "longenough", "admin"), ("ok", "short", "admin"), ("ok", "longenough", "root"), ("bad name", "longenough", "admin")],
)
def test_create_user_validates(username, password, role):
    with pytest.raises(ValueError):
        auth.create_user(username, password, role)


def test_email_username_allowed():
    u = auth.create_user("Ops.Lead+lab@example.com", "longenough", "admin")
    assert u.username == "ops.lead+lab@example.com"
    assert auth.get_user("OPS.LEAD+LAB@EXAMPLE.COM").is_admin


def test_rename_keeps_password_and_role():
    auth.create_user("admin", "longenough", "admin")
    auth.rename_user("admin", "ops@example.com")
    assert auth.get_user("admin") is None
    assert auth.get_user("ops@example.com").is_admin
    user, _ = auth.login("ops@example.com", "longenough")
    assert user.username == "ops@example.com"
    auth.create_user("other", "longenough", "analyst")
    with pytest.raises(ValueError, match="already exists"):
        auth.rename_user("other", "ops@example.com")
    with pytest.raises(ValueError, match="No user"):
        auth.rename_user("ghost", "new-name")


def test_duplicate_user_refused(users):
    with pytest.raises(ValueError, match="already exists"):
        auth.create_user("boss", "another-pass", "admin")


def test_bootstrap_admin_only_when_no_accounts(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "FIRST_LOGIN_FILE", tmp_path / "FIRST_LOGIN.txt")
    monkeypatch.delenv("HX_ADMIN_PASSWORD", raising=False)
    password = auth.ensure_bootstrap_admin()
    assert password and len(password) >= 12
    assert password in (tmp_path / "FIRST_LOGIN.txt").read_text()
    assert auth.get_user("admin").role == "admin"
    assert auth.ensure_bootstrap_admin() is None  # never twice


def test_bootstrap_admin_uses_supplied_password(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "FIRST_LOGIN_FILE", tmp_path / "FIRST_LOGIN.txt")
    monkeypatch.setenv("HX_ADMIN_PASSWORD", "from-the-env-1")
    assert auth.ensure_bootstrap_admin() is None
    assert not (tmp_path / "FIRST_LOGIN.txt").exists()
    auth.login("admin", "from-the-env-1")


# ---------- the gate ----------
def test_api_requires_a_session(client):
    assert client.get("/recommendations").status_code == 401
    assert client.get("/audit/events").status_code == 401
    assert client.post(f"/recommendations/{DB_REC}/enforce").status_code == 401


def test_browser_is_sent_to_login(client):
    r = client.get("/", headers={"accept": "text/html"}, follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login?next=%2F"


def test_public_paths_stay_open(client):
    assert client.get("/health").status_code == 200
    assert client.get("/login").status_code == 200
    assert client.get("/static/login.js").status_code == 200


# ---------- login ----------
def test_wrong_password_is_refused_and_audited(client, users):
    r = client.post("/auth/login", json={"username": "boss", "password": "nope-nope"})
    assert r.status_code == 401
    assert auth.SESSION_COOKIE not in r.cookies
    assert audit_log.events()[-1].action == "login_failed"


def test_unknown_user_gets_the_same_answer(client, users):
    r = client.post("/auth/login", json={"username": "ghost", "password": "whatever1"})
    assert r.status_code == 401
    assert r.json()["detail"] == "Wrong username or password."


def test_login_sets_httponly_strict_cookie_and_me_works(client, users):
    r = client.post("/auth/login", json={"username": "Boss", "password": "correct-horse"})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    me = client.get("/auth/me").json()
    assert me == {"username": "boss", "role": "admin", "change_in_progress": None}


def test_session_token_is_not_stored_in_clear(client, users):
    signed_in(client, "boss", "correct-horse")
    token = client.cookies.get(auth.SESSION_COOKIE)
    conn = sqlite3.connect(store.DB_PATH)
    stored = [r[0] for r in conn.execute("SELECT token_sha256 FROM sessions")]
    conn.close()
    assert token not in stored and len(stored) == 1


def test_lockout_after_repeated_failures(client, users):
    for _ in range(auth.MAX_FAILURES):
        assert client.post("/auth/login", json={"username": "boss", "password": "bad-guess"}).status_code == 401
    # Even the right password is refused while locked.
    r = client.post("/auth/login", json={"username": "boss", "password": "correct-horse"})
    assert r.status_code == 429


def test_logout_kills_the_session(client, users):
    signed_in(client, "boss", "correct-horse")
    token = client.cookies.get(auth.SESSION_COOKIE)
    client.post("/auth/logout")
    assert auth.user_for_token(token) is None
    client.cookies.set(auth.SESSION_COOKIE, token)  # replaying the old cookie
    assert client.get("/auth/me").status_code == 401


def test_expired_session_is_rejected(client, users):
    signed_in(client, "boss", "correct-horse")
    with store.transaction() as conn:
        conn.execute("UPDATE sessions SET expires_at = 0")
    assert client.get("/auth/me").status_code == 401


def test_password_change_signs_user_out(client, users):
    signed_in(client, "boss", "correct-horse")
    auth.set_password("boss", "brand-new-pass")
    assert client.get("/auth/me").status_code == 401


def test_login_page_next_is_not_an_open_redirect(client, users):
    signed_in(client, "boss", "correct-horse")
    for evil in ("//evil.example", "https://evil.example", "/\\evil.example"):
        r = client.get("/login", params={"next": evil}, follow_redirects=False)
        assert r.headers["location"] == "/"
    assert client.get("/login", params={"next": "/static/app.js"}, follow_redirects=False).headers["location"] == "/static/app.js"


# ---------- roles and attribution ----------
def test_analyst_cannot_change_anything(client, users, snapshot):
    refresh_recommendations(snapshot)
    signed_in(client, "viewer", "battery-staple")
    for action in ("approve", "reject", "enforce", "rollback", "approve-and-enforce"):
        r = client.post(f"/recommendations/{DB_REC}/{action}")
        assert r.status_code == 403, action
    assert client.post("/drift/acknowledge").status_code == 403
    assert store.get_recommendation(DB_REC)["status"] == "pending"


def test_actor_comes_from_session_not_from_the_request(client, users, snapshot):
    refresh_recommendations(snapshot)
    signed_in(client, "boss", "correct-horse")
    # The old dashboard let anyone type any name. A forged name is ignored.
    r = client.post(f"/recommendations/{DB_REC}/approve", params={"approver": "someone-else"})
    assert r.status_code == 200
    assert r.json()["decided_by"] == "boss"
    assert audit_log.events(DB_REC)[-1].actor == "boss"


def test_cross_origin_post_is_refused(client, users, snapshot):
    refresh_recommendations(snapshot)
    signed_in(client, "boss", "correct-horse")
    r = client.post(f"/recommendations/{DB_REC}/approve", headers={"origin": "http://evil.example"})
    assert r.status_code == 403
    assert store.get_recommendation(DB_REC)["status"] == "pending"
    # Same origin is fine.
    assert client.post(f"/recommendations/{DB_REC}/approve", headers={"origin": "http://testserver"}).status_code == 200


# ---------- one change at a time ----------
def test_second_change_is_refused_while_one_is_running(client, users, snapshot):
    refresh_recommendations(snapshot)
    signed_in(client, "boss", "correct-horse")
    with change_lock.exclusive("enforcing harden-hx-data-db"):
        r = client.post(f"/recommendations/{DB_REC}/approve")
        assert r.status_code == 409
        assert "still running" in r.json()["detail"]
        assert client.get("/auth/me").json()["change_in_progress"] == "enforcing harden-hx-data-db"
    assert client.post(f"/recommendations/{DB_REC}/approve").status_code == 200


def test_change_lock_is_released_after_an_error():
    with pytest.raises(RuntimeError):
        with change_lock.exclusive("boom"):
            raise RuntimeError("apply failed")
    with change_lock.exclusive("next"):
        pass
    assert change_lock.busy() is None


def test_change_lock_refuses_nesting():
    with change_lock.exclusive("outer"):
        with pytest.raises(HTTPException) as exc:
            with change_lock.exclusive("inner"):
                pass
    assert exc.value.status_code == 409
