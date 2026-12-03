"""Operator authentication and roles.

Who is acting is proven by a login session, never by a name the browser
sends. Every approve / enforce / rollback is attributed to the signed-in
user, so the audit trail means something.

- Passwords: salted PBKDF2-HMAC-SHA256 (standard library, no extra deps).
- Sessions: random 256-bit tokens in an HttpOnly, SameSite=Strict cookie.
  Only the token's SHA-256 is stored, so a copy of the database can't be
  replayed as a login.
- Roles: `admin` can change the cluster (approve, reject, enforce, roll
  back, acknowledge drift). `analyst` can look at everything and run the
  simulated recon, but can't change anything.
- Brute force: an account is locked for a minute after 5 failed attempts.
"""

import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from fastapi import HTTPException, Request

from app import audit_log, store

ROLES = ("admin", "analyst")
SESSION_COOKIE = "hx_session"
SESSION_TTL_S = 8 * 3600
PBKDF2_ITERATIONS = 240_000
MIN_PASSWORD_LEN = 8
MAX_FAILURES = 5
LOCKOUT_S = 60
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._@+-]{1,63}$")  # plain names or email addresses
FIRST_LOGIN_FILE = Path(__file__).resolve().parent.parent / "FIRST_LOGIN.txt"

# Used to spend the same time on unknown usernames as on known ones, so
# response timing doesn't reveal which accounts exist.
_DUMMY_HASH = None


@dataclass(frozen=True)
class User:
    username: str
    role: str

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


# ---------- passwords ----------
def hash_password(password: str, *, iterations: int | None = None) -> str:
    iterations = iterations or PBKDF2_ITERATIONS
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, iterations, salt_hex, hash_hex = encoded.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk.hex(), hash_hex)


def _dummy_hash() -> str:
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
    return _DUMMY_HASH


# ---------- users ----------
def _validate(username: str, password: str | None, role: str | None) -> str:
    username = (username or "").strip().lower()
    if not USERNAME_RE.match(username):
        raise ValueError("Username must be 2-64 characters: letters, digits, '.', '_', '-', '@' or '+' (an email address works).")
    if password is not None and len(password) < MIN_PASSWORD_LEN:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
    if role is not None and role not in ROLES:
        raise ValueError(f"Role must be one of: {', '.join(ROLES)}.")
    return username


def create_user(username: str, password: str, role: str) -> User:
    username = _validate(username, password, role)
    with store.transaction() as conn:
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            raise ValueError(f"User '{username}' already exists.")
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, hash_password(password), role, store.now()),
        )
    audit_log.record("user_created", actor="system", payload={"username": username, "role": role})
    return User(username, role)


def set_password(username: str, password: str) -> None:
    username = _validate(username, password, None)
    with store.transaction() as conn:
        cur = conn.execute("UPDATE users SET password_hash = ? WHERE username = ?", (hash_password(password), username))
        if cur.rowcount == 0:
            raise ValueError(f"No user '{username}'.")
        # A password change signs the user out everywhere.
        conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
    audit_log.record("password_changed", actor="system", payload={"username": username})


def rename_user(old: str, new: str) -> User:
    """Change an account's username, keeping its password and role. Its
    sessions are signed out, since they carry the old name."""
    old = _validate(old, None, None)
    new = _validate(new, None, None)
    with store.transaction() as conn:
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (new,)).fetchone():
            raise ValueError(f"User '{new}' already exists.")
        if conn.execute("UPDATE users SET username = ? WHERE username = ?", (new, old)).rowcount == 0:
            raise ValueError(f"No user '{old}'.")
        conn.execute("DELETE FROM sessions WHERE username = ?", (old,))
        role = conn.execute("SELECT role FROM users WHERE username = ?", (new,)).fetchone()["role"]
    audit_log.record("user_renamed", actor="system", payload={"from": old, "to": new})
    return User(new, role)


def delete_user(username: str) -> None:
    username = _validate(username, None, None)
    with store.transaction() as conn:
        if conn.execute("DELETE FROM users WHERE username = ?", (username,)).rowcount == 0:
            raise ValueError(f"No user '{username}'.")
        conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
    audit_log.record("user_deleted", actor="system", payload={"username": username})


def get_user(username: str) -> User | None:
    conn = store.connect()
    try:
        row = conn.execute("SELECT username, role FROM users WHERE username = ?", ((username or "").strip().lower(),)).fetchone()
    finally:
        conn.close()
    return User(row["username"], row["role"]) if row else None


def list_users() -> list[User]:
    conn = store.connect()
    try:
        rows = conn.execute("SELECT username, role FROM users ORDER BY username").fetchall()
    finally:
        conn.close()
    return [User(r["username"], r["role"]) for r in rows]


def ensure_bootstrap_admin() -> str | None:
    """With no accounts at all, create `admin` so the dashboard is usable.
    The password comes from HX_ADMIN_PASSWORD, or is generated, printed by
    the caller, and written to FIRST_LOGIN.txt (git-ignored). Returns the
    generated password, or None if nothing was created / it was supplied."""
    if list_users():
        return None
    supplied = os.environ.get("HX_ADMIN_PASSWORD")
    password = supplied or secrets.token_urlsafe(12)
    create_user("admin", password, "admin")
    if supplied:
        return None
    FIRST_LOGIN_FILE.write_text(
        "Heracross first login\n"
        "=====================\n"
        f"username: admin\npassword: {password}\n\n"
        "Change it with:  .venv\\Scripts\\python.exe -m app.users passwd admin\n"
        "Then delete this file.\n",
        encoding="utf-8",
    )
    return password


# ---------- login throttling ----------
_failures: dict[str, list[float]] = {}
_failures_lock = threading.Lock()


def _locked_for(username: str) -> int:
    now = time.monotonic()
    with _failures_lock:
        recent = [t for t in _failures.get(username, []) if now - t < LOCKOUT_S]
        _failures[username] = recent
        if len(recent) >= MAX_FAILURES:
            return int(LOCKOUT_S - (now - recent[0])) + 1
    return 0


def _note_failure(username: str) -> None:
    with _failures_lock:
        _failures.setdefault(username, []).append(time.monotonic())


def _clear_failures(username: str) -> None:
    with _failures_lock:
        _failures.pop(username, None)


def reset_throttle() -> None:
    with _failures_lock:
        _failures.clear()


# ---------- sessions ----------
def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def login(username: str, password: str, client: str = "") -> tuple[User, str]:
    """Returns (user, session token) or raises 401 / 429."""
    username = (username or "").strip().lower()[:64]
    wait = _locked_for(username)
    if wait:
        audit_log.record("login_blocked", actor="auth", payload={"username": username, "client": client, "retry_after_s": wait})
        raise HTTPException(status_code=429, detail=f"Too many failed attempts. Try again in {wait} s.")

    conn = store.connect()
    try:
        row = conn.execute("SELECT username, role, password_hash FROM users WHERE username = ?", (username,)).fetchone()
    finally:
        conn.close()
    ok = verify_password(password or "", row["password_hash"] if row else _dummy_hash())
    if not (row and ok):
        _note_failure(username)
        audit_log.record("login_failed", actor="auth", payload={"username": username, "client": client})
        raise HTTPException(status_code=401, detail="Wrong username or password.")

    _clear_failures(username)
    token = secrets.token_urlsafe(32)
    with store.transaction() as conn:
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))
        conn.execute(
            "INSERT INTO sessions (token_sha256, username, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (_token_hash(token), row["username"], store.now(), time.time() + SESSION_TTL_S),
        )
    user = User(row["username"], row["role"])
    audit_log.record("login", actor=user.username, payload={"role": user.role, "client": client})
    return user, token


def user_for_token(token: str | None) -> User | None:
    if not token:
        return None
    conn = store.connect()
    try:
        row = conn.execute(
            """SELECT u.username, u.role FROM sessions s JOIN users u ON u.username = s.username
               WHERE s.token_sha256 = ? AND s.expires_at > ?""",
            (_token_hash(token), time.time()),
        ).fetchone()
    finally:
        conn.close()
    return User(row["username"], row["role"]) if row else None


def logout(token: str | None, user: User | None) -> None:
    if not token:
        return
    with store.transaction() as conn:
        conn.execute("DELETE FROM sessions WHERE token_sha256 = ?", (_token_hash(token),))
    if user:
        audit_log.record("logout", actor=user.username)


# ---------- FastAPI dependencies ----------
def current_user(request: Request) -> User:
    user = getattr(request.state, "user", None)
    if user is None:
        raise HTTPException(status_code=401, detail="Sign in first.")
    return user


def require_admin(request: Request) -> User:
    user = current_user(request)
    if not user.is_admin:
        raise HTTPException(status_code=403, detail=f"'{user.username}' is an analyst. Only an admin can change the cluster.")
    return user
