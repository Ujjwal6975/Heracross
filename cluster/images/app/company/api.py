"""api (hx-app): Acme's business API.

Real traffic on declared flows only:
    api -> db     (5432)  employees, app_users
    api -> cache  (6379)  caches the directory for 30 s
    api -> auth   (8000)  issues / validates session tokens
"""

import json
import threading
import time

import psycopg
import redis
import requests
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from company import seed
from company.common import AUTH_URL, DATABASE_URL, HTTP_TIMEOUT, REDIS_URL

app = FastAPI(title="Acme api")
_ready = threading.Event()
_cache = redis.Redis.from_url(REDIS_URL, socket_connect_timeout=2, socket_timeout=2) if REDIS_URL else None


def _db():
    return psycopg.connect(DATABASE_URL, connect_timeout=4)


def _init_db():
    """The database may start after the api; keep trying in the background."""
    while not _ready.is_set():
        try:
            with _db() as conn:
                seed.ensure_schema_and_seed(conn)
            _ready.set()
            print("api: database schema ready", flush=True)
        except Exception as exc:  # noqa: BLE001 - keep retrying whatever the cause
            print(f"api: database not ready yet ({exc.__class__.__name__}); retrying", flush=True)
            time.sleep(3)


@app.on_event("startup")
def _start():
    threading.Thread(target=_init_db, name="db-init", daemon=True).start()


class LoginRequest(BaseModel):
    username: str
    password: str


def _user_from_token(authorization: str | None) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing session")
    r = requests.get(f"{AUTH_URL}/validate", params={"token": authorization[7:]}, timeout=HTTP_TIMEOUT)
    if r.status_code != 200:
        raise HTTPException(status_code=401, detail="invalid session")
    return r.json()


@app.get("/health")
def health():
    return {"status": "ok", "service": "api", "db_ready": _ready.is_set()}


@app.post("/login")
def login(req: LoginRequest):
    if not _ready.is_set():
        raise HTTPException(status_code=503, detail="database not ready")
    with _db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT u.password_hash, u.role, coalesce(e.full_name, u.username)
               FROM app_users u LEFT JOIN employees e ON e.id = u.employee_id WHERE u.username = %s""",
            (req.username.strip().lower(),),
        )
        row = cur.fetchone()
    if not row or not seed.verify_password(req.password, row[0]):
        raise HTTPException(status_code=401, detail="wrong username or password")
    r = requests.post(f"{AUTH_URL}/issue", json={"username": req.username.strip().lower(), "name": row[2], "role": row[1]}, timeout=HTTP_TIMEOUT)
    r.raise_for_status()
    return r.json()


@app.get("/employees")
def directory(authorization: str | None = Header(default=None)):
    """The directory employees are allowed to see: no salary, no national ID."""
    _user_from_token(authorization)
    if _cache is not None:
        try:
            hit = _cache.get("acme:directory")
            if hit:
                return {"source": "cache", "employees": json.loads(hit)}
        except redis.RedisError:
            pass
    with _db() as conn, conn.cursor() as cur:
        cur.execute("SELECT emp_code, full_name, department, title, email FROM employees ORDER BY department, full_name")
        rows = [dict(zip(("emp_code", "name", "department", "title", "email"), r)) for r in cur.fetchall()]
    if _cache is not None:
        try:
            _cache.setex("acme:directory", 30, json.dumps(rows))
        except redis.RedisError:
            pass
    return {"source": "database", "employees": rows}


@app.get("/stats")
def stats(authorization: str | None = Header(default=None)):
    _user_from_token(authorization)
    with _db() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*), count(DISTINCT department) FROM employees")
        people, departments = cur.fetchone()
        cur.execute("SELECT ran_at, employees_processed FROM payroll_runs ORDER BY id DESC LIMIT 1")
        last = cur.fetchone()
    return {
        "employees": people,
        "departments": departments,
        "last_payroll_run": last[0].isoformat() if last else None,
        "payroll_processed": last[1] if last else 0,
    }
