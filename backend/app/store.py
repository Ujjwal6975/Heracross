import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(os.environ.get("HX_DB_PATH", Path(__file__).resolve().parent.parent / "heracross.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS recommendations (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    action TEXT NOT NULL,
    allow TEXT NOT NULL,
    blocks TEXT NOT NULL,
    findings TEXT NOT NULL,
    max_severity TEXT NOT NULL,
    score INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    decided_by TEXT,
    decided_at TEXT
);
CREATE TABLE IF NOT EXISTS enforcements (
    rec_id TEXT PRIMARY KEY,
    policy TEXT NOT NULL,
    previous_policy TEXT,
    predicted TEXT NOT NULL,
    enforced_at TEXT NOT NULL,
    enforced_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS probe_runs (
    rec_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    results TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (rec_id, stage)
);
CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    rec_id TEXT,
    payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attack_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    foothold TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    run TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS canary_results (
    rec_id TEXT PRIMARY KEY,
    result TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_sha256 TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at REAL NOT NULL
);
"""

_schema_ready_for: Path | None = None


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect() -> sqlite3.Connection:
    global _schema_ready_for
    conn = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    if _schema_ready_for != DB_PATH:
        conn.executescript(SCHEMA)
        _schema_ready_for = DB_PATH
    return conn


@contextmanager
def transaction():
    """BEGIN IMMEDIATE takes the write lock up front, so concurrent writers
    (request threads, the drift monitor) queue instead of interleaving."""
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def _rec_row(row) -> dict:
    d = dict(row)
    for key in ("allow", "blocks", "findings"):
        d[key] = json.loads(d[key])
    return d


def upsert_recommendation(rec: dict) -> None:
    """New recommendations are inserted as pending. One that isn't active
    (pending, rejected or rolled back) gets its findings and allow-list
    refreshed, so reconsidering it uses the current intent. An approved or
    enforced one is left exactly as the admin decided it."""
    with transaction() as conn:
        existing = conn.execute("SELECT status FROM recommendations WHERE id = ?", (rec["id"],)).fetchone()
        payload = (
            rec["action"],
            json.dumps(rec["allow"]),
            json.dumps(rec["blocks"]),
            json.dumps(rec["findings"]),
            rec["max_severity"],
            rec["score"],
            now(),
        )
        if existing is None:
            conn.execute(
                """INSERT INTO recommendations
                   (action, allow, blocks, findings, max_severity, score, updated_at, id, target, status, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)""",
                payload + (rec["id"], rec["target"], now()),
            )
        elif existing["status"] in ("pending", "rejected", "rolled_back"):
            conn.execute(
                """UPDATE recommendations SET action=?, allow=?, blocks=?, findings=?, max_severity=?, score=?, updated_at=?
                   WHERE id=?""",
                payload + (rec["id"],),
            )


def list_recommendations() -> list[dict]:
    conn = connect()
    try:
        rows = conn.execute("SELECT * FROM recommendations ORDER BY score DESC, id").fetchall()
        return [_rec_row(r) for r in rows]
    finally:
        conn.close()


def get_recommendation(rec_id: str) -> dict | None:
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM recommendations WHERE id = ?", (rec_id,)).fetchone()
        return _rec_row(row) if row else None
    finally:
        conn.close()


def set_status(rec_id: str, status: str, actor: str) -> None:
    with transaction() as conn:
        conn.execute(
            "UPDATE recommendations SET status=?, decided_by=?, decided_at=?, updated_at=? WHERE id=?",
            (status, actor, now(), now(), rec_id),
        )


def save_enforcement(rec_id: str, policy: dict, previous: dict | None, predicted: list[dict], actor: str) -> None:
    with transaction() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO enforcements (rec_id, policy, previous_policy, predicted, enforced_at, enforced_by) VALUES (?, ?, ?, ?, ?, ?)",
            (rec_id, json.dumps(policy), json.dumps(previous) if previous else None, json.dumps(predicted), now(), actor),
        )


def get_enforcement(rec_id: str) -> dict | None:
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM enforcements WHERE rec_id = ?", (rec_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        return None
    d = dict(row)
    d["policy"] = json.loads(d["policy"])
    d["previous_policy"] = json.loads(d["previous_policy"]) if d["previous_policy"] else None
    d["predicted"] = json.loads(d["predicted"])
    return d


def active_enforcements() -> list[dict]:
    conn = connect()
    try:
        rows = conn.execute(
            """SELECT e.rec_id FROM enforcements e JOIN recommendations r ON r.id = e.rec_id
               WHERE r.status = 'enforced'"""
        ).fetchall()
    finally:
        conn.close()
    return [get_enforcement(r["rec_id"]) for r in rows]


def save_probe_run(rec_id: str, stage: str, results: list[dict]) -> str:
    recorded_at = now()
    with transaction() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO probe_runs (rec_id, stage, results, recorded_at) VALUES (?, ?, ?, ?)",
            (rec_id, stage, json.dumps(results), recorded_at),
        )
    return recorded_at


def save_attack_run(foothold: str, started_at: str, finished_at: str, run: dict) -> None:
    with transaction() as conn:
        conn.execute(
            "INSERT INTO attack_runs (foothold, started_at, finished_at, run) VALUES (?, ?, ?, ?)",
            (foothold, started_at, finished_at, json.dumps(run)),
        )


def list_attack_runs(foothold: str | None = None) -> list[dict]:
    """Persisted simulated-recon runs, oldest first."""
    conn = connect()
    try:
        if foothold:
            rows = conn.execute("SELECT run FROM attack_runs WHERE foothold = ? ORDER BY id", (foothold,)).fetchall()
        else:
            rows = conn.execute("SELECT run FROM attack_runs ORDER BY id").fetchall()
    finally:
        conn.close()
    return [json.loads(r["run"]) for r in rows]


def get_setting(key: str, default=None):
    conn = connect()
    try:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    finally:
        conn.close()
    return json.loads(row["value"]) if row else default


def set_setting(key: str, value) -> None:
    with transaction() as conn:
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, json.dumps(value)))


def save_canary(rec_id: str, result: dict) -> None:
    with transaction() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO canary_results (rec_id, result, recorded_at) VALUES (?, ?, ?)",
            (rec_id, json.dumps(result), now()),
        )


def get_canary(rec_id: str) -> dict | None:
    conn = connect()
    try:
        row = conn.execute("SELECT result FROM canary_results WHERE rec_id = ?", (rec_id,)).fetchone()
    finally:
        conn.close()
    return json.loads(row["result"]) if row else None


def get_probe_runs(rec_id: str) -> dict[str, dict]:
    conn = connect()
    try:
        rows = conn.execute("SELECT * FROM probe_runs WHERE rec_id = ?", (rec_id,)).fetchall()
    finally:
        conn.close()
    return {r["stage"]: {"stage": r["stage"], "recorded_at": r["recorded_at"], "results": json.loads(r["results"])} for r in rows}
