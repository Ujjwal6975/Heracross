import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "heracross.db"


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS recommendations (
                id TEXT PRIMARY KEY,
                namespace TEXT NOT NULL,
                source TEXT NOT NULL,
                target TEXT NOT NULL,
                score INTEGER NOT NULL,
                reasons TEXT NOT NULL,
                action TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                decided_at TEXT,
                decided_by TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS test_results (
                rec_id TEXT NOT NULL,
                stage TEXT NOT NULL,
                results TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                PRIMARY KEY (rec_id, stage)
            )
            """
        )


def ensure_recommendation(
    rec_id: str,
    namespace: str,
    source: str,
    target: str,
    score: int,
    reasons: list[str],
    action: str,
) -> None:
    """Insert a recommendation if it's new. Never overwrites an existing row,
    so a re-run of discovery/risk assessment can't silently clobber an
    admin's earlier approve/reject decision."""
    with _connect() as conn:
        existing = conn.execute(
            "SELECT id FROM recommendations WHERE id = ?", (rec_id,)
        ).fetchone()
        if existing is None:
            conn.execute(
                """
                INSERT INTO recommendations
                    (id, namespace, source, target, score, reasons, action, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    rec_id,
                    namespace,
                    source,
                    target,
                    score,
                    json.dumps(reasons),
                    action,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )


def list_recommendations(namespace: str) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM recommendations WHERE namespace = ? ORDER BY created_at",
            (namespace,),
        ).fetchall()
        return [dict(row) for row in rows]


def parse_reasons(row: dict) -> dict:
    return {**row, "reasons": json.loads(row["reasons"])}


def get_recommendation(rec_id: str) -> dict | None:
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM recommendations WHERE id = ?", (rec_id,)
        ).fetchone()
        return dict(row) if row else None


def set_status(rec_id: str, status: str, decided_by: str) -> None:
    with _connect() as conn:
        conn.execute(
            "UPDATE recommendations SET status = ?, decided_at = ?, decided_by = ? WHERE id = ?",
            (status, datetime.now(timezone.utc).isoformat(), decided_by, rec_id),
        )


def save_test_result(rec_id: str, stage: str, results: dict) -> None:
    with _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO test_results (rec_id, stage, results, recorded_at) VALUES (?, ?, ?, ?)",
            (rec_id, stage, json.dumps(results), datetime.now(timezone.utc).isoformat()),
        )


def get_test_results(rec_id: str) -> dict:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT stage, results, recorded_at FROM test_results WHERE rec_id = ?",
            (rec_id,),
        ).fetchall()
        return {
            row["stage"]: {"results": json.loads(row["results"]), "recorded_at": row["recorded_at"]}
            for row in rows
        }


init_db()
