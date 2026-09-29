"""Append-only, hash-chained audit trail.

Each event's hash is sha256(previous hash + canonical JSON of the event), so
editing or deleting any event breaks every hash after it, and verify()
points at the first broken one. Known limit: silently dropping events from
the *end* of the chain leaves a shorter chain that still verifies; the
evidence report prints the chain head at the time it was generated, which
is how a later truncation can be noticed (anchoring the head externally is
future work).
"""

import hashlib
import json

from app import store
from app.models import AuditEvent, ChainStatus

GENESIS = "0" * 64


def _canonical(body: dict) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)


def _hash(prev_hash: str, body: dict) -> str:
    return hashlib.sha256((prev_hash + _canonical(body)).encode("utf-8")).hexdigest()


def _body(ts: str, actor: str, action: str, rec_id: str | None, payload: dict) -> dict:
    return {"ts": ts, "actor": actor, "action": action, "rec_id": rec_id, "payload": payload}


def record(action: str, actor: str = "heracross", rec_id: str | None = None, payload: dict | None = None) -> AuditEvent:
    payload = json.loads(_canonical(payload or {}))  # normalise to what will be stored
    with store.transaction() as conn:
        last = conn.execute("SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = last["hash"] if last else GENESIS
        ts = store.now()
        digest = _hash(prev_hash, _body(ts, actor, action, rec_id, payload))
        cur = conn.execute(
            "INSERT INTO audit_events (ts, actor, action, rec_id, payload, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (ts, actor, action, rec_id, _canonical(payload), prev_hash, digest),
        )
        seq = cur.lastrowid
    return AuditEvent(seq=seq, ts=ts, actor=actor, action=action, rec_id=rec_id, payload=payload, prev_hash=prev_hash, hash=digest)


def _row_to_event(row) -> AuditEvent:
    d = dict(row)
    d["payload"] = json.loads(d["payload"])
    return AuditEvent(**d)


def events(rec_id: str | None = None, limit: int = 500) -> list[AuditEvent]:
    conn = store.connect()
    try:
        if rec_id:
            rows = conn.execute("SELECT * FROM audit_events WHERE rec_id = ? ORDER BY seq", (rec_id,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM (SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?) ORDER BY seq", (limit,)).fetchall()
    finally:
        conn.close()
    return [_row_to_event(r) for r in rows]


def verify() -> ChainStatus:
    conn = store.connect()
    try:
        rows = conn.execute("SELECT * FROM audit_events ORDER BY seq").fetchall()
    finally:
        conn.close()

    prev_hash = GENESIS
    for row in rows:
        if row["prev_hash"] != prev_hash:
            return ChainStatus(valid=False, events=len(rows), head=prev_hash, first_bad_seq=row["seq"], reason="link to previous event is broken (an event was removed or reordered)")
        payload = json.loads(row["payload"])
        expected = _hash(prev_hash, _body(row["ts"], row["actor"], row["action"], row["rec_id"], payload))
        if row["hash"] != expected:
            return ChainStatus(valid=False, events=len(rows), head=prev_hash, first_bad_seq=row["seq"], reason="event content does not match its hash (it was modified)")
        prev_hash = row["hash"]
    return ChainStatus(valid=True, events=len(rows), head=prev_hash, first_bad_seq=None, reason="all events verified")
