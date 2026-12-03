from fastapi import HTTPException

from app import audit_log, change_lock, store
from app.models import Recommendation

# A rejected or rolled-back recommendation can be reconsidered.
APPROVABLE_FROM = {"pending", "rejected", "rolled_back"}
REJECTABLE_FROM = {"pending", "approved"}


def _get_or_404(rec_id: str) -> dict:
    rec = store.get_recommendation(rec_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"No recommendation '{rec_id}'")
    return rec


def _require_actor(actor: str) -> str:
    actor = (actor or "").strip()
    if not actor:
        raise HTTPException(status_code=400, detail="An approver name is required")
    return actor


def approve(rec_id: str, actor: str) -> Recommendation:
    with change_lock.exclusive(f"approving {rec_id}"):
        return approve_unlocked(rec_id, actor)


def approve_unlocked(rec_id: str, actor: str) -> Recommendation:
    """Caller must hold change_lock (used by approve-and-enforce)."""
    actor = _require_actor(actor)
    rec = _get_or_404(rec_id)
    if rec["status"] not in APPROVABLE_FROM:
        raise HTTPException(status_code=409, detail=f"'{rec_id}' is {rec['status']}; it can't be approved from that state")
    store.set_status(rec_id, "approved", actor)
    audit_log.record("approved", actor=actor, rec_id=rec_id, payload={"target": rec["target"], "allow": rec["allow"], "blocks": rec["blocks"]})
    return Recommendation(**store.get_recommendation(rec_id))


def reject(rec_id: str, actor: str) -> Recommendation:
    with change_lock.exclusive(f"rejecting {rec_id}"):
        actor = _require_actor(actor)
        rec = _get_or_404(rec_id)
        if rec["status"] not in REJECTABLE_FROM:
            raise HTTPException(status_code=409, detail=f"'{rec_id}' is {rec['status']}; it can't be rejected from that state")
        store.set_status(rec_id, "rejected", actor)
        audit_log.record("rejected", actor=actor, rec_id=rec_id, payload={"target": rec["target"]})
        return Recommendation(**store.get_recommendation(rec_id))
