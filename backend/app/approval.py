from fastapi import HTTPException

from app import store
from app.models import Recommendation


def _get_pending_or_raise(rec_id: str) -> dict:
    row = store.get_recommendation(rec_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"No recommendation with id '{rec_id}'")
    if row["status"] != "pending":
        raise HTTPException(
            status_code=409,
            detail=f"Recommendation '{rec_id}' is already '{row['status']}', not pending",
        )
    return row


def approve(rec_id: str, approver: str) -> Recommendation:
    _get_pending_or_raise(rec_id)
    store.set_status(rec_id, "approved", approver)
    return Recommendation(**store.parse_reasons(store.get_recommendation(rec_id)))


def reject(rec_id: str, approver: str) -> Recommendation:
    _get_pending_or_raise(rec_id)
    store.set_status(rec_id, "rejected", approver)
    return Recommendation(**store.parse_reasons(store.get_recommendation(rec_id)))
