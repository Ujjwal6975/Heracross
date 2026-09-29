from fastapi import HTTPException

from app import store
from app.models import Recommendation
from app.policy_gen import build_network_policy


def _compute_verdict(recommendation_row: dict, test_results: dict) -> dict:
    if "before" not in test_results or "after" not in test_results:
        return {
            "contained": None,
            "legitimate_traffic_preserved": None,
            "note": "before and after tests must both be recorded to compute a verdict",
        }

    edge_key = f"{recommendation_row['source']}->{recommendation_row['target']}"
    before = test_results["before"]["results"]
    after = test_results["after"]["results"]

    contained = (
        before.get(edge_key, {}).get("reachable") is True
        and after.get(edge_key, {}).get("reachable") is False
    )

    legitimate_traffic_preserved = all(
        after.get(key, {}).get("reachable") == before.get(key, {}).get("reachable")
        for key in before
        if key != edge_key
    )

    return {"contained": contained, "legitimate_traffic_preserved": legitimate_traffic_preserved}


def build_audit_record(namespace: str, rec_id: str) -> dict:
    row = store.get_recommendation(rec_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"No recommendation with id '{rec_id}'")

    recommendation = Recommendation(**store.parse_reasons(row))
    test_results = store.get_test_results(rec_id)

    generated_policy = None
    if recommendation.status in ("approved", "enforced"):
        generated_policy = build_network_policy(namespace, recommendation)

    return {
        "recommendation": recommendation.model_dump(),
        "generated_policy": generated_policy,
        "test_results": test_results,
        "verdict": _compute_verdict(row, test_results),
    }
