from app import store
from app.attack_paths import blast_deltas
from app.discovery import build_discovery
from app.models import FlowCheck, Verdict


def _key(r: dict) -> tuple[str, str, int]:
    return r["source"], r["target"], r["port"]


def compute(rec_id: str, discovery=None) -> Verdict:
    runs = store.get_probe_runs(rec_id)
    enforcement = store.get_enforcement(rec_id)
    if "before" not in runs or "after" not in runs or enforcement is None:
        return Verdict(
            recommendation_id=rec_id,
            complete=False,
            contained=None,
            legitimate_traffic_preserved=None,
            prediction_agreement=None,
            checked_flows=0,
            mismatches=[],
            broken_legitimate=[],
            still_open=[],
            blast_radius=[],
            note="Needs an enforcement plus before and after test runs.",
        )

    before = {_key(r): r["reachable"] for r in runs["before"]["results"]}
    after = {_key(r): r["reachable"] for r in runs["after"]["results"]}
    predicted = {_key(p): p for p in enforcement["predicted"] if p["currently_reachable"] is not None}

    def check(k):
        return FlowCheck(
            source=k[0], target=k[1], port=k[2],
            before=before.get(k),
            predicted=predicted[k]["predicted_reachable"] if k in predicted else None,
            after=after.get(k),
        )

    keys = sorted(after)
    to_block = [k for k in keys if k in predicted and before.get(k) and not predicted[k]["predicted_reachable"]]
    still_open = [check(k) for k in to_block if after[k]]
    legit = [k for k in keys if k in predicted and predicted[k]["intended"] and before.get(k)]
    broken = [check(k) for k in legit if not after[k]]
    comparable = [k for k in keys if k in predicted]
    mismatches = [check(k) for k in comparable if predicted[k]["predicted_reachable"] != after[k]]

    discovery = discovery or build_discovery()
    edges_before = sorted({(s, t) for (s, t, _), ok in before.items() if ok})
    edges_after = sorted({(s, t) for (s, t, _), ok in after.items() if ok})

    return Verdict(
        recommendation_id=rec_id,
        complete=True,
        contained=(not still_open) if to_block else None,
        legitimate_traffic_preserved=not broken,
        prediction_agreement=(1 - len(mismatches) / len(comparable)) if comparable else None,
        checked_flows=len(comparable),
        mismatches=mismatches,
        broken_legitimate=broken,
        still_open=still_open,
        blast_radius=blast_deltas(discovery, edges_before, edges_after),
        note=f"{len(to_block)} unintended flow(s) targeted, {len(legit)} legitimate flow(s) checked.",
    )
