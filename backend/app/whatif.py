from fastapi import HTTPException

from app.attack_paths import blast_deltas, reachable_edges
from app.models import NetworkPolicyInfo, PredictedFlow, Recommendation, Snapshot, WhatIf
from app.policy_gen import build_policy, to_manifest
from app.simulator import merge_policies, predict


def predict_after(rec: Recommendation, snapshot: Snapshot) -> tuple[NetworkPolicyInfo, list[PredictedFlow]]:
    """What every flow in the lab would look like once this recommendation's
    policy is applied. A policy can only take reachability away, so a flow
    that is unreachable today stays unreachable in the prediction."""
    discovery = snapshot.discovery
    target = discovery.workload(rec.target)
    if target is None:
        raise HTTPException(status_code=409, detail=f"Target {rec.target} no longer exists in the cluster")

    proposed = build_policy(target)
    policies = merge_policies(discovery.network_policies, [proposed])
    decisions = predict([(f.source, f.target, f.port) for f in snapshot.flows], policies, discovery)

    predicted = []
    for f in snapshot.flows:
        allowed, reason = decisions[(f.source, f.target, f.port)]
        reachable = allowed if f.reachable is None else (f.reachable and allowed)
        predicted.append(
            PredictedFlow(
                source=f.source,
                target=f.target,
                port=f.port,
                intended=f.intended,
                currently_reachable=f.reachable,
                predicted_reachable=reachable,
                reason=reason,
            )
        )
    return proposed, predicted


def what_if(rec: Recommendation, snapshot: Snapshot) -> WhatIf:
    proposed, predicted = predict_after(rec, snapshot)
    newly_blocked = [p for p in predicted if p.currently_reachable and not p.predicted_reachable]
    broken_intended = [p for p in predicted if p.intended and not p.predicted_reachable]
    after_edges = sorted({(p.source, p.target) for p in predicted if p.predicted_reachable and p.currently_reachable is not None})
    return WhatIf(
        recommendation_id=rec.id,
        policy=to_manifest(proposed),
        flows_into_target=[p for p in predicted if p.target == rec.target],
        newly_blocked=newly_blocked,
        broken_intended=broken_intended,
        safe=not broken_intended,
        blast_radius=blast_deltas(snapshot.discovery, reachable_edges(snapshot.flows), after_edges),
    )
