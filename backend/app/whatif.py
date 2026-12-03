from typing import Optional

from fastapi import HTTPException

from app.attack_paths import blast_deltas, check_attack_paths, edge_intent, flow_edge_intent, overlay_recon, reachable_edges
from app.models import AttackPathCheck, AttackRun, NetworkPolicyInfo, PredictedFlow, Recommendation, Snapshot, WhatIf
from app.policy_gen import build_policy, to_manifest
from app.simulator import merge_policies, predict


def predict_with_policies(proposed: list[NetworkPolicyInfo], snapshot: Snapshot) -> tuple[list[PredictedFlow], list[str]]:
    """What every flow in the lab would look like once `proposed` policies
    are applied on top of what is already in the cluster, plus any policy
    features the simulator could not evaluate with confidence while
    computing these specific flows. A policy can only take reachability
    away, so a flow that is unreachable today stays unreachable."""
    discovery = snapshot.discovery
    policies = merge_policies(discovery.network_policies, proposed)
    decisions = predict([(f.source, f.target, f.port) for f in snapshot.flows], policies, discovery)

    predicted = []
    unsupported: list[str] = []
    for f in snapshot.flows:
        allowed, reason, flow_unsupported = decisions[(f.source, f.target, f.port)]
        unsupported.extend(flow_unsupported)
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
    return predicted, sorted(set(unsupported))


def predict_after(rec: Recommendation, snapshot: Snapshot) -> tuple[NetworkPolicyInfo, list[PredictedFlow], list[str]]:
    """What every flow in the lab would look like once this recommendation's
    policy is applied, plus any policy features the simulator could not
    evaluate with confidence while computing these specific flows (a
    non-TCP port rule on a policy that actually selects one of the
    workloads involved, or a named port that couldn't be resolved)."""
    target = snapshot.discovery.workload(rec.target)
    if target is None:
        raise HTTPException(status_code=409, detail=f"Target {rec.target} no longer exists in the cluster")
    proposed = build_policy(target)
    predicted, unsupported = predict_with_policies([proposed], snapshot)
    return proposed, predicted, unsupported


def predicted_edge_intent(predicted: list[PredictedFlow]):
    """Reachable edges after a predicted change (internal flows only)."""
    return edge_intent((p.source, p.target, p.intended, p.predicted_reachable) for p in predicted if p.currently_reachable is not None)


def attack_path_checks(predicted: list[PredictedFlow], snapshot: Snapshot, foothold: str) -> list[AttackPathCheck]:
    """For each sensitive path from `foothold` in `snapshot`, does the
    predicted change close it?"""
    before = flow_edge_intent(snapshot.flows)
    return check_attack_paths(snapshot.discovery, foothold, before, predicted_edge_intent(predicted))


def broken_intended_flows(predicted: list[PredictedFlow]) -> list[PredictedFlow]:
    """Declared-legitimate flows the change would block: the what-if safety gate."""
    return [p for p in predicted if p.intended and not p.predicted_reachable]


def what_if(rec: Recommendation, snapshot: Snapshot, foothold: Optional[str] = None, run: Optional[AttackRun] = None) -> WhatIf:
    """Generic what-if for a recommendation. Given a simulated foothold
    (and optionally that foothold's recon run, whose observed direct reach
    replaces the probe matrix's for that one workload), also checks
    whether THIS recommendation closes each of THAT foothold's paths to
    sensitive workloads."""
    proposed, predicted, unsupported = predict_after(rec, snapshot)
    newly_blocked = [p for p in predicted if p.currently_reachable and not p.predicted_reachable]
    broken_intended = broken_intended_flows(predicted)
    after_edges = sorted({(p.source, p.target) for p in predicted if p.predicted_reachable and p.currently_reachable is not None})

    checks: list[AttackPathCheck] = []
    if foothold:
        attack_snap = overlay_recon(snapshot, run if run and run.foothold == foothold else None)
        _, attack_predicted, _ = predict_after(rec, attack_snap) if attack_snap is not snapshot else (None, predicted, None)
        checks = attack_path_checks(attack_predicted, attack_snap, foothold)

    from app.guardrails import impact  # late: guardrails builds on this module

    guard = impact(snapshot, predicted_edge_intent(predicted), unsupported)

    return WhatIf(
        recommendation_id=rec.id,
        policy=to_manifest(proposed),
        flows_into_target=[p for p in predicted if p.target == rec.target],
        newly_blocked=newly_blocked,
        broken_intended=broken_intended,
        safe=not broken_intended and not unsupported and not guard.breaks,
        unsupported_policies=unsupported,
        blast_radius=blast_deltas(snapshot.discovery, reachable_edges(snapshot.flows), after_edges),
        attack_foothold=foothold,
        attack_path_checks=checks,
        guardrails=guard,
    )
