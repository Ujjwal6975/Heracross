"""Links a SIMULATED attack to the containment that would stop it.

Given a foothold (and, if available, its simulated recon run), find every
lateral-movement path to a sensitive workload, work out which existing
least-privilege recommendations would cut those paths, and prove it with
the what-if simulator rather than assuming it: each candidate is checked
path by path, and the smallest set that closes everything closable is
checked again as a combination.

Pure computation over reachability already observed (probe matrix, recon)
plus the simulator; nothing here touches the cluster. Approval and
enforcement stay in the existing approval.py / enforcement.py flow.
"""

from typing import Optional

from app import audit_log
from app.attack_paths import flow_edge_intent, lateral_paths, overlay_recon, path_is_contained, unintended_on_routes
from app.models import AttackPathCheck, AttackRun, ContainmentCandidate, ContainmentPlan, Recommendation, Snapshot
from app.policy_gen import build_policy
from app.recommend import build_recommendation, recommendation_id
from app.risk import assess
from app.whatif import attack_path_checks, predict_with_policies, what_if

# Audit actions after which an older recon run no longer describes the
# cluster (a policy was applied or removed since it ran).
POLICY_CHANGES = ("policy_enforced", "rolled_back")


def current_recon(run: Optional[AttackRun]) -> Optional[AttackRun]:
    """The run, unless a policy changed after it started (then its view of
    the foothold's direct reach is stale and the probe matrix is used)."""
    if run is None:
        return None
    changed = any(e.action in POLICY_CHANGES and e.ts > run.started_at for e in audit_log.events())
    return None if changed else run


def evidence_note(snapshot: Snapshot, foothold: str, run: Optional[AttackRun]) -> str:
    if run is not None:
        return (
            f"Direct reach from the live simulated recon run from {foothold} at {run.started_at} "
            f"({run.reached}/{run.total} services reached); further hops from the controlled probe matrix at {snapshot.generated_at}."
        )
    return f"Modelled from the controlled probe matrix at {snapshot.generated_at}; no current simulated recon run from {foothold}."


def candidate_targets(snapshot: Snapshot, foothold: str) -> list[str]:
    """Workloads whose ingress policy could cut a route from the foothold to
    a sensitive workload: the destination of every unintended edge on any
    such route, nearest the sensitive target first."""
    edges = flow_edge_intent(snapshot.flows)
    out: list[str] = []
    for path in lateral_paths(snapshot.discovery, edges, foothold):
        dests = {v for _, v in unintended_on_routes(edges, foothold, path.target)}
        for v in sorted(dests, key=lambda v: (v != path.target, v)):
            if v not in out:
                out.append(v)
    return out


def combined_checks(snapshot: Snapshot, foothold: str, targets: list[str]) -> list[AttackPathCheck]:
    """Predicted effect on the foothold's paths of enforcing the
    recommendations for all `targets` together."""
    policies = [build_policy(snapshot.discovery.workload(t)) for t in targets if snapshot.discovery.workload(t)]
    predicted, _ = predict_with_policies(policies, snapshot)
    return attack_path_checks(predicted, snapshot, foothold)


def _contained(checks: list[AttackPathCheck]) -> set[str]:
    return {c.target for c in checks if path_is_contained(c)}


def plan(snapshot: Snapshot, foothold: str, run: Optional[AttackRun] = None, stored: Optional[dict[str, dict]] = None) -> ContainmentPlan:
    run = run if run is not None and run.foothold == foothold else None
    snap = overlay_recon(snapshot, run)
    stored = stored or {}
    paths = lateral_paths(snap.discovery, flow_edge_intent(snap.flows), foothold)
    findings = assess(snap)

    candidates: list[ContainmentCandidate] = []
    for target in candidate_targets(snap, foothold):
        target_findings = [f for f in findings if f.target == target]
        if not target_findings:
            continue
        rec_id = recommendation_id(target)
        persisted = rec_id in stored
        rec = (
            Recommendation(**stored[rec_id])
            if persisted
            else Recommendation(**build_recommendation(target, target_findings), status="pending", created_at=snap.generated_at, updated_at=snap.generated_at)
        )
        w = what_if(rec, snapshot, foothold, run)
        candidates.append(
            ContainmentCandidate(
                recommendation_id=rec.id,
                target=target,
                status=rec.status,
                persisted=persisted,
                action=rec.action,
                closes=[c.target for c in w.attack_path_checks if path_is_contained(c) and c.path_closed],
                checks=w.attack_path_checks,
                safe=w.safe,
                broken_intended=[f"{p.source}->{p.target}:{p.port}" for p in w.broken_intended],
                unsupported=w.unsupported_policies,
            )
        )

    # Smallest set of SAFE candidates that contains as much as all of them
    # together: start from all, drop any whose removal loses nothing.
    usable = sorted((c for c in candidates if c.safe), key=lambda c: (-len(c.closes), c.recommendation_id))
    goal = _contained(combined_checks(snap, foothold, [c.target for c in usable]))
    chosen = list(usable)
    for c in reversed(usable):
        trial = [x for x in chosen if x is not c]
        if goal <= _contained(combined_checks(snap, foothold, [x.target for x in trial])):
            chosen = trial
    final = combined_checks(snap, foothold, [c.target for c in chosen])
    chosen_ids = {c.recommendation_id for c in chosen}
    # Report only candidates that matter for this incident: those that close
    # a path on their own, are part of the chosen set, or were refused by
    # the what-if safety gate (so the operator sees why they're missing).
    relevant = [c for c in candidates if c.closes or c.recommendation_id in chosen_ids or not c.safe]

    return ContainmentPlan(
        foothold=foothold,
        evidence=evidence_note(snapshot, foothold, run),
        recon_started_at=run.started_at if run else None,
        paths=paths,
        candidates=relevant,
        recommended=[c.recommendation_id for c in chosen],
        combined_checks=final,
        not_closable=[c.target for c in final if not path_is_contained(c)],
    )
