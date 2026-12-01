"""Incident reconstruction for a SIMULATED compromise.

Ties the whole story together as one timeline, using only evidence Heracross
already holds: simulated compromise of a foothold -> its live (read-only)
recon run -> lateral-movement paths to sensitive workloads -> the
containment recommendation that closes them (what-if verified) -> the
administrator's approval -> enforcement -> re-verification (verdict.py's
before/after probe matrix + blast-radius deltas, the observed path checks,
and any recon re-run from the same foothold afterwards).

Read-only: it runs no scans or probes of its own and changes nothing.
"""

from typing import Optional

from fastapi import HTTPException

from app import attack, audit_log, containment, store, verdict
from app.attack_paths import SENSITIVITY_WEIGHT, check_attack_paths, flow_edge_intent, overlay_recon, path_is_contained
from app.models import (
    AttackRun,
    AuditEvent,
    IncidentReconstruction,
    IncidentStage,
    Recommendation,
    Snapshot,
)
from app.snapshot import build_flows


def _probe_snapshot(snapshot: Snapshot, probe_run: dict, drop_policy: Optional[dict] = None) -> Snapshot:
    """A Snapshot rebuilt from a stored probe run (the real lab matrix at
    that moment). `drop_policy` removes the Heracross policy an enforcement
    created, so predictions for the 'before' state don't already include it."""
    results = {(r["source"], r["target"], r["port"]): {"reachable": r["reachable"], "detail": r.get("detail", "")} for r in probe_run["results"]}
    discovery = snapshot.discovery
    if drop_policy is not None:
        meta = drop_policy["metadata"]
        discovery = discovery.model_copy(
            update={"network_policies": [p for p in discovery.network_policies if (p.namespace, p.name) != (meta["namespace"], meta["name"])]}
        )
    return Snapshot(generated_at=probe_run["recorded_at"], duration_ms=0, discovery=discovery, flows=build_flows(discovery, results))


def _relevant_enforcement(snapshot: Snapshot, foothold: str, recs: dict[str, dict]) -> Optional[tuple[str, dict]]:
    """The most recent enforcement whose target was a containment candidate
    for this foothold at the time it was enforced."""
    best = None
    for rec_id in recs:
        enf = store.get_enforcement(rec_id)
        runs = store.get_probe_runs(rec_id)
        if enf is None or "before" not in runs:
            continue
        before = _probe_snapshot(snapshot, runs["before"], enf["policy"] if not enf["previous_policy"] else None)
        if recs[rec_id]["target"] in containment.candidate_targets(before, foothold):
            if best is None or enf["enforced_at"] > best[1]["enforced_at"]:
                best = (rec_id, enf)
    return best


def _focus(plan) -> Optional[str]:
    """Without an enforcement to anchor on, the incident follows the
    recommended containment that closes the most sensitive path, preferring
    one an administrator has already approved."""
    by_id = {c.recommendation_id: c for c in plan.candidates}
    sensitivity = {p.target: SENSITIVITY_WEIGHT.get(p.sensitivity, 1) for p in plan.paths}

    def rank(rec_id):
        c = by_id[rec_id]
        return (-max((sensitivity.get(t, 0) for t in c.closes), default=0), c.status != "approved", rec_id)

    return min(plan.recommended, key=rank) if plan.recommended else None


def _stage(step, key, title, status, summary, at=None) -> IncidentStage:
    return IncidentStage(step=step, key=key, title=title, status=status, at=at, summary=summary)


def build(foothold: str, snapshot: Snapshot, rec_id: Optional[str] = None) -> IncidentReconstruction:
    workload = snapshot.discovery.workload(foothold)
    if workload is None:
        raise HTTPException(status_code=404, detail=f"No lab workload '{foothold}'")
    recs = {r["id"]: r for r in store.list_recommendations()}
    if rec_id is not None and rec_id not in recs:
        raise HTTPException(status_code=404, detail=f"No recommendation '{rec_id}'")
    runs = attack.runs_for(foothold)
    caveats: list[str] = []

    # Which containment is this incident about, and what did the lab look
    # like before it? An enforced one gives us real before/after evidence.
    if rec_id is not None:
        enf = store.get_enforcement(rec_id)
        primary = (rec_id, enf) if enf else None
    else:
        primary = _relevant_enforcement(snapshot, foothold, recs)

    enforcement = primary[1] if primary else None
    probe_runs = store.get_probe_runs(primary[0]) if primary else {}
    if enforcement and "before" in probe_runs:
        before_snap = _probe_snapshot(snapshot, probe_runs["before"], enforcement["policy"] if not enforcement["previous_policy"] else None)
        if enforcement["previous_policy"]:
            caveats.append("The enforced policy replaced an existing one; 'before' predictions are evaluated against the current policy set.")
        earlier = [r for r in runs if r.started_at <= enforcement["enforced_at"]]
        later = [r for r in runs if r.started_at > enforcement["enforced_at"]]
        recon_run: Optional[AttackRun] = earlier[-1] if earlier else None
        reverify_run: Optional[AttackRun] = later[-1] if later else None
    else:
        before_snap = snapshot
        recon_run = containment.current_recon(runs[-1]) if runs else None
        reverify_run = None
        if runs and recon_run is None:
            caveats.append("The latest recon run predates a policy change, so the foothold's reach is taken from the probe matrix instead.")

    plan = containment.plan(before_snap, foothold, recon_run, recs)
    chosen_id = rec_id or (primary[0] if primary else _focus(plan))
    recommendation = Recommendation(**recs[chosen_id]) if chosen_id in recs else None
    if chosen_id and recommendation is None:
        caveats.append(f"{chosen_id} was generated for this incident but is not in the recommendation store yet; refresh recommendations to approve it.")

    events = audit_log.events(chosen_id) if chosen_id else []
    approvals = [e for e in events if e.action == "approved" and (enforcement is None or e.ts <= enforcement["enforced_at"])]
    approval: Optional[AuditEvent] = approvals[-1] if approvals else None

    v = verdict.compute(chosen_id, discovery=snapshot.discovery) if enforcement else None
    observed = []
    if enforcement and "after" in probe_runs:
        after_snap = overlay_recon(_probe_snapshot(snapshot, probe_runs["after"]), reverify_run)
        observed = check_attack_paths(
            snapshot.discovery, foothold, flow_edge_intent(overlay_recon(before_snap, recon_run).flows), flow_edge_intent(after_snap.flows)
        )

    recon_events = [e for e in audit_log.events() if e.action == "attack_recon" and e.payload.get("foothold") == foothold]
    audit_events = sorted({e.seq: e for e in recon_events + events}.values(), key=lambda e: e.seq)

    # ---------- timeline ----------
    exposure = "internet-exposed" if workload.internet_exposed else "internal"
    timeline = [
        _stage(
            1, "compromise", "Simulated compromise", "done",
            f"SIMULATED foothold on {foothold} ({workload.zone} zone, {exposure}). No workload was actually compromised.",
            recon_run.started_at if recon_run else before_snap.generated_at,
        )
    ]
    if recon_run:
        sens = ", ".join(recon_run.sensitive_reached) or "none"
        timeline.append(_stage(2, "recon", "Live recon from the foothold (read-only)", "done",
                               f"{recon_run.reached} of {recon_run.total} services reachable; sensitive reached: {sens}.", recon_run.finished_at))
    else:
        timeline.append(_stage(2, "recon", "Live recon from the foothold (read-only)", "skipped",
                               "No usable recon run from this foothold; direct reach is modelled from the controlled probe matrix."))

    direct = sum(p.kind == "direct" for p in plan.paths)
    timeline.append(_stage(3, "paths", "Lateral-movement paths to sensitive workloads", "attention" if plan.paths else "done",
                           f"{len(plan.paths)} path(s): {direct} direct, {len(plan.paths) - direct} transitive."
                           + (" Targets: " + ", ".join(p.target for p in plan.paths) + "." if plan.paths else "")))

    cand = next((c for c in plan.candidates if c.recommendation_id == chosen_id), None)
    if chosen_id:
        closes = ", ".join(cand.closes) if cand and cand.closes else "no path on its own"
        others = [r for r in plan.recommended if r != chosen_id]
        timeline.append(_stage(4, "containment", "Containment recommendation (what-if verified)", "done",
                               f"{chosen_id} closes: {closes}."
                               + (f" Also recommended for full containment: {', '.join(others)}." if others else "")
                               + ("" if cand is None or cand.safe else " The what-if gate marks it UNSAFE.")))
    else:
        timeline.append(_stage(4, "containment", "Containment recommendation (what-if verified)", "skipped",
                               "No policy-fixable path: every remaining route uses declared-legitimate flows only."))

    if approval:
        timeline.append(_stage(5, "approval", "Administrator approval", "done", f"Approved by {approval.actor}.", approval.ts))
    else:
        timeline.append(_stage(5, "approval", "Administrator approval", "pending" if chosen_id else "skipped",
                               "Awaiting an administrator's explicit approval." if chosen_id else "Nothing to approve."))

    if enforcement:
        rolled = recommendation is not None and recommendation.status == "rolled_back"
        timeline.append(_stage(6, "enforcement", "Enforcement", "attention" if rolled else "done",
                               f"NetworkPolicy {enforcement['policy']['metadata']['name']} applied by {enforcement['enforced_by']}."
                               + (" It has since been ROLLED BACK." if rolled else ""), enforcement["enforced_at"]))
    else:
        timeline.append(_stage(6, "enforcement", "Enforcement", "pending" if chosen_id else "skipped", "Not enforced yet."))

    if v is not None and v.complete:
        # Judge this enforcement on the paths it was meant to close (or, for
        # a rec that closes nothing alone, every path); list the rest.
        aimed = set(cand.closes) if cand and cand.closes else {c.target for c in observed}
        targeted = [c for c in observed if c.target in aimed]
        contained = [c for c in targeted if path_is_contained(c)]
        still_open = [c.target for c in observed if c.target not in aimed and not path_is_contained(c)]
        ok = v.contained is not False and v.legitimate_traffic_preserved and len(contained) == len(targeted)
        agreement = f"{v.prediction_agreement:.0%}" if v.prediction_agreement is not None else "n/a"
        summary = (f"Observed: {len(contained)}/{len(targeted)} targeted attack path(s) contained; risky flows contained: {v.contained}; "
                   f"legitimate traffic preserved: {v.legitimate_traffic_preserved}; prediction agreement {agreement}.")
        if still_open:
            summary += f" Still exposed, outside this recommendation's scope: {', '.join(still_open)}."
        if reverify_run:
            summary += f" Recon re-run from {foothold} reached {reverify_run.reached}/{reverify_run.total} (sensitive: {', '.join(reverify_run.sensitive_reached) or 'none'})."
        else:
            summary += f" Re-run the simulated recon from {foothold} to show the deflection live."
        timeline.append(_stage(7, "reverification", "Re-verification", "done" if ok else "attention", summary,
                               reverify_run.finished_at if reverify_run else probe_runs.get("after", {}).get("recorded_at")))
    else:
        timeline.append(_stage(7, "reverification", "Re-verification", "pending" if chosen_id else "skipped",
                               "Needs enforcement plus before/after probe runs."))

    return IncidentReconstruction(
        foothold=foothold,
        generated_at=store.now(),
        timeline=timeline,
        recon_run=recon_run,
        containment=plan,
        recommendation=recommendation,
        approval=approval,
        enforcement={k: enforcement[k] for k in ("policy", "enforced_at", "enforced_by")} if enforcement else None,
        verdict=v,
        observed_checks=observed,
        reverification_run=reverify_run,
        audit_events=audit_events,
        chain=audit_log.verify(),
        caveats=caveats,
    )
