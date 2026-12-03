import hashlib
import json
import time

from fastapi import HTTPException
from kubernetes import client
from kubernetes.client.rest import ApiException

from app import approval, audit_log, canary, change_lock, guardrails, snapshot, store, testing, verdict
from app.discovery import build_discovery
from app.k8s_client import get_api_clients
from app.models import Recommendation
from app.policy_gen import MANAGED_BY_LABEL, to_manifest
from app.probe import probe_matrix, probe_pairs
from app.whatif import predict_after, predicted_edge_intent

SETTLE_TIMEOUT_S = 10

_SERVER_FIELDS = ("resourceVersion", "uid", "creationTimestamp", "managedFields", "generation", "annotations", "selfLink")


def _sha256(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def _read_existing(networking, name: str, namespace: str) -> dict | None:
    try:
        obj = networking.read_namespaced_network_policy(name, namespace)
    except ApiException as exc:
        if exc.status == 404:
            return None
        raise
    manifest = client.ApiClient().sanitize_for_serialization(obj)
    for field in _SERVER_FIELDS:
        manifest.get("metadata", {}).pop(field, None)
    manifest.pop("status", None)
    return manifest


def previous_for_rollback(existing: dict | None) -> dict | None:
    """What a rollback should restore. A policy Heracross itself created
    (e.g. left over from an earlier enforcement) is not the cluster's
    original state: restoring it would 'roll back' to the same block. Only
    a policy someone else wrote is worth restoring."""
    if existing and (existing.get("metadata", {}).get("labels") or {}).get(MANAGED_BY_LABEL) == "heracross":
        return None
    return existing


def _apply(networking, manifest: dict) -> None:
    name, namespace = manifest["metadata"]["name"], manifest["metadata"]["namespace"]
    try:
        networking.create_namespaced_network_policy(namespace, manifest)
    except ApiException as exc:
        if exc.status != 409:
            raise
        current = networking.read_namespaced_network_policy(name, namespace)
        body = json.loads(json.dumps(manifest))
        body["metadata"]["resourceVersion"] = current.metadata.resource_version
        networking.replace_namespaced_network_policy(name, namespace, body)


def _wait_until_blocked(expected_blocked: set[tuple[str, str, int]]) -> None:
    """Calico programs the dataplane asynchronously. Re-probe just the flows
    that should now be blocked until they are, or the timeout passes. The
    verdict is computed from a full probe afterwards either way, so waiting
    can't hide a policy that doesn't work -- it only avoids a false alarm
    from probing a few hundred milliseconds too early."""
    if not expected_blocked:
        return
    deadline = time.monotonic() + SETTLE_TIMEOUT_S
    while time.monotonic() < deadline:
        discovery = build_discovery()
        pairs = [(s, t, p) for s, t, p in probe_pairs(discovery) if (s.id, t.workload_id, p) in expected_blocked]
        if not any(r["reachable"] for r in probe_matrix(discovery, pairs).values()):
            return
        time.sleep(1)


def enforce(rec_id: str, actor: str) -> dict:
    with change_lock.exclusive(f"enforcing {rec_id}"):
        return _enforce(rec_id, actor)


def approve_and_enforce(rec_id: str, actor: str) -> dict:
    """One admin action, two audited steps: 'approved' then 'policy_enforced'.
    Held under one lock, so nothing can reject or re-enforce in between.
    If enforcement is refused (e.g. the simulator predicts a declared flow
    would break) the approval stands and the refusal is reported."""
    with change_lock.exclusive(f"approving and enforcing {rec_id}"):
        approval.approve_unlocked(rec_id, actor)
        return _enforce(rec_id, actor)


def _enforce(rec_id: str, actor: str) -> dict:
    # Checked inside the lock: a second click can no longer pass this check
    # while the first enforcement is still running.
    rec = store.get_recommendation(rec_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"No recommendation '{rec_id}'")
    if rec["status"] != "approved":
        raise HTTPException(
            status_code=409,
            detail=f"'{rec_id}' is {rec['status']}. An administrator must approve it before Heracross will enforce it.",
        )

    snap = snapshot.get_snapshot(refresh=True)
    proposed, predicted, unsupported = predict_after(Recommendation(**rec), snap)
    broken = [p for p in predicted if p.intended and not p.predicted_reachable]
    if broken:
        raise HTTPException(
            status_code=409,
            detail="Refusing to enforce: the simulator predicts this policy would block intended flows: "
            + ", ".join(f"{p.source}->{p.target}:{p.port}" for p in broken),
        )
    if unsupported:
        raise HTTPException(
            status_code=409,
            detail="Refusing to enforce: the simulator does not fully understand policy features in play here, "
            "so it cannot vouch for this prediction: " + "; ".join(unsupported),
        )
    # Guardrail gate: a change may not make any declared invariant that
    # holds today stop holding (e.g. a policy that replaces a stricter one).
    guard = guardrails.impact(snap, predicted_edge_intent(predicted), unsupported)
    if guard.breaks:
        raise HTTPException(
            status_code=409,
            detail="Refusing to enforce: the simulator predicts this policy would violate guardrail(s) that hold today: " + ", ".join(guard.breaks),
        )

    # Baseline captured immediately before the change, so 'before' can never
    # be stale or accidentally taken after a policy was already in place.
    # The snapshot above was probed fresh a moment ago, under the change
    # lock, so it *is* that baseline; probing everything again only cost time.
    testing.run_probe_run(
        rec_id,
        "before",
        {(f.source, f.target, f.port): {"reachable": f.reachable, "detail": f.detail} for f in snap.flows if f.reachable is not None},
    )

    # Canary baseline: is the business healthy *before* this change? Without
    # it, a failure afterwards couldn't be attributed to this policy.
    business_before = canary.business_check(snap.discovery)

    networking = get_api_clients()["networking"]
    manifest = to_manifest(proposed)
    existing = _read_existing(networking, manifest["metadata"]["name"], manifest["metadata"]["namespace"])
    previous = previous_for_rollback(existing)
    _apply(networking, manifest)

    store.save_enforcement(rec_id, manifest, previous, [p.model_dump() for p in predicted], actor)
    store.set_status(rec_id, "enforced", actor)
    audit_log.record(
        "policy_enforced",
        actor=actor,
        rec_id=rec_id,
        payload={
            "policy": manifest,
            "policy_sha256": _sha256(manifest),
            "replaced_existing": existing is not None,
            "restorable_previous": previous is not None,
            "guardrails_fixed": guard.fixes,
        },
    )
    snapshot.invalidate()

    _wait_until_blocked({(p.source, p.target, p.port) for p in predicted if p.currently_reachable and not p.predicted_reachable})
    testing.run_probe_run(rec_id, "after")

    result = verdict.compute(rec_id)
    audit_log.record(
        "verdict",
        rec_id=rec_id,
        payload={
            "contained": result.contained,
            "legitimate_traffic_preserved": result.legitimate_traffic_preserved,
            "prediction_agreement": result.prediction_agreement,
            "checked_flows": result.checked_flows,
        },
    )

    # Canary guard: the verdict proves the *network* behaves as predicted.
    # This proves the *business* still works, and undoes the change if not
    # (e.g. a dependency the declared intent never mentioned).
    guard = canary.after_enforce(rec_id, business_before, rollback=lambda reason: _rollback(rec_id, canary.ACTOR, reason))
    return {"policy": manifest, "verdict": result.model_dump(), "canary": guard}


def rollback(rec_id: str, actor: str) -> dict:
    with change_lock.exclusive(f"rolling back {rec_id}"):
        return _rollback(rec_id, actor)


def _rollback(rec_id: str, actor: str, reason: str | None = None) -> dict:
    actor = (actor or "").strip()
    if not actor:
        raise HTTPException(status_code=400, detail="An approver name is required to roll back")
    rec = store.get_recommendation(rec_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"No recommendation '{rec_id}'")
    enforcement = store.get_enforcement(rec_id)
    if rec["status"] != "enforced" or enforcement is None:
        raise HTTPException(status_code=409, detail=f"'{rec_id}' is {rec['status']}; only an enforced recommendation can be rolled back")

    networking = get_api_clients()["networking"]
    meta = enforcement["policy"]["metadata"]
    reopened = [] if reason else _guardrails_reopened(meta)
    # Records written before previous_for_rollback existed may hold
    # Heracross's own policy as "previous"; never restore that.
    previous = previous_for_rollback(enforcement["previous_policy"])
    if previous:
        _apply(networking, previous)
        action = "restored the policy that existed before enforcement"
    else:
        try:
            current = networking.read_namespaced_network_policy(meta["name"], meta["namespace"])
            if (current.metadata.labels or {}).get(MANAGED_BY_LABEL) == "heracross":
                networking.delete_namespaced_network_policy(meta["name"], meta["namespace"])
        except ApiException as exc:
            if exc.status != 404:
                raise
        action = "deleted the Heracross-managed policy"

    store.set_status(rec_id, "rolled_back", actor)
    payload = {"policy": meta["name"], "namespace": meta["namespace"], "action": action}
    if reason:
        payload["reason"] = reason
        payload["automatic"] = True
    if reopened:
        payload["guardrails_reopened"] = reopened
    audit_log.record("rolled_back", actor=actor, rec_id=rec_id, payload=payload)
    snapshot.invalidate()
    return {"status": "rolled_back", "action": action, "guardrails_reopened": reopened}


def _guardrails_reopened(meta: dict) -> list[str]:
    """Guardrails that hold now but are predicted to fail once this policy
    is gone. A rollback is the safety valve, so this never blocks it; it is
    recorded so the audit trail says what the rollback gave up. Automatic
    (canary) rollbacks skip it: they must not wait on a fresh probe."""
    try:
        snap = snapshot.get_snapshot()
        edges, unsupported = guardrails.edges_without(snap, meta["namespace"], meta["name"])
        return guardrails.impact(snap, edges, unsupported).breaks
    except Exception:  # never let reporting get in the way of undoing a change
        return []
