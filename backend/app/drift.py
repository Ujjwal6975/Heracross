"""Continuous drift monitoring. Enforcement is only useful if it stays in
place, so a background thread periodically checks:

  * policy-missing / policy-modified: an enforced policy was deleted or
    edited outside Heracross
  * containment-lost: a flow that enforcement blocked is reachable again
  * new-risky-flow: a high/critical unintended flow appeared that wasn't
    there when monitoring started (or when alerts were last acknowledged)

New and resolved alerts are written to the audit chain. The monitor only
reports; it never changes the cluster.
"""

import json
import logging
import os
import threading

from kubernetes import client
from kubernetes.client.rest import ApiException
from pydantic import BaseModel

from app import audit_log, snapshot, store
from app.k8s_client import get_api_clients
from app.risk import assess

INTERVAL_S = int(os.environ.get("HX_DRIFT_INTERVAL", "30"))
ALERT_SEVERITIES = {"critical", "high"}

log = logging.getLogger("heracross.drift")


class DriftAlert(BaseModel):
    key: str
    kind: str
    message: str
    rec_id: str | None
    detected_at: str


class DriftStatus(BaseModel):
    running: bool
    interval_s: int
    last_check: str | None
    last_error: str | None
    alerts: list[DriftAlert]


_lock = threading.Lock()
_alerts: dict[str, DriftAlert] = {}
_baseline: set[tuple[str, str, int]] | None = None
_last_check: str | None = None
_last_error: str | None = None
_stop = threading.Event()
_thread: threading.Thread | None = None


def _canonical(obj) -> str:
    def clean(v):
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items() if x not in (None, [], {})}
        if isinstance(v, list):
            return [clean(x) for x in v]
        return v

    return json.dumps(clean(obj), sort_keys=True)


def _policy_alerts(networking) -> dict[str, DriftAlert]:
    found = {}
    for enf in store.active_enforcements():
        meta = enf["policy"]["metadata"]
        key_base = f"{meta['namespace']}/{meta['name']}"
        try:
            live = networking.read_namespaced_network_policy(meta["name"], meta["namespace"])
        except ApiException as exc:
            if exc.status != 404:
                raise
            found[f"policy-missing:{key_base}"] = DriftAlert(
                key=f"policy-missing:{key_base}",
                kind="policy-missing",
                message=f"Enforced policy {key_base} no longer exists in the cluster",
                rec_id=enf["rec_id"],
                detected_at=store.now(),
            )
            continue
        live_spec = client.ApiClient().sanitize_for_serialization(live).get("spec", {})
        if _canonical(live_spec) != _canonical(enf["policy"]["spec"]):
            found[f"policy-modified:{key_base}"] = DriftAlert(
                key=f"policy-modified:{key_base}",
                kind="policy-modified",
                message=f"Policy {key_base} was changed outside Heracross",
                rec_id=enf["rec_id"],
                detected_at=store.now(),
            )
    return found


def _flow_alerts(snap) -> tuple[dict[str, DriftAlert], set[tuple[str, str, int]]]:
    global _baseline
    found = {}
    reachable = {(f.source, f.target, f.port) for f in snap.flows if f.reachable}

    for enf in store.active_enforcements():
        for p in enf["predicted"]:
            k = (p["source"], p["target"], p["port"])
            if p["currently_reachable"] and not p["predicted_reachable"] and k in reachable:
                key = f"containment-lost:{k[0]}->{k[1]}:{k[2]}"
                found[key] = DriftAlert(
                    key=key,
                    kind="containment-lost",
                    message=f"{k[0]} can reach {k[1]}:{k[2]} again, although enforcement had blocked it",
                    rec_id=enf["rec_id"],
                    detected_at=store.now(),
                )

    risky = {(f.source, f.target, f.port): f for f in assess(snap) if f.severity in ALERT_SEVERITIES}
    if _baseline is None:
        _baseline = set(risky)
    lost_flows = {a.key.split(":", 1)[1] for a in found.values()}  # "src->tgt:port"
    for k in set(risky) - _baseline:
        if f"{k[0]}->{k[1]}:{k[2]}" in lost_flows:
            continue  # already reported, more specifically, as containment-lost
        f = risky[k]
        key = f"new-risky-flow:{k[0]}->{k[1]}:{k[2]}"
        found[key] = DriftAlert(
            key=key,
            kind="new-risky-flow",
            message=f"New {f.severity} unintended flow {k[0]} -> {k[1]}:{k[2]} (score {f.score})",
            rec_id=None,
            detected_at=store.now(),
        )
    return found, set(risky)


def check_once() -> DriftStatus:
    global _last_check, _last_error
    try:
        networking = get_api_clients()["networking"]
        found = _policy_alerts(networking)
        flow_found, _ = _flow_alerts(snapshot.get_snapshot(refresh=True))
        found.update(flow_found)
        with _lock:
            for key in found.keys() - _alerts.keys():
                a = found[key]
                audit_log.record("drift_detected", actor="drift-monitor", rec_id=a.rec_id, payload={"kind": a.kind, "message": a.message})
                _alerts[key] = a
            for key in _alerts.keys() - found.keys():
                a = _alerts.pop(key)
                audit_log.record("drift_resolved", actor="drift-monitor", rec_id=a.rec_id, payload={"kind": a.kind, "message": a.message})
            _last_error = None
    except Exception as exc:  # the monitor must survive transient API errors
        log.exception("drift check failed")
        _last_error = str(exc)
    _last_check = store.now()
    return status()


def acknowledge(actor: str) -> DriftStatus:
    """Accept the current set of risky flows as the new baseline, so only
    flows appearing after this point raise new-risky-flow alerts."""
    global _baseline
    with _lock:
        _baseline = None
        cleared = [k for k, a in _alerts.items() if a.kind == "new-risky-flow"]
        for key in cleared:
            _alerts.pop(key)
    audit_log.record("drift_acknowledged", actor=actor, payload={"cleared": cleared})
    return check_once()


def status() -> DriftStatus:
    with _lock:
        alerts = sorted(_alerts.values(), key=lambda a: a.detected_at)
    return DriftStatus(
        running=_thread is not None and _thread.is_alive(),
        interval_s=INTERVAL_S,
        last_check=_last_check,
        last_error=_last_error,
        alerts=alerts,
    )


def _loop() -> None:
    while not _stop.wait(INTERVAL_S):
        check_once()


def start() -> None:
    global _thread
    if INTERVAL_S <= 0 or (_thread and _thread.is_alive()):
        return
    _stop.clear()
    _thread = threading.Thread(target=_loop, name="heracross-drift", daemon=True)
    _thread.start()


def stop() -> None:
    _stop.set()
