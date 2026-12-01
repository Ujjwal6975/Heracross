"""Adversary-view reconnaissance for the controlled Heracross lab.

Simulates a foothold on a compromised workload (`web` by default; any
workload that carries the lab `attacker` sidecar can be chosen) and maps
which other services it can still reach — the attacker's-eye view of
lateral movement.
This is the mirror image of the defensive probe: same TCP-reachability idea,
run from the `attacker` sidecar with nmap so it reads like real recon, but
strictly read-only (no exploitation). Once an admin-approved NetworkPolicy is
enforced, the same recon is contained, which is the "deflection" the demo
shows live.

Nothing here can change the cluster; it only runs scans and reports.
"""

import hashlib
import json
import re
import time
from datetime import datetime, timezone

from fastapi import HTTPException

from app import audit_log, store
from app.discovery import build_discovery
from app.probe import OutOfScopeError, _assert_in_scope, _exec_in_pod
from app.models import SIMULATION_NOTICE, AttackAttempt, AttackRun, DiscoverySnapshot, Foothold, Workload

FOOTHOLD = "hx-dmz/web"  # default foothold, kept for backward compatibility
ATTACKER_CONTAINER = "attacker"
SCAN_TIMEOUT_S = 6

_PORT_STATE = re.compile(r"\b(\d+)/(open|filtered|closed)/")

# Most recent run, kept in memory so a dashboard reload can show the last
# result without re-scanning. Reset when the backend restarts. Every
# recorded run is also persisted (store.save_attack_run) so the incident
# reconstruction can still find it later.
_last_run: AttackRun | None = None
_last_by_foothold: dict[str, AttackRun] = {}


def has_attacker_sidecar(workload: Workload) -> bool:
    """Live recon needs the lab `attacker` sidecar on the foothold's pod. An
    empty container list means discovery didn't report containers (e.g. an
    older snapshot), in which case the exec itself is the arbiter."""
    return not workload.containers or ATTACKER_CONTAINER in workload.containers


def list_footholds(discovery: DiscoverySnapshot) -> list[Foothold]:
    out = []
    for w in discovery.workloads:
        live = bool(w.containers) and ATTACKER_CONTAINER in w.containers and bool(w.pod_name)
        if live:
            reason = "carries the lab attacker sidecar: live recon available"
        elif not w.pod_name:
            reason = "no running pod"
        else:
            reason = "no attacker sidecar: incident view is modelled from the controlled probe matrix only"
        out.append(Foothold(workload=w.id, zone=w.zone, sensitivity=w.sensitivity, internet_exposed=w.internet_exposed, live_recon=live, reason=reason))
    return sorted(out, key=lambda f: (not f.live_recon, f.workload))


def resolve_foothold(discovery: DiscoverySnapshot, foothold: str) -> Workload:
    """Validates an operator-chosen foothold: it must be a running lab
    workload that carries the attacker sidecar."""
    namespace = foothold.split("/")[0]
    try:
        _assert_in_scope(discovery, namespace)
    except OutOfScopeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    workload = discovery.workload(foothold)
    if workload is None or not workload.pod_name:
        raise HTTPException(status_code=409, detail=f"Foothold {foothold} not found or not running")
    if not has_attacker_sidecar(workload):
        live = [w.id for w in discovery.workloads if w.containers and ATTACKER_CONTAINER in w.containers]
        raise HTTPException(
            status_code=409,
            detail=f"Foothold {foothold} has no '{ATTACKER_CONTAINER}' sidecar, so live recon can't run from it "
            f"(available: {', '.join(live) or 'none'}). Its incident view can still be modelled from the probe matrix.",
        )
    return workload


def _targets(discovery, foothold: str = FOOTHOLD):
    """Every service the foothold could try, except its own service,
    richest (most sensitive) first so the demo leads with the db."""
    rank = {"high": 0, "medium": 1, "low": 2}
    out = []
    for svc in discovery.services:
        if svc.workload_id == foothold:
            continue
        wl = discovery.workload(svc.workload_id)
        for port in svc.ports:
            out.append((svc.workload_id, svc.name, port, wl.zone if wl else "?", wl.sensitivity if wl else "low", svc.dns_name))
    out.sort(key=lambda t: (rank.get(t[4], 3), t[0]))
    return out


def _scan_one(namespace, pod_name, target_id, service, port, zone, sensitivity, dns) -> AttackAttempt:
    started = time.monotonic()
    # -Pn: don't ping first (pods may not answer ICMP). Greppable output so we
    # can read the port state directly. A dropped packet (NetworkPolicy) shows
    # as "filtered"; nothing listening shows as "closed".
    cmd = ["nmap", "-Pn", "-p", str(port), "--host-timeout", f"{SCAN_TIMEOUT_S}s", "-oG", "-", dns]
    ok, output = _exec_in_pod(namespace, pod_name, cmd, SCAN_TIMEOUT_S + 4, container=ATTACKER_CONTAINER)
    ms = int((time.monotonic() - started) * 1000)

    match = _PORT_STATE.search(output or "")
    if match:
        state = match.group(2)
    elif not ok:
        state = "error"
    else:
        state = "filtered"

    detail = {
        "open": "port is reachable",
        "filtered": "no response — packets dropped (segmented)",
        "closed": "reachable host, port not listening",
        "error": (output or "scan failed").splitlines()[-1][:120] if output else "scan failed",
    }[state]
    return AttackAttempt(
        target=target_id, service=service, port=port, zone=zone, sensitivity=sensitivity,
        state=state, reached=(state == "open"), ms=ms, detail=detail,
    )


def run_recon_stream(record: bool = True, foothold: str = FOOTHOLD):
    """Yield each recon result as its scan finishes, then a final summary.
    Used by the SSE endpoint so the dashboard timeline fills in live."""
    global _last_run
    discovery = build_discovery()
    workload = resolve_foothold(discovery, foothold)
    pod_name = workload.pod_name

    started_at = datetime.now(timezone.utc).isoformat()
    targets = _targets(discovery, foothold)
    yield {"event": "start", "foothold": foothold, "total": len(targets), "started_at": started_at, "simulated": True, "notice": SIMULATION_NOTICE}

    attempts: list[AttackAttempt] = []
    for target_id, service, port, zone, sensitivity, dns in targets:
        attempt = _scan_one(workload.namespace, pod_name, target_id, service, port, zone, sensitivity, dns)
        attempts.append(attempt)
        yield {"event": "attempt", **attempt.model_dump()}

    run = _finalise(started_at, attempts, foothold)
    if record:
        _record(run)
    _last_run = run
    _last_by_foothold[foothold] = run
    yield {"event": "summary", "foothold": foothold, **_summary(run)}


def run_recon(record: bool = True, foothold: str = FOOTHOLD) -> AttackRun:
    """Non-streaming full run (for tests and reload). Drains the streaming
    generator, which populates _last_run."""
    for _ in run_recon_stream(record=record, foothold=foothold):
        pass
    return _last_run


def _finalise(started_at: str, attempts: list[AttackAttempt], foothold: str = FOOTHOLD) -> AttackRun:
    reached = [a for a in attempts if a.reached]
    return AttackRun(
        foothold=foothold,
        started_at=started_at,
        finished_at=datetime.now(timezone.utc).isoformat(),
        attempts=attempts,
        total=len(attempts),
        reached=len(reached),
        sensitive_reached=sorted(a.target for a in reached if a.sensitivity in ("high", "medium")),
    )


def _summary(run: AttackRun) -> dict:
    return {
        "total": run.total,
        "reached": run.reached,
        "sensitive_reached": run.sensitive_reached,
        "finished_at": run.finished_at,
    }


def _record(run: AttackRun) -> None:
    payload = {
        "foothold": run.foothold,
        "total": run.total,
        "reached": run.reached,
        "sensitive_reached": run.sensitive_reached,
        "results_sha256": hashlib.sha256(json.dumps([a.model_dump() for a in run.attempts], sort_keys=True).encode()).hexdigest(),
    }
    payload["simulated"] = True
    audit_log.record("attack_recon", actor="adversary-sim", payload=payload)
    store.save_attack_run(run.foothold, run.started_at, run.finished_at, run.model_dump())


def last_run(foothold: str | None = None) -> AttackRun | None:
    if foothold is None:
        return _last_run
    if foothold in _last_by_foothold:
        return _last_by_foothold[foothold]
    runs = runs_for(foothold)
    return runs[-1] if runs else None


def runs_for(foothold: str) -> list[AttackRun]:
    """Every persisted recon run from this foothold, oldest first."""
    return [AttackRun(**r) for r in store.list_attack_runs(foothold)]
