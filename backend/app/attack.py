"""Adversary-view reconnaissance for the controlled Heracross lab.

Simulates a foothold on a compromised `web` workload and maps which other
services it can still reach — the attacker's-eye view of lateral movement.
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

from app import audit_log
from app.discovery import build_discovery
from app.probe import _assert_in_scope, _exec_in_pod
from app.models import AttackAttempt, AttackRun

FOOTHOLD = "hx-dmz/web"
ATTACKER_CONTAINER = "attacker"
SCAN_TIMEOUT_S = 6

_PORT_STATE = re.compile(r"\b(\d+)/(open|filtered|closed)/")

# Most recent run, kept in memory so a dashboard reload can show the last
# result without re-scanning. Reset when the backend restarts.
_last_run: AttackRun | None = None


def _targets(discovery):
    """Every service the foothold could try, except web's own service,
    richest (most sensitive) first so the demo leads with the db."""
    rank = {"high": 0, "medium": 1, "low": 2}
    out = []
    for svc in discovery.services:
        if svc.workload_id == FOOTHOLD:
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


def run_recon_stream(record: bool = True):
    """Yield each recon result as its scan finishes, then a final summary.
    Used by the SSE endpoint so the dashboard timeline fills in live."""
    global _last_run
    discovery = build_discovery()
    namespace = FOOTHOLD.split("/")[0]
    _assert_in_scope(discovery, namespace)
    foothold = discovery.workload(FOOTHOLD)
    if foothold is None or not foothold.pod_name:
        raise HTTPException(status_code=409, detail=f"Foothold {FOOTHOLD} not found or not running")
    pod_name = foothold.pod_name

    started_at = datetime.now(timezone.utc).isoformat()
    targets = _targets(discovery)
    yield {"event": "start", "foothold": FOOTHOLD, "total": len(targets), "started_at": started_at}

    attempts: list[AttackAttempt] = []
    for target_id, service, port, zone, sensitivity, dns in targets:
        attempt = _scan_one("hx-dmz", pod_name, target_id, service, port, zone, sensitivity, dns)
        attempts.append(attempt)
        yield {"event": "attempt", **attempt.model_dump()}

    run = _finalise(started_at, attempts)
    if record:
        _record(run)
    _last_run = run
    yield {"event": "summary", **_summary(run)}


def run_recon(record: bool = True) -> AttackRun:
    """Non-streaming full run (for tests and reload). Drains the streaming
    generator, which populates _last_run."""
    for _ in run_recon_stream(record=record):
        pass
    return _last_run


def _finalise(started_at: str, attempts: list[AttackAttempt]) -> AttackRun:
    reached = [a for a in attempts if a.reached]
    return AttackRun(
        foothold=FOOTHOLD,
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
    audit_log.record("attack_recon", actor="adversary-sim", payload=payload)


def last_run() -> AttackRun | None:
    return _last_run
