"""Attack story: the simulated breach told as a five-stage kill chain.

Built for explaining the lab to people who don't read NetworkPolicy YAML.
The stages follow MITRE ATT&CK tactic names:

    1 Reconnaissance      find the internet-facing entry point (discovery data)
    2 Initial access      ASSUMED. Zero trust assumes the edge can be breached;
                          nothing is exploited.
    3 Discovery           from the foothold, scan which internal services answer
    4 Lateral movement    can the foothold reach the sensitive data stores?
    5 Impact              what that would expose (modelled, nothing is read)

Every command shown in the terminal is really run, and every one is a
read-only nmap TCP reachability check from the lab `attacker` sidecar, the
same scans as the Adversary view. The run is stored like any recon run, so
the incident reconstruction and containment plan see it too.
"""

from datetime import datetime, timezone

from app import attack, audit_log, store
from app.discovery import build_discovery
from app.models import SIMULATION_NOTICE
from app.recommend import recommendation_id
from app.snapshot import get_snapshot

STAGES = [
    {"id": "recon", "name": "Reconnaissance", "goal": "Find a way in from the internet"},
    {"id": "initial_access", "name": "Initial access", "goal": "Get a foothold (assumed, not performed)"},
    {"id": "discovery", "name": "Internal discovery", "goal": "Map what the foothold can talk to"},
    {"id": "lateral", "name": "Lateral movement", "goal": "Reach the sensitive data stores"},
    {"id": "impact", "name": "Impact", "goal": "Take the data"},
]

WHAT_IT_HOLDS = {
    "high": "employee records: salaries and national IDs",
    "medium": "session and cache data",
}

_last_story: dict[str, dict] = {}


def _cmd(text):
    return {"event": "line", "kind": "cmd", "text": text}


def _out(text, tone=""):
    return {"event": "line", "kind": "out", "text": text, "tone": tone}


def _say(text):
    return {"event": "line", "kind": "comment", "text": f"# {text}"}


def _stage(stage_id, status, headline):
    return {"event": "stage", "id": stage_id, "status": status, "headline": headline}


def _guarding_policy(discovery, target_id: str) -> str | None:
    """The Heracross policy protecting a target, if one is enforced."""
    rec = store.get_recommendation(recommendation_id(target_id))
    if not rec or rec["status"] != "enforced":
        return None
    enforcement = store.get_enforcement(rec["id"])
    return enforcement["policy"]["metadata"]["name"] if enforcement else None


def run_story(foothold: str = attack.FOOTHOLD):
    """Yields events for the dashboard: 'start', then per stage a 'stage'
    (running), terminal 'line's and a final 'stage' status, a 'business'
    check, and a 'summary'."""
    discovery = build_discovery()
    workload = attack.resolve_foothold(discovery, foothold)
    started_at = datetime.now(timezone.utc).isoformat()
    previous = last_story(foothold)
    yield {"event": "start", "foothold": foothold, "stages": STAGES, "notice": SIMULATION_NOTICE, "previous": previous}

    # 1. Reconnaissance -------------------------------------------------------
    yield _stage("recon", "running", "")
    yield _say("Stage 1 - Reconnaissance: what does the company expose to the internet?")
    exposed = [w for w in discovery.workloads if w.internet_exposed]
    for w in exposed:
        ports = next((s.ports for s in discovery.services if s.workload_id == w.id), [])
        yield _out(f"public entry point: {w.id}  ports {', '.join(map(str, ports)) or '-'}  (the Acme employee portal)", "warn")
    if workload.internet_exposed:
        yield _stage("recon", "done", f"Found the public portal {foothold}")
    else:
        yield _out(f"{foothold} is not internet-facing: this run models an insider or a second-hop foothold")
        yield _stage("recon", "done", "Insider scenario: foothold is internal")

    # 2. Initial access (assumed) ---------------------------------------------
    yield _stage("initial_access", "running", "")
    yield _say("Stage 2 - Initial access. SIMULATED: no exploit is run.")
    yield _say("Zero trust assumes any internet-facing service can be breached (a phished password, an unpatched bug...).")
    yield _say(f"From here on, commands run as if the attacker controls {foothold}.")
    yield _stage("initial_access", "assumed", f"Assume {foothold} is compromised")

    # 3. Discovery --------------------------------------------------------------
    yield _stage("discovery", "running", "")
    yield _say(f"Stage 3 - Internal discovery: which services answer from {foothold}?")
    attempts = []
    for target_id, service, port, zone, sensitivity, dns in attack._targets(discovery, foothold):
        yield _cmd(f"nmap -Pn -p {port} {dns}")
        a = attack._scan_one(workload.namespace, workload.pod_name, target_id, service, port, zone, sensitivity, dns)
        attempts.append(a)
        label = f" [{sensitivity} sensitivity]" if sensitivity != "low" else ""
        yield _out(f"{port}/tcp {a.state:<8} {target_id}{label}", "bad" if a.reached and sensitivity != "low" else ("ok" if not a.reached else ""))
    reached = [a for a in attempts if a.reached]
    yield _stage("discovery", "done", f"{len(reached)} of {len(attempts)} internal services answer")

    # 4. Lateral movement -------------------------------------------------------
    yield _stage("lateral", "running", "")
    yield _say("Stage 4 - Lateral movement: can the foothold talk to the data stores directly?")
    sensitive = [a for a in attempts if a.sensitivity in ("high", "medium")]
    broken_by = []
    for a in sensitive:
        if a.reached:
            yield _out(f"{a.target}:{a.port} REACHABLE - a direct path to {WHAT_IT_HOLDS[a.sensitivity]}", "bad")
        else:
            policy = _guarding_policy(discovery, a.target)
            by = f" by NetworkPolicy {policy}" if policy else ""
            broken_by.extend([policy] if policy else [])
            yield _out(f"{a.target}:{a.port} BLOCKED - packets dropped{by}", "ok")
    high_reached = [a for a in sensitive if a.reached and a.sensitivity == "high"]
    any_sensitive = [a for a in sensitive if a.reached]
    if any_sensitive:
        yield _stage("lateral", "succeeded", f"Attacker reaches {', '.join(a.target for a in any_sensitive)}")
    else:
        yield _stage("lateral", "blocked", "Every sensitive data store is unreachable")

    # 5. Impact -----------------------------------------------------------------
    yield _stage("impact", "running", "")
    yield _say("Stage 5 - Impact (modelled: Heracross never reads application data)")
    if high_reached:
        for a in high_reached:
            yield _out(f"EXPOSED: {a.target} holds {WHAT_IT_HOLDS['high']}. An attacker with stolen DB credentials could read all of it.", "bad")
        yield _stage("impact", "succeeded", "Sensitive data exposed")
    elif any_sensitive:
        yield _out("No high-sensitivity store reachable, but medium-sensitivity data still is.", "warn")
        yield _stage("impact", "partial", "Partial exposure")
    else:
        yield _out("Nothing sensitive is reachable from the foothold. The breach stays contained to one pod.", "ok")
        yield _stage("impact", "prevented", "Breach contained")

    # Did protection cost the business anything? ---------------------------------
    snap = get_snapshot()
    intended = [f for f in snap.flows if f.intended and f.reachable is not None]
    working = [f for f in intended if f.reachable]
    yield {
        "event": "business",
        "working": len(working),
        "total": len(intended),
        "broken": [f"{f.source} -> {f.target}:{f.port}" for f in intended if not f.reachable],
    }

    # Record like any recon run, plus a story-level audit event. ------------------
    run = attack._finalise(started_at, attempts, foothold)
    attack._record(run)
    attack._last_run = run
    attack._last_by_foothold[foothold] = run

    chain_broken_at = None if any_sensitive else "lateral"
    summary = {
        "foothold": foothold,
        "finished_at": run.finished_at,
        "outcome": "contained" if not any_sensitive else ("breach" if high_reached else "partial"),
        "chain_broken_at": chain_broken_at,
        "broken_by": sorted(set(broken_by)),
        "sensitive_reached": [a.target for a in any_sensitive],
        "business_working": len(working),
        "business_total": len(intended),
    }
    audit_log.record("attack_story", actor="adversary-sim", payload={**summary, "simulated": True})
    _last_story[foothold] = summary
    # Persisted so the dashboard still shows the last validation after a restart.
    store.set_setting(f"last_story:{foothold}", summary)
    yield {"event": "summary", **summary}


def last_story(foothold: str) -> dict | None:
    if foothold not in _last_story:
        saved = store.get_setting(f"last_story:{foothold}")
        if saved:
            _last_story[foothold] = saved
    return _last_story.get(foothold)
