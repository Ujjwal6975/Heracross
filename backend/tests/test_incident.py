"""Phase 2c: SIMULATED incident reconstruction. The store (a temp SQLite
file per test) is seeded with exactly what the live flow records -- recon
runs, recommendations, approval, enforcement, before/after probe runs,
audit events -- so the whole timeline is exercised with no cluster."""

import re

import pytest
from fastapi import HTTPException

from app import approval, attack, audit_log, incident, incident_report, store
from app.models import AttackAttempt, AttackRun
from app.policy_gen import build_policy, to_manifest
from app.probe import probe_pairs
from app.recommend import refresh_recommendations
from app.whatif import predict_after
from app.models import Recommendation
from tests.conftest import make_snapshot

WEB, API, DB, CACHE = "hx-dmz/web", "hx-app/api", "hx-data/db", "hx-data/cache"
DB_REC = "harden-hx-data-db"
PORTS = {"hx-app/api": 8000, "hx-app/auth": 8000, DB: 5432, CACHE: 6379}


def _save_run(foothold, blocked=(), started_at="2000-01-01T00:00:00+00:00"):
    attempts = [
        AttackAttempt(target=t, service=t.split("/")[1], port=p, zone="z", sensitivity="high" if t == DB else "medium" if t == CACHE else "low",
                      state="filtered" if t in blocked else "open", reached=t not in blocked, ms=1, detail="")
        for t, p in PORTS.items()
    ]
    reached = [a for a in attempts if a.reached]
    run = AttackRun(foothold=foothold, started_at=started_at, finished_at=started_at, attempts=attempts, total=len(attempts),
                    reached=len(reached), sensitive_reached=sorted(a.target for a in reached if a.sensitivity != "low"))
    attack._record(run)  # same path as a live run: audit event + persisted run
    return run


def _matrix(discovery, blocked=()):
    return [
        {"source": s.id, "target": t.workload_id, "port": p, "reachable": (s.id, t.workload_id) not in blocked, "detail": ""}
        for s, t, p in probe_pairs(discovery)
    ]


def _enforce_db_without_a_cluster(snapshot, actor="ujjwal"):
    """Records exactly what enforcement.enforce() records, minus the k8s
    calls: before matrix, policy, prediction, status, audit, after matrix."""
    rec = Recommendation(**store.get_recommendation(DB_REC))
    proposed, predicted, _ = predict_after(rec, snapshot)
    store.save_probe_run(DB_REC, "before", _matrix(snapshot.discovery))
    store.save_enforcement(DB_REC, to_manifest(proposed), None, [p.model_dump() for p in predicted], actor)
    store.set_status(DB_REC, "enforced", actor)
    audit_log.record("policy_enforced", actor=actor, rec_id=DB_REC, payload={"policy": to_manifest(proposed)})
    blocked = {(p.source, p.target) for p in predicted if p.currently_reachable and not p.predicted_reachable}
    store.save_probe_run(DB_REC, "after", _matrix(snapshot.discovery, blocked))
    # The live cluster now carries the policy, as discovery would show it.
    snapshot.discovery.network_policies.append(build_policy(snapshot.discovery.workload(DB)))
    return blocked


def _stages(inc):
    return {s.key: s for s in inc.timeline}


@pytest.fixture
def lab(snapshot):
    refresh_recommendations(snapshot)
    return snapshot


def test_before_containment_the_timeline_stops_at_approval(lab):
    _save_run(WEB)
    inc = incident.build(WEB, lab)
    s = _stages(inc)

    assert [x.key for x in inc.timeline] == ["compromise", "recon", "paths", "containment", "approval", "enforcement", "reverification"]
    assert inc.simulated and "SIMULATED" in s["compromise"].summary and "No workload was actually compromised" in s["compromise"].summary
    assert s["recon"].status == "done" and "4 of 4" in s["recon"].summary
    assert s["paths"].status == "attention" and "2 direct" in s["paths"].summary
    assert inc.recommendation.id == DB_REC  # follows the most sensitive path
    assert "harden-hx-data-cache" in s["containment"].summary  # also needed for full containment
    assert (s["approval"].status, s["enforcement"].status, s["reverification"].status) == ("pending", "pending", "pending")


def test_approval_is_taken_from_the_audit_trail(lab):
    _save_run(WEB)
    approval.approve(DB_REC, "ujjwal")
    inc = incident.build(WEB, lab)
    assert _stages(inc)["approval"].status == "done"
    assert inc.approval.actor == "ujjwal" and inc.approval.action == "approved"


def test_full_story_through_enforcement_and_reverification(lab):
    first = _save_run(WEB)
    approval.approve(DB_REC, "ujjwal")
    _enforce_db_without_a_cluster(lab)
    after = _save_run(WEB, blocked={DB}, started_at="2999-01-01T00:00:00+00:00")

    inc = incident.build(WEB, lab)
    s = _stages(inc)

    assert inc.recommendation.id == DB_REC and inc.recommendation.status == "enforced"
    assert inc.recon_run.started_at == first.started_at  # the compromise-time run
    assert inc.reverification_run.started_at == after.started_at  # the deflection re-run
    assert s["enforcement"].status == "done" and "heracross-harden-db" in s["enforcement"].summary
    assert s["reverification"].status == "done"
    assert "1/1 targeted attack path(s) contained" in s["reverification"].summary
    assert "Still exposed, outside this recommendation's scope: hx-data/cache" in s["reverification"].summary

    observed = {c.target: c for c in inc.observed_checks}
    assert observed[DB].path_closed and observed[DB].status == "legitimate-only"
    assert observed[CACHE].status == "still-exposed"
    assert inc.verdict.contained is True and inc.verdict.legitimate_traffic_preserved is True
    assert any(d.source == WEB for d in inc.verdict.blast_radius)  # verdict.py's blast deltas reused
    # Paths are reconstructed from the BEFORE state even though the live
    # cluster now has the policy.
    assert [p.target for p in inc.containment.paths] == [DB, CACHE]
    actions = [e.action for e in inc.audit_events]
    assert actions.count("attack_recon") == 2 and {"approved", "policy_enforced"} <= set(actions)
    assert all(e.payload.get("simulated") for e in inc.audit_events if e.action == "attack_recon")
    assert inc.chain.valid


def test_rollback_is_flagged_on_the_enforcement_stage(lab):
    _save_run(WEB)
    approval.approve(DB_REC, "ujjwal")
    _enforce_db_without_a_cluster(lab)
    store.set_status(DB_REC, "rolled_back", "ujjwal")
    s = _stages(incident.build(WEB, lab))
    assert s["enforcement"].status == "attention" and "ROLLED BACK" in s["enforcement"].summary


def test_foothold_without_recon_is_modelled_and_says_so(lab):
    inc = incident.build(WEB, lab)
    assert inc.recon_run is None
    assert _stages(inc)["recon"].status == "skipped"
    assert "probe matrix" in inc.containment.evidence


def test_foothold_with_only_legitimate_paths_needs_no_containment(lab):
    s = _stages(incident.build(API, lab))
    assert s["containment"].status == "skipped"
    assert s["approval"].status == "skipped" and s["enforcement"].status == "skipped"


def test_stale_recon_after_a_policy_change_is_not_used(lab):
    _save_run(WEB)  # dated 2000, before the policy change below
    audit_log.record("rolled_back", actor="ujjwal", rec_id="harden-hx-app-auth", payload={})
    inc = incident.build(WEB, lab)
    assert inc.recon_run is None
    assert any("predates a policy change" in c for c in inc.caveats)


def test_unknown_foothold_or_recommendation_is_a_404(lab):
    with pytest.raises(HTTPException) as exc:
        incident.build("hx-app/nope", lab)
    assert exc.value.status_code == 404
    with pytest.raises(HTTPException) as exc:
        incident.build(WEB, lab, rec_id="harden-nothing")
    assert exc.value.status_code == 404


def test_html_report_is_unambiguously_simulated_and_escaped(lab):
    _save_run(WEB)
    approval.approve(DB_REC, "<script>alert(1)</script>")
    _enforce_db_without_a_cluster(lab, actor="<script>alert(1)</script>")
    html = incident_report.render(incident.build(WEB, lab))

    assert "<title>Heracross SIMULATED incident" in html
    assert html.count("SIMULATED") >= 3  # title, banner, heading, footer
    assert "No workload was actually compromised" in html
    assert len(re.findall("simulated exercise", html)) == 7  # every timeline stage is tagged
    assert "<script>" not in html and "&lt;script&gt;" in html
    for section in ("Lateral-movement paths", "Containment recommendation", "Administrator approval", "Enforcement", "Re-verification", "Audit trail"):
        assert section in html


def test_html_report_renders_before_anything_has_happened(lab):
    html = incident_report.render(incident.build(WEB, lab))
    assert "Not enforced." in html and "No approval recorded" in html
