"""Phase 2b: linking a SIMULATED attack (foothold + recon) to the containment
recommendation that closes its lateral-movement paths, verified per path by
the what-if simulator. Pure Python; no cluster."""

from app import audit_log, containment, store
from app.attack_paths import edge_intent, flow_edge_intent, lateral_paths, overlay_recon, shortcut_edges
from app.models import AttackAttempt, AttackRun, NetworkPolicyInfo, PolicyRule, Recommendation
from app.recommend import build_recommendation
from app.risk import assess
from app.whatif import what_if
from tests.conftest import make_snapshot

WEB, API, AUTH, DB, CACHE = "hx-dmz/web", "hx-app/api", "hx-app/auth", "hx-data/db", "hx-data/cache"


def _rec(snapshot, target, status="pending"):
    findings = [f for f in assess(snapshot) if f.target == target]
    return Recommendation(**build_recommendation(target, findings), status=status, created_at="t", updated_at="t")


def _run(foothold, reached: dict[str, bool], started_at="2026-12-01T10:00:00+00:00"):
    ports = {API: 8000, AUTH: 8000, DB: 5432, CACHE: 6379, WEB: 8000}
    attempts = [
        AttackAttempt(target=t, service=t.split("/")[1], port=ports[t], zone="z", sensitivity="low", state="open" if ok else "filtered", reached=ok, ms=1, detail="")
        for t, ok in reached.items()
    ]
    return AttackRun(
        foothold=foothold, started_at=started_at, finished_at=started_at, attempts=attempts,
        total=len(attempts), reached=sum(reached.values()), sensitive_reached=[],
    )


def _by_target(checks):
    return {c.target: c for c in checks}


# ---------- lateral paths ----------

def test_paths_from_web_in_default_allow_are_direct_and_unintended(snapshot):
    paths = lateral_paths(snapshot.discovery, flow_edge_intent(snapshot.flows), WEB)
    assert [(p.target, p.kind) for p in paths] == [(DB, "direct"), (CACHE, "direct")]
    assert all(not e.intended for p in paths for e in p.edges)


def test_paths_become_transitive_once_direct_edges_are_gone(discovery):
    snap = make_snapshot(discovery, unreachable={(WEB, DB), (WEB, CACHE)})
    db = next(p for p in lateral_paths(discovery, flow_edge_intent(snap.flows), WEB) if p.target == DB)
    assert db.kind == "transitive" and len(db.hops) == 3


def test_a_detour_that_is_no_shorter_than_the_legitimate_route_is_not_a_shortcut():
    edges = edge_intent([
        (WEB, API, True, True), (API, DB, True, True),          # legitimate web -> api -> db
        (WEB, CACHE, False, True), (CACHE, DB, False, True),    # unintended detour, same length
    ])
    assert shortcut_edges(edges, WEB, DB) == []
    edges[(WEB, DB)] = False                                  # a real one-hop shortcut
    assert shortcut_edges(edges, WEB, DB) == [(WEB, DB)]


# ---------- what_if: does THIS recommendation close THIS path? ----------

def test_whatif_without_a_foothold_is_unchanged(snapshot):
    result = what_if(_rec(snapshot, DB), snapshot)
    assert result.attack_foothold is None and result.attack_path_checks == []


def test_hardening_db_closes_webs_direct_path_to_db_but_not_to_cache(snapshot):
    checks = _by_target(what_if(_rec(snapshot, DB), snapshot, foothold=WEB).attack_path_checks)

    db = checks[DB]
    assert db.path_closed and db.status == "legitimate-only"
    assert db.residual_hops == [WEB, API, DB]  # must now also compromise api
    assert "hx-app/api" in db.explanation

    cache = checks[CACHE]
    assert not cache.path_closed and cache.status == "still-exposed"
    assert cache.residual_unintended == [f"{WEB}->{CACHE}"]


def test_a_recommendation_elsewhere_does_not_claim_to_close_the_db_path(snapshot):
    checks = _by_target(what_if(_rec(snapshot, AUTH), snapshot, foothold=WEB).attack_path_checks)
    assert checks[DB].status == "still-exposed" and not checks[DB].path_closed


def test_whatif_uses_the_recon_runs_view_of_the_foothold(snapshot):
    # Recon saw db already filtered from web (e.g. hardened since the last
    # probe matrix), so there is no web -> db path left for harden-db to close.
    run = _run(WEB, {API: True, AUTH: True, DB: False, CACHE: True})
    checks = _by_target(what_if(_rec(snapshot, DB), snapshot, foothold=WEB, run=run).attack_path_checks)
    assert checks[DB].hops_before == [WEB, API, DB]


# ---------- containment plan ----------

def test_plan_links_webs_paths_to_exactly_the_db_and_cache_recommendations(snapshot):
    plan = containment.plan(snapshot, WEB)

    assert plan.simulated and "SIMULATED" in plan.notice
    assert plan.recommended == ["harden-hx-data-cache", "harden-hx-data-db"]
    closes = {c.recommendation_id: c.closes for c in plan.candidates}
    assert closes["harden-hx-data-db"] == [DB]
    assert closes["harden-hx-data-cache"] == [CACHE]
    assert all(c.status == "legitimate-only" for c in plan.combined_checks)
    assert plan.not_closable == []
    assert "probe matrix" in plan.evidence


def test_plan_uses_recon_run_and_drops_paths_recon_found_closed(snapshot):
    run = _run(WEB, {API: True, AUTH: True, DB: False, CACHE: True})
    plan = containment.plan(snapshot, WEB, run)
    assert plan.recommended == ["harden-hx-data-cache"]
    assert plan.recon_started_at == run.started_at
    assert "live simulated recon" in plan.evidence


def test_plan_ignores_a_run_from_a_different_foothold(snapshot):
    run = _run(API, {DB: False, CACHE: False})
    plan = containment.plan(snapshot, WEB, run)
    assert plan.recon_started_at is None
    assert plan.recommended == ["harden-hx-data-cache", "harden-hx-data-db"]


def test_foothold_whose_paths_are_all_legitimate_needs_no_containment(snapshot):
    plan = containment.plan(snapshot, API)
    assert plan.recommended == []
    assert {c.status for c in plan.combined_checks} == {"legitimate-only"}
    assert not any(c.path_closed for c in plan.combined_checks)


def test_unsafe_candidate_is_never_recommended_and_its_path_is_reported_open(snapshot):
    snapshot.discovery.network_policies.append(
        NetworkPolicyInfo(
            name="legacy-db-rule", namespace="hx-data", labels={}, pod_selector={"app": "db"},
            policy_types=["Ingress"], ingress=[PolicyRule(peers=[], ports=[5432])],
            unsupported=["ingress: a port rule uses protocol 'UDP', which is not evaluated (TCP only)"],
        )
    )
    plan = containment.plan(snapshot, WEB)
    db = next(c for c in plan.candidates if c.recommendation_id == "harden-hx-data-db")
    assert db.safe is False and db.unsupported
    assert "harden-hx-data-db" not in plan.recommended
    assert DB in plan.not_closable


def test_plan_reflects_stored_recommendation_status(snapshot):
    stored = {"harden-hx-data-db": _rec(snapshot, DB, status="approved").model_dump()}
    plan = containment.plan(snapshot, WEB, stored=stored)
    by_id = {c.recommendation_id: c for c in plan.candidates}
    assert by_id["harden-hx-data-db"].persisted and by_id["harden-hx-data-db"].status == "approved"
    assert not by_id["harden-hx-data-cache"].persisted


def test_recon_run_is_treated_as_stale_after_a_policy_change():
    run = _run(WEB, {DB: True}, started_at="2000-01-01T00:00:00+00:00")
    assert containment.current_recon(run) is run
    audit_log.record("policy_enforced", actor="admin", rec_id="harden-hx-data-db", payload={})
    assert containment.current_recon(run) is None


def test_overlay_only_changes_the_foothold_rows(snapshot):
    run = _run(WEB, {DB: False})
    overlaid = overlay_recon(snapshot, run)
    changed = [(a, b) for a, b in zip(snapshot.flows, overlaid.flows) if a.reachable != b.reachable]
    assert [(a.source, a.target) for a, _ in changed] == [(WEB, DB)]
    assert store.list_attack_runs() == []  # pure: nothing persisted
