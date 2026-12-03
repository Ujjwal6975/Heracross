import pytest

from app import guardrails, main
from app.guardrails import Guardrail, check, edges_without, impact, intended_edges, observed_edges, report
from app.policy_gen import build_policy
from app.recommend import refresh_recommendations
from app.whatif import what_if

from conftest import make_snapshot

RULES = {r.id: r for r in guardrails.load_guardrails()}


def _rule(**kw) -> Guardrail:
    return Guardrail(**{"id": "t", "title": "t", **kw})


def _intended_only(discovery):
    """A lab where least privilege is fully in place: only declared flows."""
    intended = set(intended_edges(discovery))
    every = {(f.source, f.target) for f in make_snapshot(discovery).flows if f.reachable is not None}
    return make_snapshot(discovery, unreachable=every - intended)


def test_shipped_rules_load_and_are_achievable(discovery):
    assert set(RULES) == {"data-never-initiates", "edge-not-direct-to-data", "crown-jewels-only-via-api", "worker-cannot-reach-edge"}
    for rule in RULES.values():
        assert check(rule, discovery, intended_edges(discovery)).passed, rule.id


def test_default_allow_lab_fails_every_rule(snapshot):
    edges = observed_edges(snapshot)
    assert not any(check(r, snapshot.discovery, edges).passed for r in RULES.values())


def test_deny_reports_the_offending_edges(snapshot):
    result = check(RULES["edge-not-direct-to-data"], snapshot.discovery, observed_edges(snapshot))
    assert result.evidence == [["hx-dmz/web", "hx-data/cache"], ["hx-dmz/web", "hx-data/db"]]


def test_only_via_finds_a_multi_hop_bypass(discovery):
    edges = [("hx-dmz/web", "hx-app/api"), ("hx-app/api", "hx-data/db"), ("hx-dmz/web", "hx-app/auth"), ("hx-app/auth", "hx-data/db")]
    result = check(RULES["crown-jewels-only-via-api"], discovery, edges)
    assert not result.passed
    assert result.evidence == [["hx-dmz/web", "hx-app/auth", "hx-data/db"]]


def test_no_path_is_transitive(discovery):
    rule = RULES["worker-cannot-reach-edge"]
    assert check(rule, discovery, [("hx-app/worker", "hx-data/db")]).passed
    hop = [("hx-app/worker", "hx-data/db"), ("hx-data/db", "hx-app/api"), ("hx-app/api", "hx-dmz/web")]
    assert check(rule, discovery, hop).evidence == [["hx-app/worker", "hx-data/db", "hx-app/api", "hx-dmz/web"]]


def test_a_rule_that_contradicts_intent_is_flagged_unachievable(snapshot):
    rule = _rule(kind="deny", **{"from": {"workload": "hx-app/api"}, "to": {"zone": "data"}})
    assert not check(rule, snapshot.discovery, intended_edges(snapshot.discovery)).passed


def test_db_policy_fixes_the_crown_jewel_rule(snapshot):
    refresh_recommendations(snapshot)
    from app.models import Recommendation
    from app import store

    rec = Recommendation(**store.get_recommendation("harden-hx-data-db"))
    guard = what_if(rec, snapshot).guardrails
    assert guard.fixes == ["crown-jewels-only-via-api"]
    assert guard.breaks == []
    assert "edge-not-direct-to-data" in guard.still_failing  # web still reaches cache


def test_report_predicts_the_plan_satisfies_everything(snapshot):
    result = report(snapshot, refresh_recommendations(snapshot))
    assert (result.passing, result.passing_after_plan, result.total) == (0, 4, 4)
    rules = {r.id: r for r in result.rules}
    assert all(r.achievable.passed for r in result.rules)
    assert rules["crown-jewels-only-via-api"].fixed_by == ["harden-hx-data-db"]
    assert rules["edge-not-direct-to-data"].fixed_by == []  # needs db AND cache


def test_widening_reachability_is_reported_as_a_break(discovery):
    snap = _intended_only(discovery)
    assert all(check(r, discovery, observed_edges(snap)).passed for r in RULES.values())
    guard = impact(snap, observed_edges(snap) + [("hx-dmz/web", "hx-data/db")])
    assert set(guard.breaks) == {"edge-not-direct-to-data", "crown-jewels-only-via-api"}


def test_rollback_prediction_reopens_what_the_policy_closed(discovery):
    db_policy = build_policy(discovery.workload("hx-data/db"))
    discovery.network_policies.append(db_policy)
    snap = make_snapshot(discovery, unreachable={("hx-dmz/web", "hx-data/db"), ("hx-app/auth", "hx-data/db"), ("hx-data/cache", "hx-data/db")})
    edges, unsupported = edges_without(snap, db_policy.namespace, db_policy.name)
    assert ("hx-dmz/web", "hx-data/db") in edges and unsupported == []
    assert impact(snap, edges).breaks == ["crown-jewels-only-via-api"]


def test_only_via_without_via_is_rejected(tmp_path):
    bad = tmp_path / "g.yaml"
    bad.write_text("rules:\n  - {id: x, title: x, kind: only-via, from: {}, to: {}}\n", encoding="utf-8")
    with pytest.raises(ValueError):
        guardrails.load_guardrails(bad)


def test_guardrails_endpoint(monkeypatch, snapshot):
    monkeypatch.setattr(main, "get_snapshot", lambda refresh=False: snapshot)
    result = main.guardrail_report()
    assert result.total == 4 and result.passing_after_plan == 4
