"""Phase 3: side-by-side policy comparison with verified containment.
Pure Python; no cluster."""

import pytest
from fastapi import HTTPException

from app import audit_log, main, policy_compare, store
from app.models import CandidateSpec, CompareRequest
from app.policy_gen import build_policy, to_manifest
from app.recommend import refresh_recommendations

WEB, DB, CACHE = "hx-dmz/web", "hx-data/db", "hx-data/cache"


def _cand(snapshot, name, *targets):
    w = snapshot.discovery.workload
    return (name, [build_policy(w(t)) for t in targets], ["harden-" + t.replace("/", "-") for t in targets], False)


def _deny_all_db():
    return {
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": "deny-all-db", "namespace": "hx-data"},
        "spec": {"podSelector": {"matchLabels": {"app": "db"}}, "policyTypes": ["Ingress"], "ingress": []},
    }


def _row(cmp, metric):
    row = next(r for r in cmp.rows if r.metric == metric)
    return dict(zip((c.name for c in cmp.candidates), row.values)), row.best


@pytest.fixture
def cmp(snapshot):
    return policy_compare.compare(snapshot, [_cand(snapshot, "db only", DB), _cand(snapshot, "db + cache", DB, CACHE)], [])


def test_current_cluster_is_always_the_reference_column_and_never_best(cmp):
    assert cmp.candidates[0].baseline and cmp.candidates[0].name == "current (no change)"
    assert all("current (no change)" not in r.best for r in cmp.rows)
    assert cmp.footholds == [WEB]  # default: internet-exposed workloads


def test_attack_path_exposure_reuses_phase2_checks(cmp):
    exposed, best = _row(cmp, "Attack paths still exposed")
    assert exposed == {"current (no change)": 2, "db only": 1, "db + cache": 0}
    assert best == ["db + cache"]
    db_only = next(c for c in cmp.candidates if c.name == "db only")
    assert db_only.still_exposed_paths == [f"{WEB} -> {CACHE}"]


def test_sensitive_reachability_drops_with_each_policy(cmp):
    direct, _ = _row(cmp, "Sensitive pairs reachable directly")
    assert direct["current (no change)"] > direct["db only"] > direct["db + cache"]


def test_complexity_is_plain_counts_and_favours_the_smaller_candidate(cmp, snapshot):
    c = policy_compare.complexity([build_policy(snapshot.discovery.workload(DB))])
    # db policy: 2 rules (api, worker), each peer = namespace + pod selector; plus the policy's own app=db.
    assert (c.policies, c.rules, c.peers, c.selector_terms, c.ip_blocks, c.distinct_ports) == (1, 2, 2, 5, 0, 1)
    _, best = _row(cmp, "Rules")
    assert best == ["db only"]


def test_breaking_legitimate_traffic_is_shown_not_hidden(snapshot):
    deny = policy_compare.parse_manifest(_deny_all_db(), snapshot.discovery)
    cmp = policy_compare.compare(snapshot, [_cand(snapshot, "least privilege", DB), ("deny all db", [deny], [], True)], [])
    broken, best = _row(cmp, "Legitimate flows broken")
    assert broken["deny all db"] == 2 and broken["least privilege"] == 0
    assert best == ["least privilege"]
    deny_result = next(c for c in cmp.candidates if c.name == "deny all db")
    assert deny_result.safe is False and not deny_result.legitimate_preserved
    assert "manually" in deny_result.how_to_apply  # raw manifests aren't enforced by Heracross


def test_unsupported_features_in_a_candidate_are_flagged(snapshot):
    manifest = _deny_all_db()
    manifest["spec"]["ingress"] = [{"ports": [{"protocol": "UDP", "port": 5432}]}]
    udp = policy_compare.parse_manifest(manifest, snapshot.discovery)
    cmp = policy_compare.compare(snapshot, [("udp rule", [udp], [], True)], [])
    understood, _ = _row(cmp, "Simulator fully understands it")
    assert understood["udp rule"] is False and understood["current (no change)"] is True
    assert cmp.candidates[1].safe is False


def test_resolve_uses_stored_recommendations_and_manifests(snapshot):
    refresh_recommendations(snapshot)
    request = CompareRequest(candidates=[
        CandidateSpec(name="recs", recommendation_ids=["harden-hx-data-db", "harden-hx-data-cache"]),
        CandidateSpec(name="mixed", recommendation_ids=["harden-hx-data-cache"], manifests=[_deny_all_db()]),
    ], footholds=[WEB, "hx-app/api"])
    cmp = policy_compare.run(request, snapshot)
    assert [c.name for c in cmp.candidates] == ["current (no change)", "recs", "mixed"]
    assert cmp.candidates[1].policy_names == ["hx-data/heracross-harden-db", "hx-data/heracross-harden-cache"]
    assert "Approve and enforce" in cmp.candidates[1].how_to_apply
    assert cmp.footholds == [WEB, "hx-app/api"]


@pytest.mark.parametrize("request_, status", [
    (CompareRequest(candidates=[]), 400),
    (CompareRequest(candidates=[CandidateSpec(name="empty")]), 400),
    (CompareRequest(candidates=[CandidateSpec(name="a", recommendation_ids=["harden-hx-data-db"])] * 2), 400),
    (CompareRequest(candidates=[CandidateSpec(name="a", recommendation_ids=["harden-nothing"])]), 404),
    (CompareRequest(candidates=[CandidateSpec(name="a", recommendation_ids=["harden-hx-data-db"])], footholds=["hx-app/ghost"]), 404),
    (CompareRequest(candidates=[CandidateSpec(name="a", manifests=[{**_deny_all_db(), "metadata": {"name": "x", "namespace": "kube-system"}}])]), 400),
])
def test_bad_requests_are_rejected(snapshot, request_, status):
    refresh_recommendations(snapshot)
    with pytest.raises(HTTPException) as exc:
        policy_compare.run(request_, snapshot)
    assert exc.value.status_code == status


def test_comparison_never_approves_or_enforces_anything(snapshot):
    refresh_recommendations(snapshot)
    before = {r["id"]: r["status"] for r in store.list_recommendations()}
    events_before = len(audit_log.events())
    policy_compare.run(CompareRequest(candidates=[CandidateSpec(name="a", recommendation_ids=["harden-hx-data-db"])]), snapshot)
    assert {r["id"]: r["status"] for r in store.list_recommendations()} == before
    assert len(audit_log.events()) == events_before


def test_query_form_and_html(monkeypatch, snapshot):
    monkeypatch.setattr(main, "get_snapshot", lambda refresh=False: snapshot)
    assert policy_compare.spec_from_query("harden-hx-data-db, harden-hx-data-cache").recommendation_ids == ["harden-hx-data-db", "harden-hx-data-cache"]

    result = main.policies_compare_query(candidate=["harden-hx-data-db", "harden-hx-data-db,harden-hx-data-cache"], foothold=[], format="json")
    assert [c.name for c in result.candidates][1:] == ["harden-hx-data-db", "harden-hx-data-db + harden-hx-data-cache"]

    html = main.policies_compare_query(candidate=["harden-hx-data-db"], foothold=[], format="html").body.decode()
    assert "does not pick or enforce a winner" in html and "current (no change)" in html


def test_html_escapes_candidate_names(snapshot):
    cmp = policy_compare.compare(snapshot, [("<b>x</b>", [build_policy(snapshot.discovery.workload(DB))], [], False)], [])
    html = policy_compare.render(cmp)
    assert "<b>x</b>" not in html and "&lt;b&gt;x&lt;/b&gt;" in html


def test_post_endpoint(monkeypatch, snapshot):
    monkeypatch.setattr(main, "get_snapshot", lambda refresh=False: snapshot)
    out = main.policies_compare(CompareRequest(candidates=[CandidateSpec(name="db", manifests=[to_manifest(build_policy(snapshot.discovery.workload(DB)))])]))
    assert out.candidates[1].policy_names == ["hx-data/heracross-harden-db"]
