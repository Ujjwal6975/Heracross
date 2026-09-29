from app.models import Recommendation
from app.policy_gen import build_policy, to_manifest
from app.recommend import build_recommendation
from app.risk import assess
from app.whatif import what_if


def _rec(snapshot, target):
    findings = [f for f in assess(snapshot) if f.target == target]
    data = build_recommendation(target, findings)
    return Recommendation(**data, status="approved", created_at="t", updated_at="t")


def test_db_policy_allows_exactly_the_intended_sources(discovery):
    manifest = to_manifest(build_policy(discovery.workload("hx-data/db")))

    assert manifest["spec"]["podSelector"] == {"matchLabels": {"app": "db"}}
    peers = [peer for rule in manifest["spec"]["ingress"] for peer in rule["from"]]
    assert {p["podSelector"]["matchLabels"]["app"] for p in peers} == {"api", "worker"}
    assert all(p["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"] == "hx-app" for p in peers)
    assert all(port["port"] == 5432 for rule in manifest["spec"]["ingress"] for port in rule["ports"])


def test_internet_facing_policy_admits_outside_traffic_but_excepts_pod_cidr(discovery):
    manifest = to_manifest(build_policy(discovery.workload("hx-dmz/web")))
    block = manifest["spec"]["ingress"][0]["from"][0]["ipBlock"]
    assert block == {"cidr": "0.0.0.0/0", "except": ["192.168.0.0/16"]}


def test_recommendation_blocks_every_unintended_source_of_db(snapshot):
    rec = _rec(snapshot, "hx-data/db")
    assert rec.blocks == ["hx-app/auth", "hx-data/cache", "hx-dmz/web"]
    assert rec.max_severity == "critical"


def test_whatif_blocks_unintended_db_flows_and_breaks_nothing(snapshot):
    result = what_if(_rec(snapshot, "hx-data/db"), snapshot)

    assert result.safe
    assert result.broken_intended == []
    blocked = {(p.source, p.target) for p in result.newly_blocked}
    assert blocked == {("hx-dmz/web", "hx-data/db"), ("hx-app/auth", "hx-data/db"), ("hx-data/cache", "hx-data/db")}


def test_whatif_projects_a_lower_blast_radius_for_web(snapshot):
    result = what_if(_rec(snapshot, "hx-data/db"), snapshot)
    web = next(d for d in result.blast_radius if d.source == "hx-dmz/web")
    assert web.direct_before - web.direct_after == 5  # db (high sensitivity) leaves web's direct reach


def test_internet_ingress_to_web_survives_hardening_web(snapshot):
    result = what_if(_rec(snapshot, "hx-dmz/web"), snapshot)
    internet = next(p for p in result.flows_into_target if p.source == "internet")
    assert internet.predicted_reachable
    assert result.safe
