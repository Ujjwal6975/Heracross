from app.models import NetworkPolicyInfo, PolicyPeer, PolicyRule
from app.risk import assess, severity_for
from tests.conftest import make_snapshot


def _finding(findings, source, target):
    return next((f for f in findings if f.source == source and f.target == target), None)


def test_web_to_db_is_critical_with_every_expected_reason(snapshot):
    finding = _finding(assess(snapshot), "hx-dmz/web", "hx-data/db")

    assert finding is not None
    assert finding.severity == "critical"
    assert finding.score == 9
    assert {f.rule for f in finding.factors} == {
        "sensitive-target",
        "exposed-source",
        "zone-skip",
        "no-ingress-policy",
        "bypass",
    }


def test_intended_flows_are_never_scored(snapshot):
    findings = assess(snapshot)
    assert _finding(findings, "hx-app/api", "hx-data/db") is None
    assert _finding(findings, "hx-app/worker", "hx-data/db") is None
    assert _finding(findings, "hx-dmz/web", "hx-app/api") is None


def test_every_unintended_reachable_flow_gets_a_finding(snapshot):
    unintended = [f for f in snapshot.flows if f.reachable and not f.intended]
    assert len(assess(snapshot)) == len(unintended) == 19


def test_unreachable_flows_are_not_findings(discovery):
    snap = make_snapshot(discovery, unreachable={("hx-dmz/web", "hx-data/db")})
    assert _finding(assess(snap), "hx-dmz/web", "hx-data/db") is None


def test_no_ingress_policy_factor_drops_once_a_policy_isolates_the_target(discovery):
    discovery.network_policies.append(
        NetworkPolicyInfo(
            name="p",
            namespace="hx-data",
            labels={},
            pod_selector={"app": "db"},
            policy_types=["Ingress"],
            ingress=[PolicyRule(peers=[PolicyPeer(pod_selector={"app": "api"})], ports=[])],
        )
    )
    finding = _finding(assess(make_snapshot(discovery)), "hx-dmz/web", "hx-data/db")
    assert "no-ingress-policy" not in {f.rule for f in finding.factors}
    assert finding.score == 8


def test_severity_band_boundaries():
    assert [severity_for(s) for s in (2, 3, 4, 5, 6, 7)] == ["low", "medium", "medium", "high", "high", "critical"]
