"""Rule-based, explainable risk scoring for flows that are reachable but not
in the declared intent. Each rule is a fixed number of points with a
plain-English reason; the score is just their sum. Deliberately simple so
every number on screen can be traced back to a rule.

    target sensitivity high            +3
    target sensitivity medium          +2
    source is internet-exposed         +2
    skips a zone (e.g. dmz -> data)    +2
    crosses one zone boundary          +1
    target has no ingress policy       +1
    bypasses a legitimate intermediary +1

Bands: critical >= 7, high 5-6, medium 3-4, low < 3.
"""

from app.models import DiscoverySnapshot, Flow, RiskFactor, RiskFinding, Snapshot
from app.simulator import policy_selects


def severity_for(score: int) -> str:
    if score >= 7:
        return "critical"
    if score >= 5:
        return "high"
    if score >= 3:
        return "medium"
    return "low"


def _legitimate_intermediary(flow: Flow, flows: list[Flow]) -> str | None:
    """A workload the source already reaches that is itself *intended* to
    reach the target. If one exists, the direct edge is a shortcut around
    the path the architecture meant traffic to take."""
    reached = {f.target for f in flows if f.source == flow.source and f.reachable}
    for f in flows:
        if f.target == flow.target and f.intended and f.reachable and f.source in reached and f.source != flow.source:
            return f.source
    return None


def score_flow(flow: Flow, discovery: DiscoverySnapshot, flows: list[Flow]) -> RiskFinding | None:
    if flow.intended or not flow.reachable:
        return None
    source = discovery.workload(flow.source)
    target = discovery.workload(flow.target)
    if source is None or target is None:
        return None

    factors: list[RiskFactor] = []

    if target.sensitivity == "high":
        factors.append(RiskFactor(rule="sensitive-target", points=3, explanation=f"'{target.id}' holds high-sensitivity data"))
    elif target.sensitivity == "medium":
        factors.append(RiskFactor(rule="sensitive-target", points=2, explanation=f"'{target.id}' holds medium-sensitivity data"))

    if source.internet_exposed:
        factors.append(
            RiskFactor(rule="exposed-source", points=2, explanation=f"'{source.id}' is internet-facing, so it is the likeliest workload to be compromised first")
        )

    zone_gap = abs(target.zone_order - source.zone_order)
    if zone_gap >= 2:
        factors.append(
            RiskFactor(rule="zone-skip", points=2, explanation=f"jumps from the {source.zone} zone straight to the {target.zone} zone, skipping the tier in between")
        )
    elif zone_gap == 1:
        factors.append(RiskFactor(rule="zone-crossing", points=1, explanation=f"crosses a zone boundary ({source.zone} -> {target.zone})"))

    if not any(policy_selects(p, target) for p in discovery.network_policies):
        factors.append(RiskFactor(rule="no-ingress-policy", points=1, explanation=f"no NetworkPolicy restricts ingress to '{target.id}'"))

    via = _legitimate_intermediary(flow, flows)
    if via:
        factors.append(
            RiskFactor(rule="bypass", points=1, explanation=f"'{source.id}' already reaches '{target.id}' the intended way via '{via}'; this direct path bypasses it")
        )

    score = sum(f.points for f in factors)
    return RiskFinding(source=flow.source, target=flow.target, port=flow.port, score=score, severity=severity_for(score), factors=factors)


def assess(snapshot: Snapshot) -> list[RiskFinding]:
    findings = [score_flow(f, snapshot.discovery, snapshot.flows) for f in snapshot.flows]
    return sorted((f for f in findings if f), key=lambda f: (-f.score, f.source, f.target))
