import networkx as nx

from app.discovery import build_snapshot
from app.graph import SENSITIVE_APPS, build_graph
from app.models import DiscoverySnapshot, RiskFinding

# An edge is only flagged once its matched rules add up to this much. Chosen
# so that "reaches a sensitive target" + "target has no NetworkPolicy yet"
# alone (score 2) is NOT enough on its own -- that would also catch the
# legitimate API -> DB edge. Only the "bypasses an existing intermediary"
# rule (worth 2) pushes an edge over the line, which is exactly the signal
# that distinguishes an unnecessary shortcut like Web -> DB from a required,
# direct, tiered access like API -> DB.
RISK_THRESHOLD = 3


def _has_ingress_restriction(snapshot: DiscoverySnapshot, target_app: str) -> bool:
    return any(
        policy.pod_selector.get("app") == target_app
        for policy in snapshot.network_policies
    )


def _find_bypassed_intermediate(graph: nx.DiGraph, source: str, target: str) -> str | None:
    """If source can also reach target indirectly through some other node
    that source directly talks to, the direct source->target edge bypasses
    that intermediary."""
    for intermediate in graph.successors(source):
        if intermediate != target and graph.has_edge(intermediate, target):
            return intermediate
    return None


def assess_risks(namespace: str) -> list[RiskFinding]:
    graph = build_graph(namespace)
    snapshot = build_snapshot(namespace)

    findings = []
    for source, target, data in graph.edges(data=True):
        if not data["reachable"]:
            continue

        reasons = []
        score = 0

        if target in SENSITIVE_APPS:
            reasons.append(f"'{target}' is labeled sensitive (holds application data)")
            score += 1

        if not _has_ingress_restriction(snapshot, target):
            reasons.append(f"no NetworkPolicy currently restricts ingress to '{target}'")
            score += 1

        bypassed = _find_bypassed_intermediate(graph, source, target)
        if bypassed:
            reasons.append(
                f"'{source}' already reaches '{target}' indirectly via '{bypassed}' "
                f"('{source}' -> '{bypassed}' -> '{target}'), so this direct edge "
                f"bypasses that intermediary"
            )
            score += 2

        if score >= RISK_THRESHOLD:
            findings.append(
                RiskFinding(source=source, target=target, score=score, reasons=reasons)
            )

    return findings
