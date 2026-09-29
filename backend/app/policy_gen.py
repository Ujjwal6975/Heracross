from app.graph import build_graph
from app.models import Recommendation

POLICY_LABEL_MANAGED_BY = "app.kubernetes.io/managed-by"
POLICY_LABEL_RECOMMENDATION_ID = "heracross.io/recommendation-id"


def _allowed_sources(namespace: str, target: str, blocked_source: str) -> list[str]:
    """Everyone who currently, legitimately reaches target, other than the
    source we're blocking. Recomputed at generation time so the policy
    reflects the cluster's current topology, not a stale snapshot."""
    graph = build_graph(namespace)
    allowed = {
        pred
        for pred, _, data in graph.in_edges(target, data=True)
        if pred != blocked_source and data.get("reachable")
    }
    return sorted(allowed)


def build_network_policy(namespace: str, recommendation: Recommendation) -> dict:
    allowed_sources = _allowed_sources(namespace, recommendation.target, recommendation.source)

    ingress_rules = [
        {"from": [{"podSelector": {"matchLabels": {"app": app_name}}}]}
        for app_name in allowed_sources
    ]

    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": f"heracross-deny-{recommendation.source}-to-{recommendation.target}",
            "namespace": namespace,
            "labels": {
                POLICY_LABEL_MANAGED_BY: "heracross",
                # Kubernetes label values can't contain ':', so this is a
                # source-target-only slug, not the full "namespace:..." id
                # used as the recommendation's primary key.
                POLICY_LABEL_RECOMMENDATION_ID: f"{recommendation.source}-to-{recommendation.target}",
            },
        },
        "spec": {
            "podSelector": {"matchLabels": {"app": recommendation.target}},
            "policyTypes": ["Ingress"],
            "ingress": ingress_rules,
        },
    }
