from unittest.mock import patch

import networkx as nx

from app.models import Recommendation
from app.policy_gen import build_network_policy


def _make_recommendation(source: str = "web", target: str = "db") -> Recommendation:
    return Recommendation(
        id=f"heracross-lab:{source}-to-{target}",
        namespace="heracross-lab",
        source=source,
        target=target,
        score=4,
        reasons=["because"],
        action="DENY",
        status="approved",
        created_at="2026-01-01T00:00:00+00:00",
    )


@patch("app.policy_gen.build_graph")
def test_policy_allows_the_other_legitimate_source_but_not_the_blocked_one(mock_build_graph):
    graph = nx.DiGraph()
    graph.add_edge("web", "api", reachable=True)
    graph.add_edge("web", "db", reachable=True)
    graph.add_edge("api", "db", reachable=True)
    mock_build_graph.return_value = graph

    policy = build_network_policy("heracross-lab", _make_recommendation())

    assert policy["spec"]["podSelector"]["matchLabels"]["app"] == "db"
    allowed_apps = {
        rule["podSelector"]["matchLabels"]["app"]
        for ingress in policy["spec"]["ingress"]
        for rule in ingress["from"]
    }
    assert allowed_apps == {"api"}


@patch("app.policy_gen.build_graph")
def test_policy_denies_everything_when_no_other_source_exists(mock_build_graph):
    graph = nx.DiGraph()
    graph.add_edge("web", "db", reachable=True)
    mock_build_graph.return_value = graph

    policy = build_network_policy("heracross-lab", _make_recommendation())

    assert policy["spec"]["ingress"] == []


@patch("app.policy_gen.build_graph")
def test_policy_label_value_has_no_colon(mock_build_graph):
    """Kubernetes label values can't contain ':' -- this guards against the
    recommendation id's "namespace:source-to-target" format ever leaking
    into a label as-is, which would make the generated policy invalid."""
    graph = nx.DiGraph()
    graph.add_edge("web", "db", reachable=True)
    mock_build_graph.return_value = graph

    policy = build_network_policy("heracross-lab", _make_recommendation())

    label_value = policy["metadata"]["labels"]["heracross.io/recommendation-id"]
    assert ":" not in label_value
