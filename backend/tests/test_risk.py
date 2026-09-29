from unittest.mock import patch

import networkx as nx

from app.models import DiscoverySnapshot, NetworkPolicyInfo
from app.risk import _find_bypassed_intermediate, _has_ingress_restriction, assess_risks


def _make_graph(web_to_db_reachable: bool = True) -> nx.DiGraph:
    graph = nx.DiGraph()
    graph.add_node("web")
    graph.add_node("api")
    graph.add_node("db")
    graph.add_edge("web", "api", reachable=True)
    graph.add_edge("web", "db", reachable=web_to_db_reachable)
    graph.add_edge("api", "db", reachable=True)
    return graph


def _make_snapshot(policies=None) -> DiscoverySnapshot:
    return DiscoverySnapshot(
        namespace="heracross-lab",
        pods=[],
        services=[],
        network_policies=policies or [],
        role_bindings=[],
    )


def test_find_bypassed_intermediate_detects_the_shortcut():
    graph = _make_graph()
    assert _find_bypassed_intermediate(graph, "web", "db") == "api"


def test_find_bypassed_intermediate_is_none_for_a_direct_tiered_edge():
    graph = _make_graph()
    # api -> db has no other node api also points to that also reaches db
    assert _find_bypassed_intermediate(graph, "api", "db") is None


def test_has_ingress_restriction_true_when_a_policy_targets_the_app():
    snapshot = _make_snapshot(
        policies=[NetworkPolicyInfo(name="p", pod_selector={"app": "db"}, policy_types=["Ingress"])]
    )
    assert _has_ingress_restriction(snapshot, "db") is True


def test_has_ingress_restriction_false_when_no_policy_matches():
    snapshot = _make_snapshot(policies=[])
    assert _has_ingress_restriction(snapshot, "db") is False


@patch("app.risk.build_snapshot")
@patch("app.risk.build_graph")
def test_assess_risks_flags_only_the_bypassing_edge(mock_build_graph, mock_build_snapshot):
    """The core design property of the risk engine: Web->DB (an unnecessary
    shortcut around the API tier) must be flagged, while API->DB (the
    legitimate, required access to the same sensitive target) must not be --
    otherwise every access to a sensitive service would get flagged."""
    mock_build_graph.return_value = _make_graph()
    mock_build_snapshot.return_value = _make_snapshot(policies=[])

    findings = assess_risks("heracross-lab")

    flagged_edges = {(f.source, f.target) for f in findings}
    assert flagged_edges == {("web", "db")}


@patch("app.risk.build_snapshot")
@patch("app.risk.build_graph")
def test_assess_risks_ignores_edges_that_are_already_unreachable(mock_build_graph, mock_build_snapshot):
    """Once a path is actually blocked (e.g. after enforcement), it should
    no longer show up as a risk finding."""
    mock_build_graph.return_value = _make_graph(web_to_db_reachable=False)
    mock_build_snapshot.return_value = _make_snapshot(policies=[])

    findings = assess_risks("heracross-lab")

    assert findings == []
