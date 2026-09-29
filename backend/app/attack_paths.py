from typing import Iterable

import networkx as nx

from app.models import AttackPath, BlastDelta, BlastRadius, DiscoverySnapshot, Flow

# Plain, stated weights so the score can be explained in one sentence:
# "the sum of what an attacker could touch, weighted by how sensitive it is".
SENSITIVITY_WEIGHT = {"high": 5, "medium": 3, "low": 1}


def reachability_graph(edges: Iterable[tuple[str, str]]) -> nx.DiGraph:
    graph = nx.DiGraph()
    graph.add_edges_from(edges)
    return graph


def reachable_edges(flows: Iterable[Flow]) -> list[tuple[str, str]]:
    """Workload-to-workload edges that were actually observed as reachable
    (external sources are excluded; they can't be a compromised workload)."""
    return sorted({(f.source, f.target) for f in flows if f.reachable})


def blast_radius(graph: nx.DiGraph, discovery: DiscoverySnapshot, source: str) -> BlastRadius:
    """Treat `source` as compromised. Direct = what it can reach in one hop.
    Transitive = what it could reach if every workload it reaches were
    compromised in turn -- a potential upper bound, not a prediction."""
    sensitivity = {w.id: w.sensitivity for w in discovery.workloads}

    def weight(nodes):
        return sum(SENSITIVITY_WEIGHT.get(sensitivity.get(n, "low"), 1) for n in nodes)

    if source not in graph:
        return BlastRadius(source=source, direct=[], transitive=[], direct_score=0, transitive_score=0, paths_to_sensitive=[])

    direct = sorted(graph.successors(source))
    transitive = sorted(nx.descendants(graph, source))
    paths = [
        AttackPath(target=t, sensitivity=sensitivity[t], hops=nx.shortest_path(graph, source, t))
        for t in transitive
        if sensitivity.get(t, "low") != "low"
    ]
    paths.sort(key=lambda p: (-SENSITIVITY_WEIGHT[p.sensitivity], len(p.hops)))
    return BlastRadius(
        source=source,
        direct=direct,
        transitive=transitive,
        direct_score=weight(direct),
        transitive_score=weight(transitive),
        paths_to_sensitive=paths,
    )


def blast_radius_all(graph: nx.DiGraph, discovery: DiscoverySnapshot) -> list[BlastRadius]:
    return [blast_radius(graph, discovery, w.id) for w in discovery.workloads]


def blast_deltas(discovery: DiscoverySnapshot, edges_before, edges_after) -> list[BlastDelta]:
    """Per workload, how much a compromise of it could reach before vs after
    a change. Only workloads whose numbers actually move are returned."""
    before_graph, after_graph = reachability_graph(edges_before), reachability_graph(edges_after)
    deltas = []
    for w in discovery.workloads:
        b = blast_radius(before_graph, discovery, w.id)
        a = blast_radius(after_graph, discovery, w.id)
        if (b.direct_score, b.transitive_score) != (a.direct_score, a.transitive_score):
            deltas.append(
                BlastDelta(
                    source=w.id,
                    direct_before=b.direct_score,
                    direct_after=a.direct_score,
                    transitive_before=b.transitive_score,
                    transitive_after=a.transitive_score,
                )
            )
    return sorted(deltas, key=lambda d: d.direct_after - d.direct_before)
