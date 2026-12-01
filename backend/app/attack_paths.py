from typing import Iterable, Optional

import networkx as nx

from app.models import (
    AttackPath,
    AttackPathCheck,
    AttackRun,
    BlastDelta,
    BlastRadius,
    DiscoverySnapshot,
    Flow,
    LateralPath,
    PathEdge,
    Snapshot,
)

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


# ---------- attack-path containment (Phase 2) ----------
#
# Everything below is plain graph work over reachability that has already
# been observed (probe matrix, simulated recon) or predicted (what-if). None
# of it touches the cluster.

# A reachable edge mapped to whether it is purely declared-legitimate.
EdgeIntent = dict[tuple[str, str], bool]


def overlay_recon(snapshot: Snapshot, run: Optional[AttackRun]) -> Snapshot:
    """The snapshot with the foothold's outgoing flows replaced by what the
    simulated recon actually saw. The recon is the fresher, attacker's-eye
    observation of the foothold's direct reach; every other edge still
    comes from the controlled probe matrix."""
    if run is None:
        return snapshot
    seen = {(a.target, a.port): a.reached for a in run.attempts}
    flows = [
        f.model_copy(update={"reachable": seen[(f.target, f.port)]})
        if f.source == run.foothold and (f.target, f.port) in seen
        else f
        for f in snapshot.flows
    ]
    return snapshot.model_copy(update={"flows": flows})


def edge_intent(items: Iterable[tuple[str, str, bool, Optional[bool]]]) -> EdgeIntent:
    """items: (source, target, intended, reachable) per flow. Returns every
    reachable workload-to-workload edge, True when all of its reachable
    flows are declared intent (so a policy can't remove it without breaking
    the application), False when at least one is unintended."""
    out: EdgeIntent = {}
    for source, target, intended, reachable in items:
        if not reachable:
            continue
        out[(source, target)] = out.get((source, target), True) and intended
    return out


def flow_edge_intent(flows: Iterable[Flow]) -> EdgeIntent:
    return edge_intent((f.source, f.target, f.intended, f.reachable) for f in flows)


def lateral_paths(discovery: DiscoverySnapshot, edges: EdgeIntent, foothold: str) -> list[LateralPath]:
    """Direct and transitive lateral-movement paths from the foothold to
    every sensitive workload it can reach, most sensitive first."""
    radius = blast_radius(reachability_graph(edges), discovery, foothold)
    return [
        LateralPath(
            target=p.target,
            sensitivity=p.sensitivity,
            hops=p.hops,
            kind="direct" if len(p.hops) == 2 else "transitive",
            edges=[PathEdge(source=a, target=b, intended=edges[(a, b)]) for a, b in zip(p.hops, p.hops[1:])],
        )
        for p in radius.paths_to_sensitive
    ]


def unintended_on_routes(edges: EdgeIntent, foothold: str, target: str) -> list[tuple[str, str]]:
    """Unintended edges that lie on at least one foothold -> target walk:
    every edge a policy could remove that might matter for this target
    (the candidate pool; shortcut_edges says which ones actually do)."""
    graph = reachability_graph(edges)
    if foothold not in graph or target not in graph:
        return []
    from_foothold = nx.descendants(graph, foothold) | {foothold}
    to_target = nx.ancestors(graph, target) | {target}
    return sorted((u, v) for (u, v), ok in edges.items() if not ok and u in from_foothold and v in to_target)


def _shortest(graph: nx.DiGraph, source: str, target: str) -> Optional[int]:
    if source not in graph or target not in graph or not nx.has_path(graph, source, target):
        return None
    return nx.shortest_path_length(graph, source, target)


def shortcut_edges(edges: EdgeIntent, foothold: str, target: str) -> list[tuple[str, str]]:
    """Unintended edges that give an attacker at `foothold` a SHORTER way to
    `target` than declared-legitimate flows alone would (fewer workloads to
    compromise on the way), or the only way at all. Empty means policy
    cannot shrink this exposure further without breaking intended traffic.
    A detour through an unintended edge that is no shorter than the
    legitimate route is not counted: removing it changes nothing for this
    target."""
    graph = reachability_graph(edges)
    best = _shortest(graph, foothold, target)
    if best is None:
        return []
    legit = _shortest(reachability_graph([e for e, ok in edges.items() if ok]), foothold, target)
    if legit is not None and legit <= best:
        return []
    on_shortest = {(a, b) for p in nx.all_shortest_paths(graph, foothold, target) for a, b in zip(p, p[1:])}
    return sorted(e for e in on_shortest if not edges[e])


def check_path(path: LateralPath, foothold: str, after: EdgeIntent) -> AttackPathCheck:
    graph = reachability_graph(after)
    cut = [f"{a}->{b}" for a, b in zip(path.hops, path.hops[1:]) if (a, b) not in after]
    reachable = _shortest(graph, foothold, path.target) is not None
    residual = nx.shortest_path(graph, foothold, path.target) if reachable else []
    unintended = [f"{a}->{b}" for a, b in shortcut_edges(after, foothold, path.target)]
    route = " -> ".join(path.hops)

    if not reachable:
        status = "closed"
        explanation = f"{path.target} is no longer reachable from {foothold} by any route (cut: {', '.join(cut)})."
    elif unintended:
        status = "still-exposed"
        explanation = (
            f"{path.target} is still reachable from {foothold} via {' -> '.join(residual)}, and unintended flow(s) "
            f"{', '.join(unintended)} give the attacker that shortcut; another containment policy is needed."
        )
    else:
        status = "legitimate-only"
        middle = residual[1:-1]
        lead = f"The path {route} is cut. " if cut else f"The path {route} is made only of declared-legitimate flows. "
        explanation = lead + (
            f"{path.target} remains reachable only via declared-legitimate hops ({' -> '.join(residual)})"
            + (f", so an attacker would have to compromise {', '.join(middle)} as well" if middle else "")
            + "; network policy cannot remove these without breaking the application."
        )
    return AttackPathCheck(
        foothold=foothold,
        target=path.target,
        sensitivity=path.sensitivity,
        hops_before=path.hops,
        path_closed=bool(cut),
        still_reachable=reachable,
        residual_hops=residual,
        residual_unintended=unintended,
        status=status,
        explanation=explanation,
    )


def check_attack_paths(discovery: DiscoverySnapshot, foothold: str, before: EdgeIntent, after: EdgeIntent) -> list[AttackPathCheck]:
    """For every sensitive path from the foothold that exists before the
    change, is it closed after it?"""
    return [check_path(p, foothold, after) for p in lateral_paths(discovery, before, foothold)]


def path_is_contained(check: AttackPathCheck) -> bool:
    """A path counts as contained when no policy-fixable route remains."""
    return check.status in ("closed", "legitimate-only")
