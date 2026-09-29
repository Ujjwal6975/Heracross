from app.attack_paths import blast_radius, reachability_graph, reachable_edges
from tests.conftest import make_snapshot


def _radius(snap, source):
    graph = reachability_graph(reachable_edges(snap.flows))
    return blast_radius(graph, snap.discovery, source)


def test_compromised_web_directly_reaches_every_service_in_default_allow(snapshot):
    radius = _radius(snapshot, "hx-dmz/web")
    # worker exposes no Service, so nothing can connect to it.
    assert radius.direct == ["hx-app/api", "hx-app/auth", "hx-data/cache", "hx-data/db"]
    assert radius.direct_score == 1 + 1 + 3 + 5


def test_hardening_cuts_direct_reach_but_legitimate_hops_keep_a_transitive_path(discovery):
    snap = make_snapshot(discovery, unreachable={("hx-dmz/web", "hx-data/db"), ("hx-dmz/web", "hx-data/cache")})
    radius = _radius(snap, "hx-dmz/web")

    assert radius.direct == ["hx-app/api", "hx-app/auth"]
    assert radius.direct_score == 2
    db_path = next(p for p in radius.paths_to_sensitive if p.target == "hx-data/db")
    assert len(db_path.hops) == 3  # web -> (api or auth) -> db


def test_most_sensitive_paths_come_first(snapshot):
    radius = _radius(snapshot, "hx-dmz/web")
    assert radius.paths_to_sensitive[0].target == "hx-data/db"


def test_unknown_source_has_empty_blast_radius(snapshot):
    radius = _radius(snapshot, "hx-app/does-not-exist")
    assert radius.direct == [] and radius.transitive == [] and radius.transitive_score == 0
