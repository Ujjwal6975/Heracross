from app.models import (
    INTERNET,
    DiscoverySnapshot,
    IpBlock,
    MatchExpression,
    NetworkPolicyInfo,
    PolicyPeer,
    PolicyRule,
    PortMatch,
    ServiceTarget,
    Workload,
    ZoneInfo,
)
from app.simulator import (
    is_allowed,
    is_egress_allowed,
    merge_policies,
    policy_selects,
    policy_selects_egress,
    policy_understood,
    predict,
)


def _policy(target_app="db", namespace="hx-data", rules=None, types=("Ingress",), name="p"):
    return NetworkPolicyInfo(
        name=name,
        namespace=namespace,
        labels={},
        pod_selector={"app": target_app},
        policy_types=list(types),
        ingress=rules or [],
    )


def _allowed(discovery, source, target, port, policies):
    return is_allowed(source, discovery.workload(target), port, policies, discovery)[0]


def test_no_policy_means_default_allow(discovery):
    assert _allowed(discovery, "hx-dmz/web", "hx-data/db", 5432, [])


def test_namespace_and_pod_selector_together_allow_only_that_workload(discovery):
    policy = _policy(
        rules=[
            PolicyRule(
                peers=[PolicyPeer(namespace_selector={"kubernetes.io/metadata.name": "hx-app"}, pod_selector={"app": "api"})],
                ports=[5432],
            )
        ]
    )
    assert _allowed(discovery, "hx-app/api", "hx-data/db", 5432, [policy])
    assert not _allowed(discovery, "hx-dmz/web", "hx-data/db", 5432, [policy])
    assert not _allowed(discovery, "hx-app/worker", "hx-data/db", 5432, [policy])
    assert not _allowed(discovery, "hx-app/api", "hx-data/db", 6379, [policy])


def test_bare_pod_selector_never_matches_other_namespaces(discovery):
    policy = _policy(rules=[PolicyRule(peers=[PolicyPeer(pod_selector={"app": "api"})], ports=[])])
    assert not _allowed(discovery, "hx-app/api", "hx-data/db", 5432, [policy])


def test_empty_namespace_selector_matches_every_namespace(discovery):
    policy = _policy(rules=[PolicyRule(peers=[PolicyPeer(namespace_selector={}, pod_selector={"app": "api"})], ports=[])])
    assert _allowed(discovery, "hx-app/api", "hx-data/db", 5432, [policy])


def test_ip_block_with_pod_cidr_excepted_admits_internet_but_not_pods(discovery):
    policy = _policy(
        target_app="web",
        namespace="hx-dmz",
        rules=[PolicyRule(peers=[PolicyPeer(ip_block=IpBlock(cidr="0.0.0.0/0", except_=["192.168.0.0/16"]))], ports=[8000])],
    )
    assert _allowed(discovery, INTERNET, "hx-dmz/web", 8000, [policy])
    assert not _allowed(discovery, "hx-app/api", "hx-dmz/web", 8000, [policy])


def test_rule_with_no_peers_allows_everyone_on_its_ports(discovery):
    policy = _policy(rules=[PolicyRule(peers=[], ports=[5432])])
    assert _allowed(discovery, "hx-dmz/web", "hx-data/db", 5432, [policy])


def test_policy_with_no_rules_isolates_and_denies_everything(discovery):
    assert not _allowed(discovery, "hx-app/api", "hx-data/db", 5432, [_policy(rules=[])])


def test_egress_only_policy_does_not_isolate_for_ingress(discovery):
    policy = _policy(types=("Egress",))
    assert not policy_selects(policy, discovery.workload("hx-data/db"))


def test_merge_replaces_policies_with_the_same_name():
    old = _policy(name="same", rules=[])
    new = _policy(name="same", rules=[PolicyRule(peers=[], ports=[])])
    other = _policy(name="other")
    merged = merge_policies([old, other], [new])
    assert new in merged and other in merged and old not in merged


# ---------- matchExpressions ----------

def test_match_expression_in_selects_only_the_listed_workloads(discovery):
    policy = _policy(
        rules=[
            PolicyRule(
                peers=[
                    PolicyPeer(
                        namespace_selector={"kubernetes.io/metadata.name": "hx-app"},
                        pod_match_expressions=[MatchExpression(key="app", operator="In", values=["api", "worker"])],
                    )
                ],
                ports=[5432],
            )
        ]
    )
    assert _allowed(discovery, "hx-app/api", "hx-data/db", 5432, [policy])
    assert _allowed(discovery, "hx-app/worker", "hx-data/db", 5432, [policy])
    assert not _allowed(discovery, "hx-app/auth", "hx-data/db", 5432, [policy])


def test_match_expression_not_in_excludes_the_listed_workload(discovery):
    policy = _policy(
        rules=[
            PolicyRule(
                peers=[
                    PolicyPeer(
                        namespace_selector={"kubernetes.io/metadata.name": "hx-app"},
                        pod_match_expressions=[MatchExpression(key="app", operator="NotIn", values=["auth"])],
                    )
                ],
                ports=[5432],
            )
        ]
    )
    assert _allowed(discovery, "hx-app/api", "hx-data/db", 5432, [policy])
    assert not _allowed(discovery, "hx-app/auth", "hx-data/db", 5432, [policy])


def test_match_expression_exists_and_does_not_exist(discovery):
    # Only hx-dmz/web carries heracross.io/exposure in the shared fixture.
    exists_policy = _policy(
        target_app="api",
        namespace="hx-app",
        rules=[
            PolicyRule(
                peers=[PolicyPeer(namespace_selector={}, pod_match_expressions=[MatchExpression(key="heracross.io/exposure", operator="Exists")])],
                ports=[],
            )
        ],
    )
    assert _allowed(discovery, "hx-dmz/web", "hx-app/api", 8000, [exists_policy])
    assert not _allowed(discovery, "hx-app/auth", "hx-app/api", 8000, [exists_policy])

    not_exists_policy = _policy(
        target_app="api",
        namespace="hx-app",
        rules=[
            PolicyRule(
                peers=[PolicyPeer(namespace_selector={}, pod_match_expressions=[MatchExpression(key="heracross.io/exposure", operator="DoesNotExist")])],
                ports=[],
            )
        ],
    )
    assert _allowed(discovery, "hx-app/auth", "hx-app/api", 8000, [not_exists_policy])
    assert not _allowed(discovery, "hx-dmz/web", "hx-app/api", 8000, [not_exists_policy])


def test_unknown_operator_does_not_match_rather_than_silently_passing(discovery):
    policy = _policy(
        rules=[
            PolicyRule(
                peers=[PolicyPeer(namespace_selector={}, pod_match_expressions=[MatchExpression(key="app", operator="Bogus", values=["api"])])],
                ports=[],
            )
        ]
    )
    assert not _allowed(discovery, "hx-app/api", "hx-data/db", 5432, [policy])


# ---------- named ports and endPort ranges ----------

def _solo_discovery(container_ports: dict[str, int] | None = None) -> DiscoverySnapshot:
    """A minimal two-workload snapshot giving full control over
    container_ports, independent of the shared `discovery` fixture."""
    zones = [
        ZoneInfo(namespace="hx-app", zone="app", order=1, labels={"kubernetes.io/metadata.name": "hx-app"}),
        ZoneInfo(namespace="hx-data", zone="data", order=2, labels={"kubernetes.io/metadata.name": "hx-data"}),
    ]
    workloads = [
        Workload(
            id="hx-app/api", namespace="hx-app", name="api", zone="app", zone_order=1,
            labels={"app": "api"}, sensitivity="low", internet_exposed=False,
            pod_name="api-pod", pod_ip="192.168.1.1", ready=True,
        ),
        Workload(
            id="hx-data/db", namespace="hx-data", name="db", zone="data", zone_order=2,
            labels={"app": "db"}, sensitivity="high", internet_exposed=False,
            pod_name="db-pod", pod_ip="192.168.1.2", ready=True,
            container_ports=container_ports or {},
        ),
    ]
    services = [ServiceTarget(workload_id="hx-data/db", namespace="hx-data", name="db", cluster_ip="10.0.0.1", ports=[5432])]
    return DiscoverySnapshot(zones=zones, workloads=workloads, services=services, network_policies=[])


def test_named_port_resolves_against_the_destination_workloads_container_ports():
    disc = _solo_discovery(container_ports={"postgres": 5432})
    policy = _policy(rules=[PolicyRule(peers=[], port_matches=[PortMatch(port_name="postgres")])])
    assert _allowed(disc, "hx-app/api", "hx-data/db", 5432, [policy])
    assert not _allowed(disc, "hx-app/api", "hx-data/db", 9999, [policy])


def test_unresolvable_named_port_is_denied_not_silently_allowed():
    disc = _solo_discovery()  # db declares no named container ports
    policy = _policy(rules=[PolicyRule(peers=[], port_matches=[PortMatch(port_name="postgres")])])
    allowed, reason, unsupported = is_allowed("hx-app/api", disc.workload("hx-data/db"), 5432, [policy], disc)
    assert not allowed
    assert "could not be resolved" in reason


def test_end_port_range_is_inclusive_on_both_bounds():
    disc = _solo_discovery()
    policy = _policy(rules=[PolicyRule(peers=[], port_matches=[PortMatch(port=8000, end_port=8010)])])
    assert _allowed(disc, "hx-app/api", "hx-data/db", 8000, [policy])
    assert _allowed(disc, "hx-app/api", "hx-data/db", 8010, [policy])
    assert not _allowed(disc, "hx-app/api", "hx-data/db", 7999, [policy])
    assert not _allowed(disc, "hx-app/api", "hx-data/db", 8011, [policy])


# ---------- egress ----------

def _egress_policy(source_app="web", namespace="hx-dmz", rules=None, name="eg"):
    return NetworkPolicyInfo(
        name=name, namespace=namespace, labels={}, pod_selector={"app": source_app},
        policy_types=["Egress"], ingress=[], egress=rules or [],
    )


def test_ingress_only_policy_does_not_isolate_for_egress(discovery):
    ingress_only = _policy(target_app="web", namespace="hx-dmz", types=("Ingress",))
    assert not policy_selects_egress(ingress_only, discovery.workload("hx-dmz/web"))

    egress_typed = _egress_policy(source_app="web")
    assert policy_selects_egress(egress_typed, discovery.workload("hx-dmz/web"))


def test_egress_policy_blocks_a_destination_its_rules_do_not_list(discovery):
    eg = _egress_policy(
        rules=[PolicyRule(peers=[PolicyPeer(namespace_selector={"kubernetes.io/metadata.name": "hx-app"}, pod_selector={"app": "api"})], ports=[8000])]
    )
    # db has no ingress policy at all (default allow), yet web's egress
    # policy only permits hx-app/api:8000 -- the connection must still fail.
    ok, reason, _ = is_egress_allowed("hx-dmz/web", "hx-data/db", 5432, [eg], discovery)
    assert not ok
    assert "egress" in reason

    decisions = predict([("hx-dmz/web", "hx-data/db", 5432)], [eg], discovery)
    assert decisions[("hx-dmz/web", "hx-data/db", 5432)][0] is False


def test_egress_policy_allows_its_declared_destination(discovery):
    eg = _egress_policy(
        rules=[PolicyRule(peers=[PolicyPeer(namespace_selector={"kubernetes.io/metadata.name": "hx-app"}, pod_selector={"app": "api"})], ports=[8000])]
    )
    assert is_egress_allowed("hx-dmz/web", "hx-app/api", 8000, [eg], discovery)[0]


def test_no_egress_policy_present_matches_ingress_only_prediction(discovery):
    decisions = predict([("hx-dmz/web", "hx-data/db", 5432)], [], discovery)
    assert decisions[("hx-dmz/web", "hx-data/db", 5432)][0] is True


# ---------- unsupported-feature detection ----------

def test_policy_understood_surfaces_non_tcp_port_rules():
    policy = NetworkPolicyInfo(
        name="p", namespace="hx-data", labels={}, pod_selector={"app": "db"},
        policy_types=["Ingress"], ingress=[],
        unsupported=["ingress: a port rule uses protocol 'UDP', which is not evaluated (TCP only)"],
    )
    assert policy_understood([policy]) == ["hx-data/p: ingress: a port rule uses protocol 'UDP', which is not evaluated (TCP only)"]


def test_unsupported_feature_on_an_unrelated_policy_does_not_taint_this_decision(discovery):
    """A non-TCP (or otherwise unsupported) rule on a policy that selects a
    *different* workload must not make Heracross distrust predictions about
    workloads that policy has nothing to do with."""
    unrelated = NetworkPolicyInfo(
        name="weird", namespace="hx-app", labels={}, pod_selector={"app": "auth"},
        policy_types=["Ingress"], ingress=[], unsupported=["ingress: a port rule uses protocol 'UDP', which is not evaluated (TCP only)"],
    )
    allowed, _, unsupported = is_allowed("hx-app/api", discovery.workload("hx-data/db"), 5432, [unrelated], discovery)
    assert allowed  # db isn't selected by `unrelated` at all -> default allow
    assert unsupported == []


def test_unsupported_feature_on_the_selecting_policy_is_surfaced():
    policy = NetworkPolicyInfo(
        name="p", namespace="hx-data", labels={}, pod_selector={"app": "db"},
        policy_types=["Ingress"], ingress=[PolicyRule(peers=[], ports=[5432])],
        unsupported=["ingress: a port rule uses protocol 'UDP', which is not evaluated (TCP only)"],
    )
    disc = _solo_discovery()
    allowed, _, unsupported = is_allowed("hx-app/api", disc.workload("hx-data/db"), 5432, [policy], disc)
    assert allowed  # the TCP rule that's present still matches...
    assert unsupported == ["hx-data/p: ingress: a port rule uses protocol 'UDP', which is not evaluated (TCP only)"]  # ...but the gap is still flagged
