from app.models import INTERNET, IpBlock, NetworkPolicyInfo, PolicyPeer, PolicyRule
from app.simulator import is_allowed, merge_policies, policy_selects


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
