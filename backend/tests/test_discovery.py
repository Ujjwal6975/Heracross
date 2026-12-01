"""Unit tests for the k8s-object -> Heracross-model parsing layer itself
(as opposed to test_simulator.py, which tests evaluation of already-parsed
models). These build real `kubernetes.client` objects -- pure data classes,
no API calls -- so matchExpressions, named/ranged ports, egress rules, and
the TCP-only protocol guard are exercised exactly as discovery.py will see
them from a live cluster."""

from kubernetes import client as k8s

from app.discovery import _container_ports, _parse_peer, _parse_policy, _parse_rule_ports


def _label_selector(match_labels=None, match_expressions=None):
    exprs = None
    if match_expressions:
        exprs = [k8s.V1LabelSelectorRequirement(key=k, operator=op, values=vals) for (k, op, vals) in match_expressions]
    return k8s.V1LabelSelector(match_labels=match_labels, match_expressions=exprs)


def test_parse_peer_carries_pod_match_expressions():
    peer = k8s.V1NetworkPolicyPeer(pod_selector=_label_selector(match_expressions=[("app", "In", ["api", "worker"])]))
    parsed = _parse_peer(peer)
    assert parsed.pod_selector == {}
    assert len(parsed.pod_match_expressions) == 1
    assert parsed.pod_match_expressions[0].key == "app"
    assert parsed.pod_match_expressions[0].operator == "In"
    assert parsed.pod_match_expressions[0].values == ["api", "worker"]


def test_parse_peer_carries_namespace_match_expressions():
    peer = k8s.V1NetworkPolicyPeer(namespace_selector=_label_selector(match_expressions=[("kubernetes.io/metadata.name", "Exists", [])]))
    parsed = _parse_peer(peer)
    assert parsed.namespace_selector == {}
    assert parsed.namespace_match_expressions[0].operator == "Exists"


def test_parse_rule_ports_numeric_named_and_ranged():
    ports = [
        k8s.V1NetworkPolicyPort(port=5432),
        k8s.V1NetworkPolicyPort(port="postgres"),
        k8s.V1NetworkPolicyPort(port=8000, end_port=8010),
    ]
    legacy, matches, unsupported = _parse_rule_ports(ports)

    assert legacy == [5432]  # only the plain numeric entry goes in the legacy list
    assert unsupported == []
    assert matches[0].port == 5432 and matches[0].port_name is None and matches[0].end_port is None
    assert matches[1].port_name == "postgres"
    assert matches[2].port == 8000 and matches[2].end_port == 8010


def test_parse_rule_ports_flags_non_tcp_as_unsupported_not_silently_dropped():
    ports = [k8s.V1NetworkPolicyPort(port=53, protocol="UDP"), k8s.V1NetworkPolicyPort(port=443, protocol="TCP")]
    legacy, matches, unsupported = _parse_rule_ports(ports)

    assert legacy == [443]
    assert len(matches) == 1 and matches[0].port == 443
    assert len(unsupported) == 1
    assert "UDP" in unsupported[0]


def test_parse_policy_collects_egress_rules_and_unsupported_notes():
    spec = k8s.V1NetworkPolicySpec(
        pod_selector=_label_selector(match_labels={"app": "web"}),
        policy_types=["Ingress", "Egress"],
        ingress=[k8s.V1NetworkPolicyIngressRule(ports=[k8s.V1NetworkPolicyPort(port=8000)])],
        egress=[
            k8s.V1NetworkPolicyEgressRule(
                to=[k8s.V1NetworkPolicyPeer(pod_selector=_label_selector(match_labels={"app": "api"}))],
                ports=[k8s.V1NetworkPolicyPort(port=53, protocol="UDP")],
            )
        ],
    )
    policy = k8s.V1NetworkPolicy(metadata=k8s.V1ObjectMeta(name="web-policy", namespace="hx-dmz", labels={}), spec=spec)

    parsed = _parse_policy(policy)

    assert parsed.policy_types == ["Ingress", "Egress"]
    assert len(parsed.egress) == 1
    assert parsed.egress[0].peers[0].pod_selector == {"app": "api"}
    assert parsed.unsupported == ["egress: a port rule uses protocol 'UDP', which is not evaluated (TCP only)"]


def test_container_ports_maps_named_ports_by_name():
    deploy = k8s.V1Deployment(
        spec=k8s.V1DeploymentSpec(
            selector=k8s.V1LabelSelector(match_labels={"app": "db"}),
            template=k8s.V1PodTemplateSpec(
                spec=k8s.V1PodSpec(
                    containers=[
                        k8s.V1Container(
                            name="db",
                            ports=[k8s.V1ContainerPort(name="postgres", container_port=5432), k8s.V1ContainerPort(container_port=9999)],
                        )
                    ]
                )
            ),
        )
    )
    assert _container_ports(deploy) == {"postgres": 5432}
