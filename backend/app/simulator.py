"""A small evaluator of Kubernetes NetworkPolicy *ingress* semantics, used
to predict what a policy will do before it is applied, and afterwards to
check that prediction against what the cluster actually did.

Covered subset: pod isolation, podSelector / namespaceSelector (matchLabels)
peers and their combination, ipBlock with except, and numeric ports. Not
covered: matchExpressions, named ports, endPort, and egress rules (Heracross
only generates ingress policies). Service port and container port are the
same number throughout the lab, so policy ports can be compared directly.
"""

import ipaddress
from typing import Iterable

from app.models import INTERNET, DiscoverySnapshot, NetworkPolicyInfo, PolicyPeer, Workload

# A documentation-range address standing in for "somewhere on the internet".
REPRESENTATIVE_EXTERNAL_IP = "203.0.113.10"


def _labels_match(selector: dict[str, str], labels: dict[str, str]) -> bool:
    return all(labels.get(k) == v for k, v in selector.items())


def policy_selects(policy: NetworkPolicyInfo, workload: Workload) -> bool:
    """Does this policy isolate `workload` for ingress?"""
    applies_to_ingress = "Ingress" in policy.policy_types or not policy.policy_types
    return (
        applies_to_ingress
        and policy.namespace == workload.namespace
        and _labels_match(policy.pod_selector, workload.labels)
    )


def _ip_in_block(ip: str, cidr: str, excepts: list[str]) -> bool:
    addr = ipaddress.ip_address(ip)
    if addr not in ipaddress.ip_network(cidr, strict=False):
        return False
    return not any(addr in ipaddress.ip_network(e, strict=False) for e in excepts)


def _peer_matches(peer: PolicyPeer, policy: NetworkPolicyInfo, source: str, discovery: DiscoverySnapshot) -> bool:
    if source == INTERNET:
        return bool(peer.ip_block) and _ip_in_block(REPRESENTATIVE_EXTERNAL_IP, peer.ip_block.cidr, peer.ip_block.except_)

    workload = discovery.workload(source)
    if workload is None:
        return False

    if peer.ip_block:
        return bool(workload.pod_ip) and _ip_in_block(workload.pod_ip, peer.ip_block.cidr, peer.ip_block.except_)

    if peer.namespace_selector is not None:
        ns_labels = next((z.labels for z in discovery.zones if z.namespace == workload.namespace), {})
        if not _labels_match(peer.namespace_selector, ns_labels):
            return False
    elif workload.namespace != policy.namespace:
        # A bare podSelector only ever matches pods in the policy's own namespace.
        return False

    if peer.pod_selector is not None:
        return _labels_match(peer.pod_selector, workload.labels)
    return True


def is_allowed(
    source: str, target: Workload, port: int, policies: Iterable[NetworkPolicyInfo], discovery: DiscoverySnapshot
) -> tuple[bool, str]:
    selecting = [p for p in policies if policy_selects(p, target)]
    if not selecting:
        return True, "target is not isolated (no ingress policy selects it)"

    for policy in selecting:
        for rule in policy.ingress:
            port_ok = not rule.ports or port in rule.ports
            peer_ok = not rule.peers or any(_peer_matches(peer, policy, source, discovery) for peer in rule.peers)
            if port_ok and peer_ok:
                return True, f"allowed by policy '{policy.name}'"

    names = ", ".join(p.name for p in selecting)
    return False, f"target is isolated by {names} and no rule allows this source/port"


def merge_policies(existing: Iterable[NetworkPolicyInfo], proposed: Iterable[NetworkPolicyInfo]) -> list[NetworkPolicyInfo]:
    """Proposed policies replace existing ones with the same namespace/name,
    exactly as an apply would."""
    proposed = list(proposed)
    replaced = {(p.namespace, p.name) for p in proposed}
    return [p for p in existing if (p.namespace, p.name) not in replaced] + proposed


def predict(
    flows: Iterable[tuple[str, str, int]], policies: list[NetworkPolicyInfo], discovery: DiscoverySnapshot
) -> dict[tuple[str, str, int], tuple[bool, str]]:
    result = {}
    for source, target_id, port in flows:
        target = discovery.workload(target_id)
        if target is None:
            continue
        result[(source, target_id, port)] = is_allowed(source, target, port, policies, discovery)
    return result
