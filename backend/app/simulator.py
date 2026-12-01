"""A small evaluator of Kubernetes NetworkPolicy *ingress and egress*
semantics, used to predict what a policy will do before it is applied, and
afterwards to check that prediction against what the cluster actually did.

Covered: pod isolation, podSelector / namespaceSelector as full
LabelSelectors (matchLabels AND matchExpressions: In, NotIn, Exists,
DoesNotExist), their combination, ipBlock with except, numeric ports,
named container ports (resolved against the connection's destination
workload), port ranges via endPort, and egress rules (evaluated
independently of ingress, exactly as Kubernetes does: a connection needs
both the destination's ingress policies and the source's egress policies
to allow it).

Not covered: non-TCP ports (Heracross only ever probes and reasons about
TCP). Anything not covered is recorded on NetworkPolicyInfo.unsupported by
discovery.py, and surfaced here via policy_understood() rather than
silently ignored -- a prediction that touches an unsupported feature must
not be reported as "safe to apply" (see whatif.py).
"""

import ipaddress
from typing import Iterable, Optional

from app.models import (
    INTERNET,
    DiscoverySnapshot,
    MatchExpression,
    NetworkPolicyInfo,
    PolicyPeer,
    PolicyRule,
    PortMatch,
    Workload,
)

# A documentation-range address standing in for "somewhere on the internet".
REPRESENTATIVE_EXTERNAL_IP = "203.0.113.10"

_VALID_OPERATORS = {"In", "NotIn", "Exists", "DoesNotExist"}


def _labels_match(selector: dict[str, str], labels: dict[str, str]) -> bool:
    return all(labels.get(k) == v for k, v in selector.items())


def _expr_matches(expr: MatchExpression, labels: dict[str, str]) -> bool:
    if expr.operator == "Exists":
        return expr.key in labels
    if expr.operator == "DoesNotExist":
        return expr.key not in labels
    if expr.operator == "In":
        return labels.get(expr.key) in expr.values
    if expr.operator == "NotIn":
        return labels.get(expr.key) not in expr.values
    # An operator outside the four Kubernetes defines. We can't evaluate it
    # faithfully, so don't pretend a match -- treat it as not matching.
    return False


def _selector_matches(match_labels: dict[str, str], match_expressions: list[MatchExpression], labels: dict[str, str]) -> bool:
    return _labels_match(match_labels, labels) and all(_expr_matches(e, labels) for e in match_expressions)


def policy_selects(policy: NetworkPolicyInfo, workload: Workload) -> bool:
    """Does this policy isolate `workload` for ingress?"""
    applies_to_ingress = "Ingress" in policy.policy_types or not policy.policy_types
    return (
        applies_to_ingress
        and policy.namespace == workload.namespace
        and _selector_matches(policy.pod_selector, policy.pod_match_expressions, workload.labels)
    )


def policy_selects_egress(policy: NetworkPolicyInfo, workload: Workload) -> bool:
    """Does this policy isolate `workload` for egress? Unlike ingress,
    Kubernetes never defaults a policy into applying to egress -- it must
    name "Egress" in policyTypes."""
    return (
        "Egress" in policy.policy_types
        and policy.namespace == workload.namespace
        and _selector_matches(policy.pod_selector, policy.pod_match_expressions, workload.labels)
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

    has_ns_selector = peer.namespace_selector is not None or peer.namespace_match_expressions
    if has_ns_selector:
        ns_labels = next((z.labels for z in discovery.zones if z.namespace == workload.namespace), {})
        if not _selector_matches(peer.namespace_selector or {}, peer.namespace_match_expressions, ns_labels):
            return False
    elif workload.namespace != policy.namespace:
        # A bare podSelector only ever matches pods in the policy's own namespace.
        return False

    has_pod_selector = peer.pod_selector is not None or peer.pod_match_expressions
    if has_pod_selector:
        return _selector_matches(peer.pod_selector or {}, peer.pod_match_expressions, workload.labels)
    return True


def _port_match_ok(port_match: PortMatch, conn_port: int, other_end: Optional[Workload]) -> tuple[bool, Optional[str]]:
    """Returns (matches, unresolved_reason). unresolved_reason is set when
    this entry can't be evaluated with confidence (an unresolved named
    port) -- callers must not treat `matches=False` there as a confirmed
    deny."""
    if port_match.port_name:
        if other_end is None or port_match.port_name not in other_end.container_ports:
            return False, f"named port '{port_match.port_name}' could not be resolved on the connection's workload"
        return conn_port == other_end.container_ports[port_match.port_name], None
    if port_match.port is None:
        return True, None  # entry specifies no port -> matches any port
    if port_match.end_port is not None:
        return port_match.port <= conn_port <= port_match.end_port, None
    return conn_port == port_match.port, None


def _rule_port_ok(rule: PolicyRule, port: int, other_end: Optional[Workload]) -> tuple[bool, Optional[str]]:
    if rule.port_matches:
        unresolved: list[str] = []
        for pm in rule.port_matches:
            ok, reason = _port_match_ok(pm, port, other_end)
            if reason:
                unresolved.append(reason)
                continue
            if ok:
                return True, None
        return False, ("; ".join(unresolved) if unresolved else None)
    if rule.ports:
        return (port in rule.ports), None
    return True, None


def is_allowed(
    source: str, target: Workload, port: int, policies: Iterable[NetworkPolicyInfo], discovery: DiscoverySnapshot
) -> tuple[bool, str, list[str]]:
    """Ingress leg only: can `source` reach `target` on `port`, given the
    ingress policies that select `target`? The third element lists
    anything about those specific policies Heracross couldn't evaluate
    with full confidence (scoped to policies that actually select this
    target -- an unsupported construct on some unrelated policy elsewhere
    in the cluster has no bearing on this decision)."""
    selecting = [p for p in policies if policy_selects(p, target)]
    relevant_unsupported = [f"{p.namespace}/{p.name}: {u}" for p in selecting for u in p.unsupported]
    if not selecting:
        return True, "target is not isolated (no ingress policy selects it)", relevant_unsupported

    unresolved_notes = []
    for policy in selecting:
        for rule in policy.ingress:
            port_ok, port_note = _rule_port_ok(rule, port, target)
            if port_note:
                unresolved_notes.append(f"{policy.name}: {port_note}")
            peer_ok = not rule.peers or any(_peer_matches(peer, policy, source, discovery) for peer in rule.peers)
            if port_ok and peer_ok:
                return True, f"allowed by policy '{policy.name}'", relevant_unsupported

    names = ", ".join(p.name for p in selecting)
    reason = f"target is isolated by {names} and no rule allows this source/port"
    if unresolved_notes:
        reason += " (" + "; ".join(unresolved_notes) + ")"
    return False, reason, relevant_unsupported + unresolved_notes


def is_egress_allowed(
    source: str, target_id: str, port: int, policies: Iterable[NetworkPolicyInfo], discovery: DiscoverySnapshot
) -> tuple[bool, str, list[str]]:
    """Egress leg: can `source` send to `target_id` on `port`, given the
    egress policies that select `source`? Evaluated independently of
    ingress, exactly as Kubernetes does -- both legs must allow a
    connection for it to actually work. Third element: see is_allowed."""
    if source == INTERNET:
        return True, "source is external; no egress policy applies", []
    src_workload = discovery.workload(source)
    if src_workload is None:
        return True, "source workload unknown; egress cannot be evaluated", []

    selecting = [p for p in policies if policy_selects_egress(p, src_workload)]
    relevant_unsupported = [f"{p.namespace}/{p.name}: {u}" for p in selecting for u in p.unsupported]
    if not selecting:
        return True, "source is not isolated for egress (no egress policy selects it)", relevant_unsupported

    target_workload = discovery.workload(target_id)
    unresolved_notes = []
    for policy in selecting:
        for rule in policy.egress:
            port_ok, port_note = _rule_port_ok(rule, port, target_workload)
            if port_note:
                unresolved_notes.append(f"{policy.name}: {port_note}")
            # The peer describes the destination here, so match it against
            # target_id -- _peer_matches only uses `policy` for the
            # same-namespace rule of a bare podSelector, which is correct
            # since the policy's namespace is the source's own namespace.
            peer_ok = not rule.peers or any(_peer_matches(peer, policy, target_id, discovery) for peer in rule.peers)
            if port_ok and peer_ok:
                return True, f"allowed by egress policy '{policy.name}'", relevant_unsupported

    names = ", ".join(p.name for p in selecting)
    reason = f"source is egress-isolated by {names} and no rule allows this destination/port"
    if unresolved_notes:
        reason += " (" + "; ".join(unresolved_notes) + ")"
    return False, reason, relevant_unsupported + unresolved_notes


def merge_policies(existing: Iterable[NetworkPolicyInfo], proposed: Iterable[NetworkPolicyInfo]) -> list[NetworkPolicyInfo]:
    """Proposed policies replace existing ones with the same namespace/name,
    exactly as an apply would."""
    proposed = list(proposed)
    replaced = {(p.namespace, p.name) for p in proposed}
    return [p for p in existing if (p.namespace, p.name) not in replaced] + proposed


def predict(
    flows: Iterable[tuple[str, str, int]], policies: list[NetworkPolicyInfo], discovery: DiscoverySnapshot
) -> dict[tuple[str, str, int], tuple[bool, str, list[str]]]:
    """Combines both legs: a flow is predicted reachable only if the
    destination's ingress policies AND the source's egress policies both
    allow it. With no egress policies in play (Heracross only generates
    ingress policies today) this is identical to the ingress-only result.
    The third element of each result is the unsupported-feature notes
    (see is_allowed/is_egress_allowed) relevant to that specific flow --
    whatif.predict_after rolls these up into a per-recommendation signal
    so enforcement can refuse to vouch for a prediction it doesn't fully
    understand, without that spreading to unrelated recommendations."""
    result = {}
    for source, target_id, port in flows:
        target = discovery.workload(target_id)
        if target is None:
            continue
        ingress_ok, ingress_reason, ingress_unsupported = is_allowed(source, target, port, policies, discovery)
        if not ingress_ok:
            result[(source, target_id, port)] = (False, ingress_reason, ingress_unsupported)
            continue
        egress_ok, egress_reason, egress_unsupported = is_egress_allowed(source, target_id, port, policies, discovery)
        unsupported = ingress_unsupported + egress_unsupported
        result[(source, target_id, port)] = (egress_ok, egress_reason if not egress_ok else ingress_reason, unsupported)
    return result


def policy_understood(policies: Iterable[NetworkPolicyInfo]) -> list[str]:
    """Every unsupported-feature note across the given policies, with no
    regard to whether those policies actually affect any specific
    computation -- a general-purpose utility (e.g. for a dashboard listing
    every policy with a caveat), not used for the per-recommendation
    safety gate: see is_allowed/is_egress_allowed/predict for that, which
    scope the same notes to only the policies relevant to each decision."""
    return [f"{p.namespace}/{p.name}: {u}" for p in policies for u in p.unsupported]
