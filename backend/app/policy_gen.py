from app.intent import intended_sources
from app.models import INTERNET, IpBlock, NetworkPolicyInfo, PolicyPeer, PolicyRule, Workload

MANAGED_BY_LABEL = "app.kubernetes.io/managed-by"
TARGET_LABEL = "heracross.io/target"
NAMESPACE_NAME_LABEL = "kubernetes.io/metadata.name"
# Must match podSubnet in cluster/kind-config.yaml. Excepting it from the
# internet ipBlock keeps "from anywhere outside" from also admitting pods.
POD_CIDR = "192.168.0.0/16"


def policy_name(target: Workload) -> str:
    return f"heracross-harden-{target.name}"


def build_policy(target: Workload) -> NetworkPolicyInfo:
    """Least-privilege ingress for one workload: allow exactly the declared
    intended sources on their declared ports, deny everything else."""
    rules = []
    for flow in intended_sources(target.id):
        if flow.source == INTERNET:
            peer = PolicyPeer(ip_block=IpBlock(cidr="0.0.0.0/0", except_=[POD_CIDR]))
        else:
            namespace, app = flow.source.split("/", 1)
            peer = PolicyPeer(namespace_selector={NAMESPACE_NAME_LABEL: namespace}, pod_selector={"app": app})
        rules.append(PolicyRule(peers=[peer], ports=[flow.port]))

    return NetworkPolicyInfo(
        name=policy_name(target),
        namespace=target.namespace,
        labels={MANAGED_BY_LABEL: "heracross", TARGET_LABEL: target.name},
        pod_selector={"app": target.name},
        policy_types=["Ingress"],
        ingress=rules,
    )


def _peer_manifest(peer: PolicyPeer) -> dict:
    out = {}
    if peer.ip_block:
        block = {"cidr": peer.ip_block.cidr}
        if peer.ip_block.except_:
            block["except"] = peer.ip_block.except_
        out["ipBlock"] = block
    if peer.namespace_selector is not None:
        out["namespaceSelector"] = {"matchLabels": peer.namespace_selector}
    if peer.pod_selector is not None:
        out["podSelector"] = {"matchLabels": peer.pod_selector}
    return out


def to_manifest(policy: NetworkPolicyInfo) -> dict:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": policy.name, "namespace": policy.namespace, "labels": policy.labels},
        "spec": {
            "podSelector": {"matchLabels": policy.pod_selector},
            "policyTypes": policy.policy_types,
            "ingress": [
                {
                    "from": [_peer_manifest(p) for p in rule.peers],
                    "ports": [{"protocol": "TCP", "port": port} for port in rule.ports],
                }
                for rule in policy.ingress
            ],
        },
    }
