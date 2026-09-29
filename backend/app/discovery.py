from app.k8s_client import get_api_clients
from app.models import (
    DiscoverySnapshot,
    NetworkPolicyInfo,
    PodInfo,
    RoleBindingInfo,
    ServiceInfo,
    ServicePortInfo,
)


def _discover_pods(core, namespace: str) -> list[PodInfo]:
    pods = core.list_namespaced_pod(namespace)
    return [
        PodInfo(
            name=pod.metadata.name,
            labels=pod.metadata.labels or {},
            pod_ip=pod.status.pod_ip,
            node_name=pod.spec.node_name,
            phase=pod.status.phase,
        )
        for pod in pods.items
    ]


def _discover_services(core, namespace: str) -> list[ServiceInfo]:
    services = core.list_namespaced_service(namespace)
    result = []
    for svc in services.items:
        ports = [
            ServicePortInfo(port=p.port, target_port=str(p.target_port))
            for p in (svc.spec.ports or [])
        ]
        result.append(
            ServiceInfo(
                name=svc.metadata.name,
                cluster_ip=svc.spec.cluster_ip,
                selector=svc.spec.selector or {},
                ports=ports,
            )
        )
    return result


def _discover_network_policies(networking, namespace: str) -> list[NetworkPolicyInfo]:
    policies = networking.list_namespaced_network_policy(namespace)
    return [
        NetworkPolicyInfo(
            name=policy.metadata.name,
            pod_selector=policy.spec.pod_selector.match_labels or {},
            policy_types=policy.spec.policy_types or [],
        )
        for policy in policies.items
    ]


def _discover_role_bindings(rbac, namespace: str) -> list[RoleBindingInfo]:
    bindings = rbac.list_namespaced_role_binding(namespace)
    return [
        RoleBindingInfo(
            name=binding.metadata.name,
            role_ref=binding.role_ref.name,
            subjects=[
                f"{s.kind}:{s.name}" for s in (binding.subjects or [])
            ],
        )
        for binding in bindings.items
    ]


def build_snapshot(namespace: str) -> DiscoverySnapshot:
    clients = get_api_clients()
    return DiscoverySnapshot(
        namespace=namespace,
        pods=_discover_pods(clients["core"], namespace),
        services=_discover_services(clients["core"], namespace),
        network_policies=_discover_network_policies(clients["networking"], namespace),
        role_bindings=_discover_role_bindings(clients["rbac"], namespace),
    )
