from app.k8s_client import get_api_clients
from app.models import (
    DiscoverySnapshot,
    IpBlock,
    NetworkPolicyInfo,
    PolicyPeer,
    PolicyRule,
    ServiceTarget,
    Workload,
    ZoneInfo,
)

ZONE_LABEL = "heracross.io/zone"
ZONE_ORDER_LABEL = "heracross.io/zone-order"
SENSITIVITY_LABEL = "heracross.io/sensitivity"
EXPOSURE_LABEL = "heracross.io/exposure"


def discover_zones(core) -> list[ZoneInfo]:
    """Only namespaces explicitly labeled as lab zones are in scope. This is
    also the safety boundary for controlled testing: nothing outside these
    namespaces is ever probed or modified."""
    namespaces = core.list_namespace(label_selector=ZONE_LABEL)
    zones = [
        ZoneInfo(
            namespace=ns.metadata.name,
            zone=ns.metadata.labels[ZONE_LABEL],
            order=int(ns.metadata.labels.get(ZONE_ORDER_LABEL, "0")),
            labels=ns.metadata.labels or {},
        )
        for ns in namespaces.items
    ]
    return sorted(zones, key=lambda z: z.order)


def _find_pod(core, namespace: str, app: str):
    pods = core.list_namespaced_pod(namespace, label_selector=f"app={app}")
    running = [p for p in pods.items if p.status.phase == "Running" and not p.metadata.deletion_timestamp]
    if not running:
        return None, False
    pod = running[0]
    ready = all(cs.ready for cs in (pod.status.container_statuses or []))
    return pod, ready


def _discover_workloads(apps, core, zones: list[ZoneInfo]) -> list[Workload]:
    workloads = []
    for zone in zones:
        for deploy in apps.list_namespaced_deployment(zone.namespace).items:
            labels = deploy.spec.template.metadata.labels or {}
            app = labels.get("app")
            if not app:
                continue
            pod, ready = _find_pod(core, zone.namespace, app)
            workloads.append(
                Workload(
                    id=f"{zone.namespace}/{app}",
                    namespace=zone.namespace,
                    name=app,
                    zone=zone.zone,
                    zone_order=zone.order,
                    labels=labels,
                    sensitivity=labels.get(SENSITIVITY_LABEL, "low"),
                    internet_exposed=labels.get(EXPOSURE_LABEL) == "internet",
                    pod_name=pod.metadata.name if pod else None,
                    pod_ip=pod.status.pod_ip if pod else None,
                    ready=ready,
                )
            )
    return workloads


def _discover_services(core, zones: list[ZoneInfo]) -> list[ServiceTarget]:
    services = []
    for zone in zones:
        for svc in core.list_namespaced_service(zone.namespace).items:
            app = (svc.spec.selector or {}).get("app")
            if not app:
                continue
            services.append(
                ServiceTarget(
                    workload_id=f"{zone.namespace}/{app}",
                    namespace=zone.namespace,
                    name=svc.metadata.name,
                    cluster_ip=svc.spec.cluster_ip,
                    ports=[p.port for p in (svc.spec.ports or [])],
                )
            )
    return services


def _parse_peer(peer) -> PolicyPeer:
    ip_block = None
    if peer.ip_block:
        ip_block = IpBlock(cidr=peer.ip_block.cidr, except_=peer.ip_block._except or [])
    return PolicyPeer(
        pod_selector=(peer.pod_selector.match_labels or {}) if peer.pod_selector else None,
        namespace_selector=(peer.namespace_selector.match_labels or {}) if peer.namespace_selector else None,
        ip_block=ip_block,
    )


def _parse_policy(policy) -> NetworkPolicyInfo:
    rules = []
    for rule in policy.spec.ingress or []:
        rules.append(
            PolicyRule(
                peers=[_parse_peer(p) for p in (rule._from or [])],
                ports=[p.port for p in (rule.ports or []) if isinstance(p.port, int)],
            )
        )
    return NetworkPolicyInfo(
        name=policy.metadata.name,
        namespace=policy.metadata.namespace,
        labels=policy.metadata.labels or {},
        pod_selector=policy.spec.pod_selector.match_labels or {},
        policy_types=policy.spec.policy_types or [],
        ingress=rules,
    )


def _discover_network_policies(networking, zones: list[ZoneInfo]) -> list[NetworkPolicyInfo]:
    return [
        _parse_policy(policy)
        for zone in zones
        for policy in networking.list_namespaced_network_policy(zone.namespace).items
    ]


def build_discovery() -> DiscoverySnapshot:
    clients = get_api_clients()
    zones = discover_zones(clients["core"])
    return DiscoverySnapshot(
        zones=zones,
        workloads=_discover_workloads(clients["apps"], clients["core"], zones),
        services=_discover_services(clients["core"], zones),
        network_policies=_discover_network_policies(clients["networking"], zones),
    )
