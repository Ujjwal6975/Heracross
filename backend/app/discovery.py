from app.k8s_client import get_api_clients
from app.models import (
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


def _container_ports(deploy) -> dict[str, int]:
    """Named container ports declared on the Deployment's pod template, so
    NetworkPolicy rules that reference a port by name can be resolved
    against the workload that actually owns that container."""
    ports: dict[str, int] = {}
    containers = (deploy.spec.template.spec.containers or []) if deploy.spec.template.spec else []
    for c in containers:
        for p in c.ports or []:
            if p.name:
                ports[p.name] = p.container_port
    return ports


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
                    container_ports=_container_ports(deploy),
                    containers=[c.name for c in (deploy.spec.template.spec.containers or [])] if deploy.spec.template.spec else [],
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


def _match_expressions(selector) -> list[MatchExpression]:
    if not selector or not selector.match_expressions:
        return []
    return [
        MatchExpression(key=e.key, operator=e.operator, values=e.values or [])
        for e in selector.match_expressions
    ]


def _parse_peer(peer) -> PolicyPeer:
    ip_block = None
    if peer.ip_block:
        ip_block = IpBlock(cidr=peer.ip_block.cidr, except_=peer.ip_block._except or [])
    pod_sel, ns_sel = peer.pod_selector, peer.namespace_selector
    return PolicyPeer(
        pod_selector=(pod_sel.match_labels or {}) if pod_sel else None,
        pod_match_expressions=_match_expressions(pod_sel),
        namespace_selector=(ns_sel.match_labels or {}) if ns_sel else None,
        namespace_match_expressions=_match_expressions(ns_sel),
        ip_block=ip_block,
    )


def _parse_rule_ports(ports) -> tuple[list[int], list[PortMatch], list[str]]:
    """Returns (legacy numeric ports, full port_matches, unsupported notes).
    A port entry naming a protocol other than TCP is flagged as unsupported
    rather than silently matched or silently ignored -- Heracross only ever
    probes and reasons about TCP."""
    legacy_ports: list[int] = []
    matches: list[PortMatch] = []
    unsupported: list[str] = []
    for p in ports or []:
        protocol = p.protocol or "TCP"
        if protocol != "TCP":
            unsupported.append(f"a port rule uses protocol '{protocol}', which is not evaluated (TCP only)")
            continue
        end_port = getattr(p, "end_port", None)
        if isinstance(p.port, int):
            if end_port is None:
                legacy_ports.append(p.port)
            matches.append(PortMatch(port=p.port, end_port=end_port))
        elif isinstance(p.port, str):
            matches.append(PortMatch(port_name=p.port))
        else:
            matches.append(PortMatch())  # no port specified on this entry -> matches any port
    return legacy_ports, matches, unsupported


def _parse_rule(rule, peer_attr: str) -> tuple[PolicyRule, list[str]]:
    peers = [_parse_peer(p) for p in (getattr(rule, peer_attr) or [])]
    legacy_ports, port_matches, unsupported = _parse_rule_ports(rule.ports)
    return PolicyRule(peers=peers, ports=legacy_ports, port_matches=port_matches), unsupported


def _parse_policy(policy) -> NetworkPolicyInfo:
    unsupported: list[str] = []

    ingress_rules = []
    for rule in policy.spec.ingress or []:
        pr, notes = _parse_rule(rule, "_from")
        ingress_rules.append(pr)
        unsupported += [f"ingress: {n}" for n in notes]

    egress_rules = []
    for rule in policy.spec.egress or []:
        pr, notes = _parse_rule(rule, "to")
        egress_rules.append(pr)
        unsupported += [f"egress: {n}" for n in notes]

    pod_sel = policy.spec.pod_selector
    return NetworkPolicyInfo(
        name=policy.metadata.name,
        namespace=policy.metadata.namespace,
        labels=policy.metadata.labels or {},
        pod_selector=pod_sel.match_labels or {},
        pod_match_expressions=_match_expressions(pod_sel),
        policy_types=policy.spec.policy_types or [],
        ingress=ingress_rules,
        egress=egress_rules,
        unsupported=unsupported,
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
