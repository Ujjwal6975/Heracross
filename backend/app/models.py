from typing import Optional

from pydantic import BaseModel, Field

INTERNET = "internet"


class ZoneInfo(BaseModel):
    namespace: str
    zone: str
    order: int
    labels: dict[str, str]


class Workload(BaseModel):
    id: str  # "<namespace>/<app>", e.g. "hx-data/db"
    namespace: str
    name: str
    zone: str
    zone_order: int
    labels: dict[str, str]
    sensitivity: str  # high | medium | low
    internet_exposed: bool
    pod_name: Optional[str]
    pod_ip: Optional[str]
    ready: bool


class ServiceTarget(BaseModel):
    workload_id: str
    namespace: str
    name: str
    cluster_ip: Optional[str]
    ports: list[int]

    @property
    def dns_name(self) -> str:
        return f"{self.name}.{self.namespace}.svc.cluster.local"


class IpBlock(BaseModel):
    cidr: str
    except_: list[str] = Field(default_factory=list)


class PolicyPeer(BaseModel):
    # None means "not specified", which is different from {} ("match all").
    pod_selector: Optional[dict[str, str]] = None
    namespace_selector: Optional[dict[str, str]] = None
    ip_block: Optional[IpBlock] = None


class PolicyRule(BaseModel):
    peers: list[PolicyPeer]  # empty = from anywhere
    ports: list[int]  # empty = all ports


class NetworkPolicyInfo(BaseModel):
    name: str
    namespace: str
    labels: dict[str, str]
    pod_selector: dict[str, str]
    policy_types: list[str]
    ingress: list[PolicyRule]


class DiscoverySnapshot(BaseModel):
    zones: list[ZoneInfo]
    workloads: list[Workload]
    services: list[ServiceTarget]
    network_policies: list[NetworkPolicyInfo]

    def workload(self, workload_id: str) -> Optional[Workload]:
        return next((w for w in self.workloads if w.id == workload_id), None)


class Flow(BaseModel):
    source: str  # workload id, or "internet"
    target: str  # workload id
    port: int
    intended: bool
    reachable: Optional[bool]  # None = not probed (e.g. external sources)
    detail: str


class Snapshot(BaseModel):
    generated_at: str
    duration_ms: int
    discovery: DiscoverySnapshot
    flows: list[Flow]


class RiskFactor(BaseModel):
    rule: str
    points: int
    explanation: str


class RiskFinding(BaseModel):
    source: str
    target: str
    port: int
    score: int
    severity: str  # critical | high | medium | low
    factors: list[RiskFactor]


class AttackPath(BaseModel):
    target: str
    sensitivity: str
    hops: list[str]  # source ... target


class BlastRadius(BaseModel):
    source: str
    direct: list[str]  # reachable in one hop
    transitive: list[str]  # reachable if each hop is also compromised
    direct_score: int
    transitive_score: int
    paths_to_sensitive: list[AttackPath]
