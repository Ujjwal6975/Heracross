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


class AllowedSource(BaseModel):
    source: str
    port: int


class Recommendation(BaseModel):
    id: str
    target: str
    status: str  # pending | approved | rejected | enforced | rolled_back
    action: str
    allow: list[AllowedSource]
    blocks: list[str]
    findings: list[RiskFinding]
    max_severity: str
    score: int
    created_at: str
    updated_at: str
    decided_by: Optional[str] = None
    decided_at: Optional[str] = None


class PredictedFlow(BaseModel):
    source: str
    target: str
    port: int
    intended: bool
    currently_reachable: Optional[bool]
    predicted_reachable: bool
    reason: str


class BlastDelta(BaseModel):
    source: str
    direct_before: int
    direct_after: int
    transitive_before: int
    transitive_after: int


class WhatIf(BaseModel):
    recommendation_id: str
    policy: dict
    flows_into_target: list[PredictedFlow]
    newly_blocked: list[PredictedFlow]
    broken_intended: list[PredictedFlow]
    safe: bool
    blast_radius: list[BlastDelta]


class ProbeResult(BaseModel):
    source: str
    target: str
    port: int
    reachable: bool
    detail: str


class ProbeRun(BaseModel):
    stage: str  # before | after
    recorded_at: str
    results: list[ProbeResult]


class FlowCheck(BaseModel):
    source: str
    target: str
    port: int
    before: Optional[bool]
    predicted: Optional[bool]
    after: Optional[bool]


class Verdict(BaseModel):
    recommendation_id: str
    complete: bool
    contained: Optional[bool]
    legitimate_traffic_preserved: Optional[bool]
    prediction_agreement: Optional[float]  # 0..1 over probed flows
    checked_flows: int
    mismatches: list[FlowCheck]  # predicted != observed after
    broken_legitimate: list[FlowCheck]
    still_open: list[FlowCheck]
    blast_radius: list[BlastDelta]
    note: str


class AuditEvent(BaseModel):
    seq: int
    ts: str
    actor: str
    action: str
    rec_id: Optional[str]
    payload: dict
    prev_hash: str
    hash: str


class ChainStatus(BaseModel):
    valid: bool
    events: int
    head: str
    first_bad_seq: Optional[int]
    reason: str


class AttackAttempt(BaseModel):
    target: str  # workload id, e.g. "hx-data/db"
    service: str
    port: int
    zone: str
    sensitivity: str
    state: str  # open | filtered | closed | error
    reached: bool
    ms: int
    detail: str


class AttackRun(BaseModel):
    foothold: str
    started_at: str
    finished_at: str
    attempts: list[AttackAttempt]
    total: int
    reached: int
    sensitive_reached: list[str]
