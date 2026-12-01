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
    container_ports: dict[str, int] = Field(default_factory=dict)  # named port -> number
    # Container names on the pod template. Used to tell which workloads carry
    # the simulated-adversary `attacker` sidecar (empty = not discovered).
    containers: list[str] = Field(default_factory=list)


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


class MatchExpression(BaseModel):
    """One matchExpressions entry of a Kubernetes LabelSelector. A selector
    matches when ALL of its matchLabels AND ALL of its matchExpressions hold."""

    key: str
    operator: str  # In | NotIn | Exists | DoesNotExist
    values: list[str] = Field(default_factory=list)


class PortMatch(BaseModel):
    """One port entry of a NetworkPolicy rule, generalized beyond a bare
    int: a numeric port, a named container port (resolved against the
    destination workload's container ports), or a numeric range via
    endPort. port_name and port are mutually exclusive; end_port only ever
    accompanies a numeric port."""

    port: Optional[int] = None
    port_name: Optional[str] = None
    end_port: Optional[int] = None


class PolicyPeer(BaseModel):
    # None means "not specified", which is different from {} ("match all").
    pod_selector: Optional[dict[str, str]] = None
    pod_match_expressions: list[MatchExpression] = Field(default_factory=list)
    namespace_selector: Optional[dict[str, str]] = None
    namespace_match_expressions: list[MatchExpression] = Field(default_factory=list)
    ip_block: Optional[IpBlock] = None


class PolicyRule(BaseModel):
    peers: list[PolicyPeer]  # empty = from/to anywhere
    ports: list[int] = Field(default_factory=list)  # legacy: numeric ports only; empty = all ports
    port_matches: list[PortMatch] = Field(default_factory=list)  # full port semantics; preferred when non-empty


class NetworkPolicyInfo(BaseModel):
    name: str
    namespace: str
    labels: dict[str, str]
    pod_selector: dict[str, str]
    pod_match_expressions: list[MatchExpression] = Field(default_factory=list)
    policy_types: list[str]
    ingress: list[PolicyRule]
    egress: list[PolicyRule] = Field(default_factory=list)
    # Policy features Heracross parsed but can't evaluate with full
    # confidence (e.g. a non-TCP port rule). Non-empty means a prediction
    # touching this policy should not be trusted as an unqualified "safe".
    unsupported: list[str] = Field(default_factory=list)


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
    unsupported_policies: list[str] = Field(default_factory=list)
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


SIMULATION_NOTICE = (
    "SIMULATED COMPROMISE - controlled lab exercise. No workload was actually compromised; "
    "a lab-only sidecar ran read-only TCP reachability checks to model what an attacker "
    "with this foothold could reach."
)


class AttackRun(BaseModel):
    foothold: str
    started_at: str
    finished_at: str
    attempts: list[AttackAttempt]
    total: int
    reached: int
    sensitive_reached: list[str]
    simulated: bool = True  # always True: Heracross never runs real exploitation
    notice: str = SIMULATION_NOTICE


class Foothold(BaseModel):
    """A workload an operator can mark as the simulated-compromise foothold."""

    workload: str
    zone: str
    sensitivity: str
    internet_exposed: bool
    live_recon: bool  # carries the lab `attacker` sidecar, so live recon can run from it
    reason: str
