from typing import Optional

from pydantic import BaseModel, Field

INTERNET = "internet"

# Shown wherever an attack run, path or incident is presented, so nothing
# Heracross produces can be mistaken for evidence of a real compromise.
SIMULATION_NOTICE = (
    "SIMULATED COMPROMISE - controlled lab exercise. No workload was actually compromised; "
    "a lab-only sidecar ran read-only TCP reachability checks to model what an attacker "
    "with this foothold could reach."
)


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


class PathEdge(BaseModel):
    source: str
    target: str
    intended: bool  # every reachable flow on this edge is in the declared intent


class LateralPath(BaseModel):
    """One lateral-movement path from a (simulated) foothold to a sensitive
    workload: the shortest route, with each hop marked intended or not."""

    target: str
    sensitivity: str
    hops: list[str]  # foothold ... target
    kind: str  # direct | transitive
    edges: list[PathEdge]


class AttackPathCheck(BaseModel):
    """Does a change close the path from `foothold` to `target`? Computed by
    comparing the reachability graph before and after (predicted or
    observed), never assumed."""

    foothold: str
    target: str
    sensitivity: str
    hops_before: list[str]
    path_closed: bool  # at least one hop of this exact path is cut
    still_reachable: bool  # target reachable from foothold by any route
    residual_hops: list[str] = Field(default_factory=list)  # shortest remaining route
    residual_unintended: list[str] = Field(default_factory=list)  # "a->b" unintended edges still on some route
    status: str  # closed | legitimate-only | still-exposed | not-sensitive-path
    explanation: str


class GuardrailImpact(BaseModel):
    """What a proposed change does to the declared guardrails (rule ids)."""

    fixes: list[str] = Field(default_factory=list)  # failing now, passing after
    breaks: list[str] = Field(default_factory=list)  # passing now, failing after
    still_failing: list[str] = Field(default_factory=list)
    unsupported: list[str] = Field(default_factory=list)


class WhatIf(BaseModel):
    recommendation_id: str
    policy: dict
    flows_into_target: list[PredictedFlow]
    newly_blocked: list[PredictedFlow]
    broken_intended: list[PredictedFlow]
    safe: bool
    unsupported_policies: list[str] = Field(default_factory=list)
    blast_radius: list[BlastDelta]
    # Only filled when the what-if is asked about a specific simulated
    # foothold: does THIS recommendation close THESE attack paths?
    attack_foothold: Optional[str] = None
    attack_path_checks: list[AttackPathCheck] = Field(default_factory=list)
    guardrails: GuardrailImpact = Field(default_factory=GuardrailImpact)


class ContainmentCandidate(BaseModel):
    recommendation_id: str
    target: str
    status: str  # the stored recommendation's status, or pending if not stored yet
    persisted: bool  # False = generated for this incident but not in the store
    action: str
    closes: list[str]  # sensitive targets whose path from the foothold this rec closes
    checks: list[AttackPathCheck]
    safe: bool  # the generic what-if gate (no intended flow broken, nothing unsupported)
    broken_intended: list[str]
    unsupported: list[str]


class ContainmentPlan(BaseModel):
    foothold: str
    simulated: bool = True
    notice: str = SIMULATION_NOTICE
    evidence: str  # where the foothold's direct reach came from
    recon_started_at: Optional[str] = None
    paths: list[LateralPath]
    candidates: list[ContainmentCandidate]
    recommended: list[str]  # minimal set of recommendation ids that closes every closable path
    combined_checks: list[AttackPathCheck]  # predicted effect of applying `recommended` together
    not_closable: list[str]  # sensitive targets only reachable through declared-legitimate hops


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
    simulated: bool = True  # always True: Heracross never runs real exploitation
    notice: str = SIMULATION_NOTICE


class IncidentStage(BaseModel):
    step: int
    key: str  # compromise | recon | paths | containment | approval | enforcement | reverification
    title: str
    status: str  # done | pending | skipped | attention
    at: Optional[str] = None
    summary: str


class IncidentReconstruction(BaseModel):
    """One SIMULATED incident told end to end: foothold -> recon -> lateral
    paths -> containment -> approval -> enforcement -> re-verification."""

    foothold: str
    simulated: bool = True
    notice: str = SIMULATION_NOTICE
    generated_at: str
    timeline: list[IncidentStage]
    recon_run: Optional[AttackRun] = None
    containment: ContainmentPlan
    recommendation: Optional[Recommendation] = None
    approval: Optional[AuditEvent] = None
    enforcement: Optional[dict] = None  # policy, enforced_at, enforced_by
    verdict: Optional[Verdict] = None
    observed_checks: list[AttackPathCheck] = Field(default_factory=list)  # from the real before/after probe runs
    reverification_run: Optional[AttackRun] = None
    audit_events: list[AuditEvent] = Field(default_factory=list)
    chain: Optional[ChainStatus] = None
    caveats: list[str] = Field(default_factory=list)


class CandidateSpec(BaseModel):
    """One candidate to compare: the policies from one or more existing
    recommendations and/or raw NetworkPolicy manifests, applied together."""

    name: str
    recommendation_ids: list[str] = Field(default_factory=list)
    manifests: list[dict] = Field(default_factory=list)


class CompareRequest(BaseModel):
    candidates: list[CandidateSpec]
    footholds: list[str] = Field(default_factory=list)  # empty = every internet-exposed workload


class PolicyComplexity(BaseModel):
    """Plain counts over the policies a candidate adds -- no weighting."""

    policies: int
    rules: int  # ingress + egress rules
    peers: int  # from/to entries
    selector_terms: int  # matchLabels pairs + matchExpressions, on pods, namespaces and the policy itself
    ip_blocks: int
    distinct_ports: int


class CandidateResult(BaseModel):
    name: str
    baseline: bool  # the current cluster with no change, for reference
    recommendation_ids: list[str]
    policy_names: list[str]
    sensitive_direct_pairs: int  # (workload, sensitive workload) pairs reachable in one hop
    sensitive_transitive_pairs: int  # ... reachable if every hop were compromised in turn
    blast_direct_total: int  # sum of weighted direct blast radius over all workloads
    blast_transitive_total: int
    attack_paths: dict[str, int]  # status -> count, over every foothold's sensitive paths
    still_exposed_paths: list[str]  # "foothold -> target"
    broken_intended: list[str]  # what-if's broken_intended check
    legitimate_preserved: bool
    unintended_remaining: int  # internal unintended flows still reachable
    unintended_remaining_flows: list[str]
    complexity: PolicyComplexity
    unsupported: list[str]
    safe: bool
    how_to_apply: str


class ComparisonRow(BaseModel):
    metric: str
    better: str  # lower | higher | true
    explanation: str
    values: list  # one per candidate, same order as PolicyComparison.candidates
    best: list[str]  # candidate names that are best on this metric (ties included)


class PolicyComparison(BaseModel):
    generated_at: str
    footholds: list[str]
    candidates: list[CandidateResult]
    rows: list[ComparisonRow]
    note: str


class Foothold(BaseModel):
    """A workload an operator can mark as the simulated-compromise foothold."""

    workload: str
    zone: str
    sensitivity: str
    internet_exposed: bool
    live_recon: bool  # carries the lab `attacker` sidecar, so live recon can run from it
    reason: str
