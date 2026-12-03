"""Security guardrails: declared invariants, proven over the reachability graph.

Recommendations say what to change; guardrails say what must stay true
whatever changes ("the internet edge never talks to the data zone
directly"). Each rule is checked against three graphs:

  now        the reachability the probe matrix actually observed
  intent     the declared-legitimate flows alone: if a rule fails here, no
             policy can satisfy it without breaking the application, so the
             rule (or the intent) is wrong and Heracross says so up front
  predicted  the simulator's view after a proposed change (one
             recommendation, the whole plan, or a rollback)

A change that would turn a passing rule into a failing one is refused
before it reaches the cluster. Pure graph work: nothing here touches
Kubernetes.
"""

from functools import lru_cache
from pathlib import Path
from typing import Iterable, Literal, Optional

import networkx as nx
import yaml
from pydantic import BaseModel, Field

from app.attack_paths import flow_edge_intent
from app.intent import load_intent
from app.models import DiscoverySnapshot, GuardrailImpact, NetworkPolicyInfo, Recommendation, Snapshot, Workload
from app.policy_gen import build_policy
from app.simulator import predict
from app.whatif import predict_with_policies, predicted_edge_intent

GUARDRAILS_PATH = Path(__file__).resolve().parents[2] / "cluster" / "guardrails.yaml"

# How many offending routes to show per rule: enough to act on, not a dump.
MAX_EVIDENCE = 4

Edges = Iterable[tuple[str, str]]


class Selector(BaseModel):
    zone: Optional[str] = None
    workload: Optional[str] = None
    sensitivity: Optional[str] = None
    exposed: Optional[bool] = None

    def matches(self, w: Workload) -> bool:
        return (
            (self.zone is None or w.zone == self.zone)
            and (self.workload is None or w.id == self.workload)
            and (self.sensitivity is None or w.sensitivity == self.sensitivity)
            and (self.exposed is None or w.internet_exposed == self.exposed)
        )

    def describe(self) -> str:
        parts = []
        if self.workload:
            parts.append(self.workload.split("/")[-1])
        if self.zone:
            parts.append(f"{self.zone} zone")
        if self.sensitivity:
            parts.append(f"{self.sensitivity}-sensitivity")
        if self.exposed is not None:
            parts.append("internet-facing" if self.exposed else "internal")
        return " ".join(parts) or "any workload"


class Guardrail(BaseModel):
    model_config = {"populate_by_name": True}

    id: str
    title: str
    why: str = ""
    kind: Literal["deny", "no-path", "only-via"]
    source: Selector = Field(alias="from")
    target: Selector = Field(alias="to")
    via: Optional[Selector] = None


class GuardrailCheck(BaseModel):
    """One rule evaluated over one graph."""

    passed: bool
    # Each offending route as its hops, e.g. ["hx-dmz/web", "hx-data/db"].
    evidence: list[list[str]] = Field(default_factory=list)


class GuardrailStatus(BaseModel):
    id: str
    title: str
    why: str
    kind: str
    scope: str  # plain-language "from -> to" summary
    now: GuardrailCheck
    achievable: GuardrailCheck  # evaluated over declared intent alone
    after_plan: Optional[GuardrailCheck] = None
    fixed_by: list[str] = Field(default_factory=list)  # recommendation ids that close it on their own


class GuardrailReport(BaseModel):
    rules: list[GuardrailStatus]
    passing: int
    total: int
    passing_after_plan: Optional[int] = None
    plan: list[str] = Field(default_factory=list)  # recommendation ids counted as "the plan"
    plan_unsupported: list[str] = Field(default_factory=list)


@lru_cache
def _read(path: Path) -> tuple[Guardrail, ...]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    rules = tuple(Guardrail(**r) for r in data.get("rules", []))
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError(f"{path.name}: guardrail ids must be unique")
    for r in rules:
        if r.kind == "only-via" and r.via is None:
            raise ValueError(f"{path.name}: rule '{r.id}' is only-via but names no 'via' selector")
    return rules


def load_guardrails(path: Path = GUARDRAILS_PATH) -> tuple[Guardrail, ...]:
    return _read(path) if path.exists() else ()


def _ids(discovery: DiscoverySnapshot, selector: Selector) -> list[str]:
    return sorted(w.id for w in discovery.workloads if selector.matches(w))


def check(rule: Guardrail, discovery: DiscoverySnapshot, edges: Edges) -> GuardrailCheck:
    graph = nx.DiGraph()
    graph.add_nodes_from(w.id for w in discovery.workloads)
    graph.add_edges_from((a, b) for a, b in edges if a != b)
    sources, targets = _ids(discovery, rule.source), _ids(discovery, rule.target)

    evidence: list[list[str]] = []
    if rule.kind == "deny":
        evidence = [[a, b] for a in sources for b in targets if a != b and graph.has_edge(a, b)]
    else:
        if rule.kind == "only-via":
            # Take the checkpoint workloads out of the graph: any route that
            # still connects source to target is one that skips them.
            graph.remove_nodes_from(set(_ids(discovery, rule.via)) - set(sources) - set(targets))
        for a in sources:
            for b in targets:
                if a != b and a in graph and b in graph and nx.has_path(graph, a, b):
                    evidence.append(nx.shortest_path(graph, a, b))
    evidence.sort(key=lambda p: (len(p), p))
    return GuardrailCheck(passed=not evidence, evidence=evidence[:MAX_EVIDENCE])


def _scope(rule: Guardrail) -> str:
    if rule.kind == "only-via":
        return f"{rule.source.describe()} reaches {rule.target.describe()} only through {rule.via.describe()}"
    verb = "never directly reaches" if rule.kind == "deny" else "never reaches, by any route,"
    return f"{rule.source.describe()} {verb} {rule.target.describe()}"


# ---------- the three graphs ----------


def observed_edges(snapshot: Snapshot) -> list[tuple[str, str]]:
    return sorted(flow_edge_intent(snapshot.flows))


def intended_edges(discovery: DiscoverySnapshot) -> list[tuple[str, str]]:
    known = {w.id for w in discovery.workloads}
    return sorted({(f.source, f.target) for f in load_intent() if f.source in known and f.target in known})


def predicted_edges(proposed: list[NetworkPolicyInfo], snapshot: Snapshot) -> tuple[list[tuple[str, str]], list[str]]:
    predicted, unsupported = predict_with_policies(proposed, snapshot)
    return sorted(predicted_edge_intent(predicted)), unsupported


def edges_without(snapshot: Snapshot, namespace: str, name: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Predicted reachability if the named policy were deleted (a rollback).
    Removing a policy can only ADD reachability, so this predicts from the
    policies that would remain rather than from what is reachable today."""
    discovery = snapshot.discovery
    remaining = [p for p in discovery.network_policies if (p.namespace, p.name) != (namespace, name)]
    internal = [(f.source, f.target, f.port) for f in snapshot.flows if f.reachable is not None]
    decisions = predict(internal, remaining, discovery)
    edges = sorted({(s, t) for (s, t, _), (allowed, _, _) in decisions.items() if allowed})
    unsupported = sorted({u for _, _, notes in decisions.values() for u in notes})
    return edges, unsupported


# ---------- reports ----------


def impact(snapshot: Snapshot, after: Edges, unsupported: Optional[list[str]] = None) -> GuardrailImpact:
    before = observed_edges(snapshot)
    after = list(after)
    out = GuardrailImpact(unsupported=unsupported or [])
    for rule in load_guardrails():
        was, will = check(rule, snapshot.discovery, before).passed, check(rule, snapshot.discovery, after).passed
        if will and not was:
            out.fixes.append(rule.id)
        elif was and not will:
            out.breaks.append(rule.id)
        elif not will:
            out.still_failing.append(rule.id)
    return out


def recommendation_impact(rec: Recommendation, snapshot: Snapshot) -> GuardrailImpact:
    target = snapshot.discovery.workload(rec.target)
    if target is None:
        return GuardrailImpact()
    edges, unsupported = predicted_edges([build_policy(target)], snapshot)
    return impact(snapshot, edges, unsupported)


def plan_recommendations(recs: list[Recommendation]) -> list[Recommendation]:
    """'The plan': every recommendation a human has not rejected. Enforced
    ones are included on purpose: the prediction then rests on the policies
    themselves, not on the store's word that they are live (re-applying a
    policy that is already in the cluster replaces it with itself)."""
    return [r for r in recs if r.status != "rejected"]


def report(snapshot: Snapshot, recs: list[Recommendation]) -> GuardrailReport:
    discovery = snapshot.discovery
    now_edges = observed_edges(snapshot)
    intent_edges = intended_edges(discovery)

    plan = [r for r in plan_recommendations(recs) if discovery.workload(r.target)]
    plan_edges, plan_unsupported = predicted_edges([build_policy(discovery.workload(r.target)) for r in plan], snapshot) if plan else (now_edges, [])
    single = {r.id: predicted_edges([build_policy(discovery.workload(r.target))], snapshot)[0] for r in plan}

    rules = []
    for rule in load_guardrails():
        now = check(rule, discovery, now_edges)
        rules.append(
            GuardrailStatus(
                id=rule.id,
                title=rule.title,
                why=rule.why,
                kind=rule.kind,
                scope=_scope(rule),
                now=now,
                achievable=check(rule, discovery, intent_edges),
                after_plan=check(rule, discovery, plan_edges),
                fixed_by=[] if now.passed else [rid for rid, e in single.items() if check(rule, discovery, e).passed],
            )
        )
    return GuardrailReport(
        rules=rules,
        passing=sum(r.now.passed for r in rules),
        total=len(rules),
        passing_after_plan=sum(r.after_plan.passed for r in rules),
        plan=[r.id for r in plan],
        plan_unsupported=plan_unsupported,
    )
