"""Side-by-side comparison of candidate policies, with verified containment.

Each candidate (the policies of one or more recommendations and/or raw
NetworkPolicy manifests, applied together) is run through the same
simulator as what-if, and compared with the current cluster on plain,
countable metrics:

  - reachability of sensitive workloads (direct and transitive pairs)
  - attack-path exposure, using Phase 2's per-path checks for every foothold
  - declared legitimate flows preserved (what-if's broken_intended gate)
  - unintended connections still reachable
  - policy complexity (policies, rules, selector terms, ports)

There is deliberately no combined score and no automatic winner: each row
says which candidate does best on that one metric, and nothing here can
enforce anything. Applying a candidate still means an administrator
approving and enforcing a recommendation through approval.py and
enforcement.py, which re-run the what-if gate first.
"""

import json
from html import escape

from fastapi import HTTPException
from kubernetes import client

from app import store
from app.attack_paths import SENSITIVITY_WEIGHT, blast_radius_all, check_attack_paths, flow_edge_intent, reachability_graph
from app.discovery import _parse_policy
from app.models import (
    CandidateResult,
    CandidateSpec,
    ComparisonRow,
    CompareRequest,
    DiscoverySnapshot,
    NetworkPolicyInfo,
    PolicyComparison,
    PolicyComplexity,
    Snapshot,
)
from app.policy_gen import build_policy
from app.whatif import broken_intended_flows, predict_with_policies, predicted_edge_intent

import networkx as nx

NOTE = (
    "Side-by-side comparison only. Heracross does not pick or enforce a winner: an administrator still "
    "approves and enforces a recommendation explicitly through the normal approval/enforcement flow, "
    "which re-checks the what-if prediction before anything is applied."
)


class _Raw:
    """Lets the Kubernetes client's own deserializer read a plain dict."""

    def __init__(self, data: dict):
        self.data = json.dumps(data)


def parse_manifest(manifest: dict, discovery: DiscoverySnapshot) -> NetworkPolicyInfo:
    """A raw NetworkPolicy manifest, parsed by the same code that parses
    live cluster policies, so unsupported features are flagged identically."""
    if manifest.get("kind") != "NetworkPolicy":
        raise HTTPException(status_code=400, detail="Each manifest must be a NetworkPolicy")
    meta = manifest.get("metadata") or {}
    if not meta.get("name") or meta.get("namespace") not in {z.namespace for z in discovery.zones}:
        raise HTTPException(status_code=400, detail=f"Manifest needs a name and a lab-zone namespace (got {meta.get('namespace')!r})")
    return _parse_policy(client.ApiClient().deserialize(_Raw(manifest), "V1NetworkPolicy"))


def complexity(policies: list[NetworkPolicyInfo]) -> PolicyComplexity:
    rules = [r for p in policies for r in p.ingress + p.egress]
    peers = [peer for r in rules for peer in r.peers]
    terms = sum(len(p.pod_selector) + len(p.pod_match_expressions) for p in policies) + sum(
        len(peer.pod_selector or {}) + len(peer.pod_match_expressions) + len(peer.namespace_selector or {}) + len(peer.namespace_match_expressions)
        for peer in peers
    )
    ports = set()
    for r in rules:
        if r.port_matches:
            ports |= {m.port_name or (f"{m.port}-{m.end_port}" if m.end_port else str(m.port)) for m in r.port_matches}
        else:
            ports |= {str(p) for p in r.ports}
    return PolicyComplexity(
        policies=len(policies), rules=len(rules), peers=len(peers), selector_terms=terms,
        ip_blocks=sum(1 for peer in peers if peer.ip_block), distinct_ports=len(ports),
    )


def default_footholds(discovery: DiscoverySnapshot) -> list[str]:
    exposed = [w.id for w in discovery.workloads if w.internet_exposed]
    return exposed or [w.id for w in discovery.workloads]


def evaluate(name: str, policies: list[NetworkPolicyInfo], snapshot: Snapshot, footholds: list[str],
             recommendation_ids: list[str] = (), has_manifests: bool = False, baseline: bool = False) -> CandidateResult:
    discovery = snapshot.discovery
    predicted, unsupported = predict_with_policies(policies, snapshot)
    after = predicted_edge_intent(predicted)
    graph = reachability_graph(after)
    sensitive = {w.id for w in discovery.workloads if w.sensitivity != "low"}

    radius = blast_radius_all(graph, discovery)
    before = flow_edge_intent(snapshot.flows)
    statuses = {"closed": 0, "legitimate-only": 0, "still-exposed": 0}
    still_exposed = []
    for f in footholds:
        for c in check_attack_paths(discovery, f, before, after):
            statuses[c.status] = statuses.get(c.status, 0) + 1
            if c.status == "still-exposed":
                still_exposed.append(f"{f} -> {c.target}")

    broken = [f"{p.source}->{p.target}:{p.port}" for p in broken_intended_flows(predicted)]
    unintended = sorted(f"{p.source}->{p.target}:{p.port}" for p in predicted if p.currently_reachable is not None and not p.intended and p.predicted_reachable)

    if baseline:
        how = "No change: the cluster as it is now, for reference."
    elif has_manifests:
        how = ("Includes raw manifests. Heracross only enforces its own recommendations, so these would have to be "
               "reviewed and applied manually; the recommendation parts can go through approve -> enforce.")
    else:
        how = f"Approve and enforce {', '.join(recommendation_ids)} through the normal flow; each is re-checked by what-if before it is applied."

    return CandidateResult(
        name=name,
        baseline=baseline,
        recommendation_ids=list(recommendation_ids),
        policy_names=[f"{p.namespace}/{p.name}" for p in policies],
        sensitive_direct_pairs=sum(1 for (s, t) in after if t in sensitive and s != t),
        sensitive_transitive_pairs=sum(len((nx.descendants(graph, n) & sensitive) - {n}) for n in graph.nodes),
        blast_direct_total=sum(r.direct_score for r in radius),
        blast_transitive_total=sum(r.transitive_score for r in radius),
        attack_paths=statuses,
        still_exposed_paths=still_exposed,
        broken_intended=broken,
        legitimate_preserved=not broken,
        unintended_remaining=len(unintended),
        unintended_remaining_flows=unintended,
        complexity=complexity(policies),
        unsupported=unsupported,
        safe=not broken and not unsupported,
        how_to_apply=how,
    )


# (metric, better, explanation, getter)
_ROWS = [
    ("Sensitive pairs reachable directly", "lower", "(workload, sensitive workload) pairs one hop apart", lambda c: c.sensitive_direct_pairs),
    ("Sensitive pairs reachable transitively", "lower", "pairs reachable if every hop were compromised in turn", lambda c: c.sensitive_transitive_pairs),
    ("Attack paths still exposed", "lower", "foothold->sensitive paths where an unintended flow still gives a shortcut", lambda c: c.attack_paths.get("still-exposed", 0)),
    ("Attack paths contained", "higher", "paths closed, or left only with declared-legitimate hops", lambda c: c.attack_paths.get("closed", 0) + c.attack_paths.get("legitimate-only", 0)),
    ("Weighted blast radius (direct, all workloads)", "lower", f"sum of direct reach weighted by sensitivity {SENSITIVITY_WEIGHT}", lambda c: c.blast_direct_total),
    ("Weighted blast radius (transitive, all workloads)", "lower", "same, if each reached workload were compromised in turn", lambda c: c.blast_transitive_total),
    ("Legitimate flows broken", "lower", "declared flows the simulator predicts would be blocked (what-if gate)", lambda c: len(c.broken_intended)),
    ("Unintended connections remaining", "lower", "internal flows outside the declared intent still reachable", lambda c: c.unintended_remaining),
    ("Policies added", "lower", "NetworkPolicy objects the candidate adds or replaces", lambda c: c.complexity.policies),
    ("Rules", "lower", "ingress + egress rules across those policies", lambda c: c.complexity.rules),
    ("Selector terms", "lower", "matchLabels pairs + matchExpressions on pods, namespaces and the policy", lambda c: c.complexity.selector_terms),
    ("Distinct ports", "lower", "distinct ports, ranges or named ports referenced", lambda c: c.complexity.distinct_ports),
    ("Simulator fully understands it", "true", "no unsupported policy feature touches the flows evaluated", lambda c: not c.unsupported),
]


def _rows(results: list[CandidateResult]) -> list[ComparisonRow]:
    rows = []
    contenders = [c for c in results if not c.baseline]
    for metric, better, explanation, get in _ROWS:
        values = [get(c) for c in results]
        scores = [get(c) for c in contenders]
        if better == "lower":
            target = min(scores)
        elif better == "higher":
            target = max(scores)
        else:
            target = True
        best = [c.name for c in contenders if get(c) == target]
        rows.append(ComparisonRow(metric=metric, better=better, explanation=explanation, values=values, best=best))
    return rows


def compare(snapshot: Snapshot, candidates: list[tuple[str, list[NetworkPolicyInfo], list[str], bool]], footholds: list[str]) -> PolicyComparison:
    """candidates: (name, policies, recommendation_ids, has_manifests)."""
    if not candidates:
        raise HTTPException(status_code=400, detail="Give at least one candidate (the current cluster is always included as a baseline)")
    names = [c[0] for c in candidates]
    if len(set(names)) != len(names) or "current (no change)" in names:
        raise HTTPException(status_code=400, detail="Candidate names must be unique")
    footholds = footholds or default_footholds(snapshot.discovery)
    for f in footholds:
        if snapshot.discovery.workload(f) is None:
            raise HTTPException(status_code=404, detail=f"No lab workload '{f}'")

    results = [evaluate("current (no change)", [], snapshot, footholds, baseline=True)]
    results += [evaluate(name, pols, snapshot, footholds, ids, manifests) for name, pols, ids, manifests in candidates]
    return PolicyComparison(generated_at=store.now(), footholds=footholds, candidates=results, rows=_rows(results), note=NOTE)


def resolve(request: CompareRequest, snapshot: Snapshot) -> list[tuple[str, list[NetworkPolicyInfo], list[str], bool]]:
    """Turns candidate specs into concrete policies: recommendation ids via
    the recommendation store, manifests via the discovery parser."""
    out = []
    for spec in request.candidates:
        if not spec.recommendation_ids and not spec.manifests:
            raise HTTPException(status_code=400, detail=f"Candidate '{spec.name}' has no recommendations or manifests")
        policies = []
        for rec_id in spec.recommendation_ids:
            rec = store.get_recommendation(rec_id)
            if rec is None:
                raise HTTPException(status_code=404, detail=f"No recommendation '{rec_id}'")
            target = snapshot.discovery.workload(rec["target"])
            if target is None:
                raise HTTPException(status_code=409, detail=f"Target {rec['target']} no longer exists in the cluster")
            policies.append(build_policy(target))
        policies += [parse_manifest(m, snapshot.discovery) for m in spec.manifests]
        out.append((spec.name, policies, list(spec.recommendation_ids), bool(spec.manifests)))
    return out


def run(request: CompareRequest, snapshot: Snapshot) -> PolicyComparison:
    return compare(snapshot, resolve(request, snapshot), request.footholds)


def spec_from_query(candidate: str) -> CandidateSpec:
    """'harden-a,harden-b' -> a candidate applying both recommendations."""
    ids = [x.strip() for x in candidate.split(",") if x.strip()]
    return CandidateSpec(name=" + ".join(ids), recommendation_ids=ids)


# ---------- HTML ----------

def _e(value) -> str:
    return escape("" if value is None else str(value))


def _cell(value) -> str:
    if isinstance(value, bool):
        return "<span class='ok'>yes</span>" if value else "<span class='bad'>no</span>"
    return _e(value)


def render(cmp: PolicyComparison) -> str:
    head = "".join(f"<th class='{'base' if c.baseline else ''}'>{_e(c.name)}</th>" for c in cmp.candidates)
    body = "".join(
        f"<tr><td><b>{_e(r.metric)}</b><br><span class='na'>{_e(r.explanation)} &middot; {_e(r.better)} is better</span></td>"
        + "".join(
            f"<td class='{'base' if c.baseline else ('best' if c.name in r.best else '')}'>{_cell(v)}</td>"
            for c, v in zip(cmp.candidates, r.values)
        )
        + "</tr>"
        for r in cmp.rows
    )
    details = "".join(
        f"<h3>{_e(c.name)}</h3><ul>"
        f"<li>Policies: {_e(', '.join(c.policy_names) or 'none')}</li>"
        f"<li>Still-exposed attack paths: {_e(', '.join(c.still_exposed_paths) or 'none')}</li>"
        f"<li>Legitimate flows broken: {_e(', '.join(c.broken_intended) or 'none')}</li>"
        f"<li>Unsupported features: {_e('; '.join(c.unsupported) or 'none')}</li>"
        f"<li>What-if gate: {'<span class=ok>safe</span>' if c.safe else '<span class=bad>UNSAFE</span>'}</li>"
        f"<li>How to apply: {_e(c.how_to_apply)}</li></ul>"
        for c in cmp.candidates
    )
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>Heracross policy comparison</title>
<style>
body{{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#111;max-width:1100px;margin:2rem auto;padding:0 1rem}}
h1{{font-size:1.4rem;margin-bottom:.2rem}} h2{{font-size:1.05rem;margin-top:1.8rem;border-bottom:1px solid #ddd;padding-bottom:.2rem}} h3{{font-size:.95rem}}
table{{border-collapse:collapse;width:100%;font-size:13px}} th,td{{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #eee;vertical-align:top}}
th{{background:#f6f6f6}} .ok{{color:#15803d;font-weight:600}} .bad{{color:#b91c1c;font-weight:600}} .na{{color:#777;font-size:12px}}
.base{{background:#fafafa;color:#555}} .best{{background:#ecfdf5;font-weight:600}}
.note{{border:1px solid #ccc;background:#f8fafc;padding:.6rem .9rem;border-radius:6px}}
</style></head><body>
<h1>Heracross policy comparison</h1>
<p class="na">Generated {_e(cmp.generated_at)} &middot; attack paths evaluated from simulated footholds: {_e(', '.join(cmp.footholds))} &middot; controlled lab environment</p>
<p class="note">{_e(cmp.note)}</p>
<h2>Side by side</h2>
<p class="na">Green = best among the candidates on that one metric (ties included). The first column is the current cluster, for reference. There is no overall score.</p>
<table><tr><th>Metric</th>{head}</tr>{body}</table>
<h2>Details</h2>
{details}
</body></html>"""
