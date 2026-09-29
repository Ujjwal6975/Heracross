"""Advisory AI layer: plain-English explanation and prioritisation of a
recommendation, using a local model through Ollama (free, runs on the
laptop GPU, no data leaves the machine).

Guardrails, by construction:
  * Advisory only. This module imports no Kubernetes client and exposes no
    action; enforcement still requires an administrator's approval.
  * Grounded. The model only sees structured facts Heracross computed
    (findings, rule points, what-if results) and is told to use nothing else.
  * Validated. Output must parse as the Advice schema, and any workload it
    names must be one that exists; otherwise the answer is discarded.
  * Always available. If Ollama is down, slow, or the answer fails
    validation, a deterministic template explanation is returned instead,
    and the UI says which one it is.
"""

import hashlib
import json
import os
import re

import requests
from pydantic import BaseModel, ConfigDict, ValidationError

from app import audit_log, store
from app.models import Recommendation, WhatIf

OLLAMA_URL = os.environ.get("HX_OLLAMA_URL", "http://127.0.0.1:11434")
MODEL = os.environ.get("HX_OLLAMA_MODEL", "qwen2.5:3b")
TIMEOUT_S = int(os.environ.get("HX_OLLAMA_TIMEOUT", "90"))
KEEP_ALIVE = "30m"  # keep the model resident between explanations during a demo

WORKLOAD_REF = re.compile(r"\bhx-[a-z]+/[a-z0-9-]+\b")

SYSTEM_PROMPT = """You are the advisory assistant inside Heracross, a zero-trust tool for a controlled Kubernetes lab.
Explain one security recommendation to an administrator who will decide whether to approve it.
Rules:
- Use ONLY the facts in the user message. Do not invent workloads, ports, vulnerabilities, CVEs or tools.
- Refer to workloads exactly as written in the facts (e.g. hx-data/db).
- Do not give commands or step-by-step attack instructions. Describe potential impact at a high level.
- No workload is known to be compromised. Never call the sources "compromised"; describe what could happen IF one were.
- Say "potential" rather than claiming certainty. You advise; the administrator decides.
Reply with a JSON object with exactly these keys:
  "summary": one or two sentences,
  "why_it_matters": two to four sentences,
  "potential_impact": what a compromised source could potentially reach, in plain words,
  "priority": one of "now", "soon", "later",
  "priority_reason": one sentence,
  "caveats": a list of short strings (limits of this analysis)"""


class Advice(BaseModel):
    summary: str
    why_it_matters: str
    potential_impact: str
    priority: str
    priority_reason: str
    caveats: list[str]


class AdvisorResult(BaseModel):
    recommendation_id: str
    source: str  # "ai" | "template"
    model: str | None
    advice: Advice
    generated_at: str
    fallback_reason: str | None


class AdvisorStatus(BaseModel):
    model_config = ConfigDict(protected_namespaces=())

    reachable: bool
    model: str
    model_present: bool
    url: str


_cache: dict[tuple[str, str], AdvisorResult] = {}


def build_facts(rec: Recommendation, whatif: WhatIf) -> dict:
    return {
        "target": rec.target,
        "status": rec.status,
        "recommended_action": rec.action,
        "highest_severity": rec.max_severity,
        "would_block_sources": rec.blocks,
        "stays_allowed": [f"{a.source}:{a.port}" for a in rec.allow],
        "findings": [
            {
                "flow": f"{f.source} -> {f.target}:{f.port}",
                "severity": f.severity,
                "score": f.score,
                "reasons": [x.explanation for x in f.factors],
            }
            for f in rec.findings
        ],
        "simulation": {
            "flows_newly_blocked": [f"{p.source} -> {p.target}:{p.port}" for p in whatif.newly_blocked],
            "intended_flows_broken": [f"{p.source} -> {p.target}:{p.port}" for p in whatif.broken_intended],
            "blast_radius_change": [
                {"if_compromised": d.source, "direct_reach_score": f"{d.direct_before} -> {d.direct_after}", "transitive_reach_score": f"{d.transitive_before} -> {d.transitive_after}"}
                for d in whatif.blast_radius
            ],
        },
    }


def _known_workloads(facts: dict) -> set[str]:
    return set(WORKLOAD_REF.findall(json.dumps(facts)))


def _check_grounded(advice: Advice, facts: dict) -> None:
    text = " ".join([advice.summary, advice.why_it_matters, advice.potential_impact, advice.priority_reason, *advice.caveats])
    unknown = set(WORKLOAD_REF.findall(text)) - _known_workloads(facts)
    if unknown:
        raise ValueError(f"model referred to workloads that don't exist: {sorted(unknown)}")
    if advice.priority not in {"now", "soon", "later"}:
        raise ValueError(f"invalid priority {advice.priority!r}")


def _ask_model(facts: dict) -> Advice:
    resp = requests.post(
        f"{OLLAMA_URL}/api/chat",
        json={
            "model": MODEL,
            "stream": False,
            "format": "json",
            "keep_alive": KEEP_ALIVE,
            "options": {"temperature": 0.2},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": "Facts:\n" + json.dumps(facts, indent=2)},
            ],
        },
        timeout=TIMEOUT_S,
    )
    resp.raise_for_status()
    advice = Advice.model_validate_json(resp.json()["message"]["content"])
    _check_grounded(advice, facts)
    return advice


def template_advice(facts: dict) -> Advice:
    """Deterministic explanation built only from the computed facts."""
    top = facts["findings"][0] if facts["findings"] else None
    severity = facts["highest_severity"]
    blocked = ", ".join(facts["would_block_sources"]) or "no sources"
    allowed = ", ".join(facts["stays_allowed"]) or "nothing"
    deltas = facts["simulation"]["blast_radius_change"]
    impact = (
        "; ".join(f"a compromised {d['if_compromised']} would drop from {d['direct_reach_score']} direct reach" for d in deltas[:3])
        or "no change in blast radius is predicted"
    )
    return Advice(
        summary=f"{facts['target']} was found accepting connections from {blocked}, none of which are declared as needed. "
        f"Restricting it to {allowed} removes those paths (recommendation status: {facts['status']}).",
        why_it_matters=(
            f"The worst of these is {top['flow']} ({top['severity']}, score {top['score']}): {'; '.join(top['reasons'])}."
            if top
            else "No individual findings were recorded."
        ),
        potential_impact=f"Per the simulation, {impact}.",
        priority={"critical": "now", "high": "now", "medium": "soon"}.get(severity, "later"),
        priority_reason=f"Highest finding severity is {severity}.",
        caveats=[
            "Based on TCP reachability in a controlled lab, not on observed production traffic.",
            "Legitimate paths that remain (e.g. through intended intermediaries) still need defence in depth.",
        ],
    )


def explain(rec: Recommendation, whatif: WhatIf) -> AdvisorResult:
    facts = build_facts(rec, whatif)
    facts_hash = hashlib.sha256(json.dumps(facts, sort_keys=True).encode()).hexdigest()
    cached = _cache.get((rec.id, facts_hash))
    if cached:
        return cached

    try:
        result = AdvisorResult(
            recommendation_id=rec.id, source="ai", model=MODEL, advice=_ask_model(facts), generated_at=store.now(), fallback_reason=None
        )
    except (requests.RequestException, ValidationError, ValueError, KeyError) as exc:
        result = AdvisorResult(
            recommendation_id=rec.id,
            source="template",
            model=None,
            advice=template_advice(facts),
            generated_at=store.now(),
            fallback_reason=f"{type(exc).__name__}: {exc}"[:300],
        )

    # Only cache real model answers, so a recommendation explained while
    # Ollama was down gets a proper AI answer once it comes back.
    if result.source == "ai":
        _cache[(rec.id, facts_hash)] = result
    audit_log.record(
        "advice_generated",
        rec_id=rec.id,
        payload={"source": result.source, "model": result.model, "facts_sha256": facts_hash, "priority": result.advice.priority},
    )
    return result


def warm_up() -> None:
    """Load the model into memory ahead of the first explanation. An empty
    prompt makes Ollama load the model without generating anything. Silent
    no-op if Ollama isn't running."""
    try:
        requests.post(f"{OLLAMA_URL}/api/generate", json={"model": MODEL, "prompt": "", "keep_alive": KEEP_ALIVE}, timeout=TIMEOUT_S)
    except requests.RequestException:
        pass


def status() -> AdvisorStatus:
    try:
        tags = requests.get(f"{OLLAMA_URL}/api/tags", timeout=3).json()
        names = {m.get("name", "") for m in tags.get("models", [])}
        return AdvisorStatus(reachable=True, model=MODEL, model_present=MODEL in names or f"{MODEL}:latest" in names, url=OLLAMA_URL)
    except (requests.RequestException, ValueError):
        return AdvisorStatus(reachable=False, model=MODEL, model_present=False, url=OLLAMA_URL)
