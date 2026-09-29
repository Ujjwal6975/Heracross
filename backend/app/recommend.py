from app import audit_log, store
from app.intent import intended_sources
from app.models import AllowedSource, Recommendation, RiskFinding, Snapshot
from app.risk import assess

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def recommendation_id(target: str) -> str:
    return "harden-" + target.replace("/", "-")


def _group_by_target(findings: list[RiskFinding]) -> dict[str, list[RiskFinding]]:
    grouped: dict[str, list[RiskFinding]] = {}
    for f in findings:
        grouped.setdefault(f.target, []).append(f)
    return grouped


def build_recommendation(target: str, findings: list[RiskFinding]) -> dict:
    allow = [AllowedSource(source=f.source, port=f.port) for f in intended_sources(target)]
    blocks = sorted({f.source for f in findings})
    allow_text = ", ".join(f"{a.source}:{a.port}" for a in allow) or "nobody"
    top = max(findings, key=lambda f: f.score)
    return {
        "id": recommendation_id(target),
        "target": target,
        "action": f"Restrict ingress to {target} to only: {allow_text}",
        "allow": [a.model_dump() for a in allow],
        "blocks": blocks,
        "findings": [f.model_dump() for f in sorted(findings, key=lambda f: -f.score)],
        "max_severity": top.severity,
        "score": top.score,
    }


def refresh_recommendations(snapshot: Snapshot) -> list[Recommendation]:
    """One least-privilege recommendation per workload that currently
    receives unintended traffic."""
    known = {r["id"] for r in store.list_recommendations()}
    for target, findings in _group_by_target(assess(snapshot)).items():
        rec = build_recommendation(target, findings)
        store.upsert_recommendation(rec)
        if rec["id"] not in known:
            audit_log.record(
                "recommendation_created",
                rec_id=rec["id"],
                payload={"target": target, "blocks": rec["blocks"], "max_severity": rec["max_severity"], "score": rec["score"]},
            )
    return list_recommendations()


def list_recommendations() -> list[Recommendation]:
    recs = [Recommendation(**r) for r in store.list_recommendations()]
    return sorted(recs, key=lambda r: (-SEVERITY_RANK[r.max_severity], -r.score, r.id))
