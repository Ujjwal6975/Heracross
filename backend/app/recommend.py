from app import store
from app.models import Recommendation
from app.risk import assess_risks


def _make_id(namespace: str, source: str, target: str) -> str:
    return f"{namespace}:{source}-to-{target}"


def _action_text(source: str, target: str) -> str:
    return (
        f"DENY {source} -> {target}; restrict ingress on '{target}' "
        f"to only the sources that actually need it"
    )


def generate_recommendations(namespace: str) -> list[Recommendation]:
    findings = assess_risks(namespace)
    for finding in findings:
        rec_id = _make_id(namespace, finding.source, finding.target)
        store.ensure_recommendation(
            rec_id=rec_id,
            namespace=namespace,
            source=finding.source,
            target=finding.target,
            score=finding.score,
            reasons=finding.reasons,
            action=_action_text(finding.source, finding.target),
        )

    rows = store.list_recommendations(namespace)
    return [Recommendation(**store.parse_reasons(row)) for row in rows]
