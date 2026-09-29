import ast
import json
from pathlib import Path

import pytest
import requests

from app import advisor, store
from app.models import Recommendation
from app.recommend import build_recommendation
from app.risk import assess
from app.whatif import what_if


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "advisor.db")
    monkeypatch.setattr(store, "_schema_ready_for", None)
    advisor._cache.clear()


@pytest.fixture
def rec_and_whatif(snapshot):
    findings = [f for f in assess(snapshot) if f.target == "hx-data/db"]
    rec = Recommendation(**build_recommendation("hx-data/db", findings), status="pending", created_at="t", updated_at="t")
    return rec, what_if(rec, snapshot)


class _FakeResponse:
    def __init__(self, content: str):
        self._content = content

    def raise_for_status(self):
        pass

    def json(self):
        return {"message": {"content": self._content}}


def _model_says(monkeypatch, payload):
    content = payload if isinstance(payload, str) else json.dumps(payload)
    monkeypatch.setattr(advisor.requests, "post", lambda *a, **k: _FakeResponse(content))


GOOD = {
    "summary": "hx-data/db accepts connections it doesn't need.",
    "why_it_matters": "hx-dmz/web is internet-facing and can reach hx-data/db directly.",
    "potential_impact": "A compromised hx-dmz/web could potentially reach the database.",
    "priority": "now",
    "priority_reason": "Critical finding on high-sensitivity data.",
    "caveats": ["Lab reachability only."],
}


def test_ollama_down_falls_back_to_template(rec_and_whatif, monkeypatch):
    def down(*a, **k):
        raise requests.ConnectionError("connection refused")

    monkeypatch.setattr(advisor.requests, "post", down)
    result = advisor.explain(*rec_and_whatif)

    assert result.source == "template"
    assert "ConnectionError" in result.fallback_reason
    assert result.advice.priority == "now"  # critical -> now
    assert "hx-data/db" in result.advice.summary


def test_valid_grounded_model_answer_is_used(rec_and_whatif, monkeypatch):
    _model_says(monkeypatch, GOOD)
    result = advisor.explain(*rec_and_whatif)
    assert result.source == "ai" and result.model == advisor.MODEL
    assert result.advice.summary == GOOD["summary"]


def test_answer_naming_a_nonexistent_workload_is_rejected(rec_and_whatif, monkeypatch):
    _model_says(monkeypatch, {**GOOD, "potential_impact": "It could pivot to hx-data/payments."})
    result = advisor.explain(*rec_and_whatif)
    assert result.source == "template"
    assert "hx-data/payments" in result.fallback_reason


def test_template_fallback_is_not_cached_so_ai_is_retried(rec_and_whatif, monkeypatch):
    def down(*a, **k):
        raise requests.ConnectionError("connection refused")

    monkeypatch.setattr(advisor.requests, "post", down)
    assert advisor.explain(*rec_and_whatif).source == "template"
    _model_says(monkeypatch, GOOD)
    assert advisor.explain(*rec_and_whatif).source == "ai"


def test_malformed_model_output_is_rejected(rec_and_whatif, monkeypatch):
    _model_says(monkeypatch, "not json at all")
    assert advisor.explain(*rec_and_whatif).source == "template"


def test_advisor_module_cannot_touch_the_cluster():
    """The 'AI is advisory only' guarantee is structural: the advisor module
    doesn't import any Kubernetes client or Heracross enforcement code."""
    tree = ast.parse(Path(advisor.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
            imported |= {f"{node.module}.{a.name}" for a in node.names}
    forbidden = {"kubernetes", "app.k8s_client", "app.enforcement", "app.enforcement.enforce", "app.approval"}
    assert not any(name == f or name.startswith(f + ".") for name in imported for f in forbidden)
