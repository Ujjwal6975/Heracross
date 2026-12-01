"""Wiring check for the Phase 2 endpoints: call the FastAPI route functions
directly with the snapshot stubbed (no cluster, no HTTP client needed)."""

import pytest
from fastapi import HTTPException

from app import main


@pytest.fixture
def api(monkeypatch, snapshot):
    monkeypatch.setattr(main, "get_snapshot", lambda refresh=False: snapshot)
    return main


def test_containment_endpoint(api):
    plan = api.attack_containment(foothold="hx-dmz/web", use_recon=True)
    assert plan.recommended == ["harden-hx-data-cache", "harden-hx-data-db"]
    assert all(c.persisted for c in plan.candidates)  # refreshed into the store first


def test_whatif_endpoint_with_and_without_foothold(api):
    api.recommendations(refresh=True)
    assert api.whatif("harden-hx-data-db").attack_path_checks == []
    checks = {c.target: c.status for c in api.whatif("harden-hx-data-db", foothold="hx-dmz/web").attack_path_checks}
    assert checks == {"hx-data/db": "legitimate-only", "hx-data/cache": "still-exposed"}


def test_unknown_foothold_is_404(api):
    with pytest.raises(HTTPException) as exc:
        api.attack_containment(foothold="hx-app/ghost", use_recon=True)
    assert exc.value.status_code == 404


def test_incident_endpoints(api):
    assert api.incident_json(foothold="hx-dmz/web").recommendation.id == "harden-hx-data-db"
    resp = api.incident_html(foothold="hx-dmz/web", download=True)
    assert b"SIMULATED" in resp.body
    assert "heracross-simulated-incident-hx-dmz-web.html" in resp.headers["content-disposition"]
