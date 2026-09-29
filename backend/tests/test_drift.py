from app import drift
from tests.conftest import make_snapshot


def _enforced_web_to_db():
    return [
        {
            "rec_id": "harden-hx-data-db",
            "predicted": [
                {"source": "hx-dmz/web", "target": "hx-data/db", "port": 5432, "currently_reachable": True, "predicted_reachable": False}
            ],
        }
    ]


def test_reopened_blocked_flow_is_reported_once_as_containment_lost(discovery, monkeypatch):
    monkeypatch.setattr(drift.store, "active_enforcements", _enforced_web_to_db)
    monkeypatch.setattr(drift, "_baseline", set())  # nothing was risky when monitoring began

    found, _ = drift._flow_alerts(make_snapshot(discovery))

    web_db = [a.kind for a in found.values() if "hx-dmz/web->hx-data/db" in a.key]
    assert web_db == ["containment-lost"]


def test_other_new_critical_flows_still_raise_new_risky_flow(discovery, monkeypatch):
    monkeypatch.setattr(drift.store, "active_enforcements", _enforced_web_to_db)
    monkeypatch.setattr(drift, "_baseline", set())

    found, _ = drift._flow_alerts(make_snapshot(discovery))

    assert "new-risky-flow:hx-dmz/web->hx-data/cache:6379" in found


def test_flows_already_in_the_baseline_raise_nothing(discovery, monkeypatch):
    monkeypatch.setattr(drift.store, "active_enforcements", lambda: [])
    monkeypatch.setattr(drift, "_baseline", None)  # first check establishes the baseline

    found, _ = drift._flow_alerts(make_snapshot(discovery))

    assert found == {}
