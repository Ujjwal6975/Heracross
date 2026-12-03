import pytest

from app import attack, attack_story, audit_log, store
from app.models import AttackAttempt
from app.recommend import refresh_recommendations
from tests.conftest import make_snapshot

FOOTHOLD = "hx-dmz/web"


@pytest.fixture
def lab(discovery, monkeypatch):
    """Story against a fake lab: `blocked` decides which targets the
    attacker sidecar's scans find filtered."""
    blocked: set[str] = set()

    def fake_scan(namespace, pod, target_id, service, port, zone, sensitivity, dns):
        reached = target_id not in blocked
        return AttackAttempt(
            target=target_id, service=service, port=port, zone=zone, sensitivity=sensitivity,
            state="open" if reached else "filtered", reached=reached, ms=1, detail="",
        )

    monkeypatch.setattr(attack_story, "build_discovery", lambda: discovery)
    monkeypatch.setattr(attack, "_scan_one", fake_scan)
    monkeypatch.setattr(attack_story, "get_snapshot", lambda: make_snapshot(discovery))
    monkeypatch.setattr(attack_story, "_last_story", {})
    return blocked


def run(foothold=FOOTHOLD):
    events = list(attack_story.run_story(foothold))
    stages = {e["id"]: e["status"] for e in events if e["event"] == "stage" and e["status"] != "running"}
    return events, stages, events[-1]


def test_default_allow_lab_is_a_breach(lab):
    events, stages, summary = run()
    assert stages == {"recon": "done", "initial_access": "assumed", "discovery": "done", "lateral": "succeeded", "impact": "succeeded"}
    assert summary["outcome"] == "breach"
    assert summary["chain_broken_at"] is None
    assert "hx-data/db" in summary["sensitive_reached"]
    # Every command shown is a read-only nmap reachability check.
    cmds = [e["text"] for e in events if e.get("kind") == "cmd"]
    assert cmds and all(c.startswith("nmap -Pn -p ") for c in cmds)


def test_initial_access_is_assumed_never_performed(lab):
    events, stages, _ = run()
    assert stages["initial_access"] == "assumed"
    text = " ".join(e["text"] for e in events if e["event"] == "line")
    assert "SIMULATED" in text and "no exploit is run" in text


def test_enforced_policy_breaks_the_chain_and_is_named(lab, snapshot):
    refresh_recommendations(snapshot)
    for rec_id, target in (("harden-hx-data-db", "db"), ("harden-hx-data-cache", "cache")):
        store.set_status(rec_id, "enforced", "boss")
        store.save_enforcement(rec_id, {"metadata": {"name": f"heracross-harden-{target}", "namespace": "hx-data"}}, None, [], "boss")
    lab.update({"hx-data/db", "hx-data/cache"})

    _, stages, summary = run()
    assert stages["lateral"] == "blocked"
    assert stages["impact"] == "prevented"
    assert summary["outcome"] == "contained"
    assert summary["chain_broken_at"] == "lateral"
    assert summary["broken_by"] == ["heracross-harden-cache", "heracross-harden-db"]


def test_only_db_blocked_is_partial(lab):
    lab.add("hx-data/db")
    _, stages, summary = run()
    assert summary["outcome"] == "partial"
    assert stages["impact"] == "partial"
    assert summary["sensitive_reached"] == ["hx-data/cache"]


def test_reports_business_flows_and_previous_run(lab):
    events, _, first = run()
    business = next(e for e in events if e["event"] == "business")
    assert business["working"] == business["total"] > 0
    lab.update({"hx-data/db", "hx-data/cache"})
    events, _, _ = run()
    start = events[0]
    assert start["previous"]["outcome"] == first["outcome"] == "breach"


def test_last_story_survives_a_restart(lab, monkeypatch):
    _, _, summary = run()
    monkeypatch.setattr(attack_story, "_last_story", {})  # as after a backend restart
    assert attack_story.last_story(FOOTHOLD)["outcome"] == summary["outcome"]


def test_story_is_recorded_like_recon(lab):
    run()
    actions = [e.action for e in audit_log.events()]
    assert "attack_recon" in actions and "attack_story" in actions
    assert attack.last_run(FOOTHOLD).foothold == FOOTHOLD
    assert store.list_attack_runs(FOOTHOLD)
