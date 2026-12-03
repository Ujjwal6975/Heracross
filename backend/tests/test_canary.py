import pytest

from app import audit_log, canary, lab, store
from app.intent import is_intended, load_intent
from app.recommend import refresh_recommendations
from tests.conftest import make_snapshot

OK = {"ok": True, "step": "load directory", "detail": "signed in and loaded 24 directory entries", "rows": 24, "ms": 300}
BROKEN = {"ok": False, "step": "load home", "detail": "signed in, but the portal bounced back to sign-in", "rows": 0, "ms": 2100}


def scripted(*results):
    """A business check that returns the given results in order."""
    seq = list(results)

    def check():
        return dict(seq.pop(0))

    return check


@pytest.fixture
def rolled():
    calls = []
    return calls, lambda reason: calls.append(reason)


def test_healthy_business_passes_without_rollback(rolled):
    calls, rollback = rolled
    result = canary.after_enforce("harden-hx-app-auth", OK, rollback, check=scripted(OK, OK), sleep=lambda s: None)
    assert result["status"] == "passed"
    assert len(result["checks"]) == 2  # two passes end the watch early
    assert calls == []
    assert audit_log.events()[-1].action == "canary_passed"


def test_broken_business_is_rolled_back_and_recovery_checked(rolled):
    calls, rollback = rolled
    result = canary.after_enforce("harden-hx-app-auth", OK, rollback, check=scripted(BROKEN, BROKEN, OK), sleep=lambda s: None)
    assert result["status"] == "rolled_back"
    assert len(calls) == 1 and "load home" in calls[0]
    assert result["recovered"] is True
    ev = audit_log.events()[-1]
    assert (ev.action, ev.actor, ev.payload["recovered"]) == ("canary_rolled_back", "canary-guard", True)
    assert store.get_canary("harden-hx-app-auth")["status"] == "rolled_back"


def test_one_blip_is_not_enough_to_roll_back(rolled):
    calls, rollback = rolled
    result = canary.after_enforce("r", OK, rollback, check=scripted(BROKEN, OK, OK), sleep=lambda s: None)
    assert result["status"] == "passed"
    assert calls == []


def test_already_broken_business_is_not_blamed_on_the_policy(rolled):
    calls, rollback = rolled
    result = canary.after_enforce("r", BROKEN, rollback, check=scripted(), sleep=lambda s: None)
    assert result["status"] == "skipped"
    assert calls == []
    assert "already failing" in result["reason"]


def test_failed_recovery_is_reported(rolled):
    _, rollback = rolled
    result = canary.after_enforce("r", OK, rollback, check=scripted(BROKEN, BROKEN, BROKEN), sleep=lambda s: None)
    assert result["status"] == "rolled_back" and result["recovered"] is False


def test_business_check_reports_missing_portal(discovery):
    discovery.workloads = [w for w in discovery.workloads if w.id != canary.PORTAL]
    result = canary.business_check(discovery)
    assert result["ok"] is False and result["step"] == "locate portal"


# ---------- the incomplete-dependency-map scenario ----------
@pytest.fixture(autouse=True)
def _fresh_lab():
    lab.reset_cache()
    yield
    lab.reset_cache()


def test_scenario_hides_web_to_auth_from_intent_and_is_audited():
    assert is_intended("hx-dmz/web", "hx-app/auth", 8000)
    lab.set_active("incomplete_intent", True, "boss")
    assert not is_intended("hx-dmz/web", "hx-app/auth", 8000)
    assert len(load_intent()) == 6
    assert audit_log.events()[-1].action == "lab_scenario_on"
    lab.set_active("incomplete_intent", False, "boss")
    assert len(load_intent()) == 7


def test_scenario_makes_a_breaking_policy_look_safe(discovery):
    """Exactly the trap the canary exists for: with the dependency missing
    from intent, the auth recommendation blocks web, and nothing on paper
    says that's wrong."""
    lab.set_active("incomplete_intent", True, "boss")
    snap = make_snapshot(discovery)
    refresh_recommendations(snap)
    rec = store.get_recommendation("harden-hx-app-auth")
    assert "hx-dmz/web" in rec["blocks"]
    assert [a["source"] for a in rec["allow"]] == ["hx-app/api"]


def test_rolled_back_recommendation_picks_up_the_current_intent(discovery):
    snap = make_snapshot(discovery)
    refresh_recommendations(snap)
    store.set_status("harden-hx-app-auth", "rolled_back", "boss")
    lab.set_active("incomplete_intent", True, "boss")
    refresh_recommendations(make_snapshot(discovery))
    assert "hx-dmz/web" in store.get_recommendation("harden-hx-app-auth")["blocks"]


def test_enforced_recommendation_is_never_rewritten(discovery):
    refresh_recommendations(make_snapshot(discovery))
    store.set_status("harden-hx-app-auth", "enforced", "boss")
    lab.set_active("incomplete_intent", True, "boss")
    refresh_recommendations(make_snapshot(discovery))
    assert "hx-dmz/web" not in store.get_recommendation("harden-hx-app-auth")["blocks"]
