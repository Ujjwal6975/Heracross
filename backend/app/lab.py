"""Lab scenarios: switchable, clearly-labelled faults for demonstrating what
Heracross does when reality and its inputs disagree.

The one that matters most is an *incomplete dependency map*. Analysts name
"poor knowledge of application dependencies" as a top reason segmentation
projects fail: a flow the business needs isn't in the declared intent, so a
"least-privilege" policy that looks perfectly safe on paper cuts it. The
what-if can't catch that (it trusts the intent); the canary guard can,
because it checks the real business transaction instead.

Scenarios never touch cluster/intent.yaml. They're an overlay, stored in
the settings table and recorded in the audit chain when switched.
"""

from app import audit_log, store

SCENARIOS = {
    "incomplete_intent": {
        "title": "Incomplete dependency map",
        "drops": ("hx-dmz/web", "hx-app/auth", 8000),
        "summary": "The declared intent forgets that the portal checks every session with auth (web -> auth:8000).",
        "how": "Roll back hx-app/auth, then Approve & enforce it. The what-if calls the new policy safe because "
        "the intent no longer mentions web -> auth; the canary guard catches the broken sign-in and rolls it back.",
    },
}

_cache: dict = {}  # db path -> {name: bool}


def _state() -> dict:
    key = str(store.DB_PATH)
    if key not in _cache:
        _cache[key] = store.get_setting("lab_scenarios", {}) or {}
    return _cache[key]


def active(name: str) -> bool:
    return bool(_state().get(name))


def set_active(name: str, on: bool, actor: str) -> dict:
    if name not in SCENARIOS:
        raise KeyError(name)
    state = dict(_state())
    state[name] = bool(on)
    store.set_setting("lab_scenarios", state)
    _cache[str(store.DB_PATH)] = state
    audit_log.record("lab_scenario_on" if on else "lab_scenario_off", actor=actor, payload={"scenario": name, "title": SCENARIOS[name]["title"]})
    return status()


def dropped_flows() -> set[tuple[str, str, int]]:
    return {SCENARIOS[name]["drops"] for name, on in _state().items() if on and name in SCENARIOS}


def status() -> list[dict]:
    return [
        {"name": name, "active": active(name), "title": s["title"], "summary": s["summary"], "how": s["how"],
         "drops": {"source": s["drops"][0], "target": s["drops"][1], "port": s["drops"][2]}}
        for name, s in SCENARIOS.items()
    ]


def reset_cache() -> None:
    _cache.clear()
