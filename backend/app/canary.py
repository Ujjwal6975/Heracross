"""Canary enforcement: prove the business still works, or undo the change.

Segmentation tools predict, simulate, or offer a monitor-only mode before
enforcing. None of that catches the failure that sinks real projects: a
dependency nobody declared. So after every enforcement Heracross runs the
business's own transaction, and if it broke *because of this change*, it
rolls the change back by itself.

The business transaction is a real Acme employee session, driven from
inside the portal pod (so every hop is subject to NetworkPolicy):

    open the portal -> sign in (web -> api -> auth, api -> db)
    -> load home (web -> auth session check, web -> api -> cache / db)

Decision rules:
  * checked once BEFORE the policy is applied. If the business was already
    failing, a failure afterwards can't be blamed on this policy: the guard
    reports "skipped" and changes nothing.
  * checked up to GUARD_CHECKS times after enforcement. FAIL_THRESHOLD
    failures roll the policy back (one blip doesn't); enough passes end the
    watch early.
  * after a rollback it checks once more and records whether the business
    recovered.
Everything lands in the audit chain under the actor `canary-guard`.
"""

import json
import os
import threading
import time
from datetime import datetime, timezone

from app import audit_log, store
from app.discovery import build_discovery
from app.probe import _exec_in_pod

ACTOR = "canary-guard"
PORTAL = "hx-dmz/web"
PORTAL_CONTAINER = "app"
CHECK_TIMEOUT_S = 20
GUARD_CHECKS = 3
FAIL_THRESHOLD = 2
INTERVAL_S = 1.0
# The fictional demo employee (see cluster/images/app/company/seed.py).
USER = os.environ.get("HX_CANARY_USER", "riya.kapoor")
PASSWORD = os.environ.get("HX_CANARY_PASSWORD", "Acme@2026")

# Runs inside the portal pod with the image's own Python. Prints one JSON line.
_SCRIPT = r"""
import http.cookiejar, json, re, sys, time, urllib.error, urllib.parse, urllib.request
user, pw = sys.argv[1], sys.argv[2]
base = "http://127.0.0.1:8000"
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
t0 = time.monotonic()
def out(ok, step, detail, rows=0):
    print(json.dumps({"ok": ok, "step": step, "detail": detail, "rows": rows, "ms": int((time.monotonic() - t0) * 1000)}))
    sys.exit(0)
try:
    op.open(base + "/login", timeout=8).read()
except Exception as e:
    out(False, "open portal", "the sign-in page did not load (%s)" % e)
try:
    r = op.open(base + "/login", data=urllib.parse.urlencode({"username": user, "password": pw}).encode(), timeout=15)
    body, final = r.read().decode("utf-8", "replace"), r.geturl()
except urllib.error.HTTPError as e:
    m = re.search(r'class="err">([^<]+)<', e.read().decode("utf-8", "replace"))
    out(False, "sign in", "HTTP %s: %s" % (e.code, m.group(1) if m else "sign-in failed"))
except Exception as e:
    out(False, "sign in", "the sign-in request failed (%s)" % e)
if not final.endswith("/home") or "Welcome back" not in body:
    out(False, "load home", "signed in, but the portal bounced back to sign-in: it could not verify the session")
rows = body.count("<tr><td>")
if rows == 0 or "unavailable" in body:
    out(False, "load directory", "home loaded, but the employee directory is unavailable", rows)
out(True, "load directory", "signed in and loaded %d directory entries" % rows, rows)
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def business_check(discovery=None) -> dict:
    """One real Acme sign-in + directory load. Never raises."""
    started = time.monotonic()
    try:
        discovery = discovery or build_discovery()
        portal = discovery.workload(PORTAL)
        if portal is None or not portal.pod_name:
            return {"ok": False, "step": "locate portal", "detail": f"{PORTAL} has no running pod", "rows": 0, "ms": 0, "at": _now()}
        _, output = _exec_in_pod(portal.namespace, portal.pod_name, ["python", "-c", _SCRIPT, USER, PASSWORD], CHECK_TIMEOUT_S, container=PORTAL_CONTAINER)
        line = next((l for l in reversed((output or "").splitlines()) if l.startswith("{")), None)
        result = json.loads(line) if line else {"ok": False, "step": "run check", "detail": (output or "no output")[-160:], "rows": 0}
    except Exception as exc:  # noqa: BLE001 - a health check reports, it doesn't crash enforcement
        result = {"ok": False, "step": "run check", "detail": f"{exc.__class__.__name__}: {exc}"[:200], "rows": 0}
    result.setdefault("ms", int((time.monotonic() - started) * 1000))
    result["at"] = _now()
    return result


# ---------- live business health for the console ----------
_health_lock = threading.Lock()
_health: dict | None = None
_health_at = 0.0
HEALTH_MAX_AGE_S = 15


def health(refresh: bool = False) -> dict:
    global _health, _health_at
    with _health_lock:
        if refresh or _health is None or time.monotonic() - _health_at > HEALTH_MAX_AGE_S:
            _health = business_check()
            _health_at = time.monotonic()
        return _health


def note(result: dict) -> None:
    """Share a fresh check with the console's health indicator."""
    global _health, _health_at
    with _health_lock:
        _health, _health_at = result, time.monotonic()


# ---------- the guard ----------
def watch(check=business_check, sleep=time.sleep) -> dict:
    checks, failures = [], 0
    for i in range(GUARD_CHECKS):
        if i:
            sleep(INTERVAL_S)
        c = check()
        checks.append(c)
        failures += not c["ok"]
        passes = len(checks) - failures
        if failures >= FAIL_THRESHOLD or passes > GUARD_CHECKS - FAIL_THRESHOLD:
            break
    return {"healthy": failures < FAIL_THRESHOLD, "checks": checks, "failures": failures}


def after_enforce(rec_id: str, baseline: dict, rollback, check=business_check, sleep=time.sleep) -> dict:
    """Decide whether the enforcement stands. `rollback(reason)` undoes it."""
    if not baseline["ok"]:
        result = {
            "status": "skipped",
            "reason": f"The business transaction was already failing before this change "
            f"({baseline['step']}: {baseline['detail']}), so a failure afterwards can't be blamed on this policy. Nothing was rolled back.",
            "baseline": baseline,
            "checks": [],
        }
    else:
        watched = watch(check, sleep)
        checks = watched["checks"]
        if watched["healthy"]:
            passed = len(checks) - watched["failures"]
            result = {
                "status": "passed",
                "reason": f"Acme sign-in and the employee directory kept working after enforcement ({passed} of {len(checks)} checks passed).",
                "baseline": baseline,
                "checks": checks,
            }
        else:
            failed = next(c for c in reversed(checks) if not c["ok"])
            reason = f"After enforcement the Acme sign-in failed at '{failed['step']}': {failed['detail']}."
            t0 = time.monotonic()
            rollback(reason)
            rollback_ms = int((time.monotonic() - t0) * 1000)
            recovery = check()
            result = {
                "status": "rolled_back",
                "reason": reason + " The policy was rolled back automatically.",
                "baseline": baseline,
                "checks": checks,
                "rollback_ms": rollback_ms,
                "recovered": recovery["ok"],
                "recovery": recovery,
            }
    result.update(rec_id=rec_id, at=_now())
    if result["checks"]:
        note(result["checks"][-1] if result["status"] != "rolled_back" else result["recovery"])
    store.save_canary(rec_id, result)
    audit_log.record(
        f"canary_{result['status']}",
        actor=ACTOR,
        rec_id=rec_id,
        payload={
            "reason": result["reason"],
            "checks": [{"ok": c["ok"], "step": c["step"], "ms": c["ms"]} for c in result["checks"]],
            "baseline_ok": baseline["ok"],
            **({"rollback_ms": result["rollback_ms"], "recovered": result["recovered"]} if result["status"] == "rolled_back" else {}),
        },
    )
    return result


def last(rec_id: str) -> dict | None:
    return store.get_canary(rec_id)
