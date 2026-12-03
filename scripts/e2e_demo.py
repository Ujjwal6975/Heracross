"""End-to-end check of the Heracross closed loop against the live lab.

Drives the real API exactly as an administrator would and asserts every
outcome, so it doubles as a pre-demo rehearsal:

    backend\\.venv\\Scripts\\python.exe scripts\\e2e_demo.py [--user NAME] [--keep]

It signs in as an admin (password from HX_PASSWORD or a prompt); every
decision is recorded under that account.

Steps: reset (roll back anything enforced) -> probe -> recommend -> what-if
-> refuse enforcement without approval -> approve -> enforce (baseline,
apply, re-test, verdict) -> verify audit chain -> roll back -> confirm the
flows are restored. Pass --keep to leave the db policy enforced at the end.
"""

import argparse
import sys
import time

import requests

from hx_client import BASE, add_login_args, login

TARGET = "harden-hx-data-db"
HTTP: requests.Session | None = None


def step(msg):
    print(f"\n==> {msg}")


def check(cond, msg):
    print(f"   [{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        sys.exit(1)


def call(method, path, expect=200, **params):
    resp = HTTP.request(method, f"{BASE}{path}", params=params, timeout=180)
    if resp.status_code != expect:
        print(f"   unexpected {resp.status_code} from {method} {path}: {resp.text[:300]}")
        sys.exit(1)
    return resp.json()


def flow(snapshot, source, target):
    return next(f for f in snapshot["flows"] if f["source"] == source and f["target"] == target)


def main():
    global HTTP
    parser = argparse.ArgumentParser()
    add_login_args(parser)
    parser.add_argument("--keep", action="store_true", help="leave the db policy enforced at the end")
    args = parser.parse_args()
    HTTP = login(args.user)
    started = time.monotonic()

    step("Reset: roll back anything currently enforced")
    for rec in call("GET", "/recommendations"):
        if rec["status"] == "enforced":
            call("POST", f"/recommendations/{rec['id']}/rollback")
            print(f"   rolled back {rec['id']}")

    step("Discover and probe the lab")
    snap = call("GET", "/snapshot", refresh="true")
    probed = [f for f in snap["flows"] if f["reachable"] is not None]
    risky = [f for f in probed if f["reachable"] and not f["intended"]]
    print(f"   {len(probed)} flows probed in {snap['duration_ms']} ms, {len(risky)} unintended and reachable")
    check(flow(snap, "hx-dmz/web", "hx-data/db")["reachable"], "web -> db is reachable in the default-allow baseline")

    step("Risk findings and recommendation")
    risks = call("GET", "/risks")
    top = risks[0]
    check((top["source"], top["target"], top["severity"]) == ("hx-dmz/web", "hx-data/db", "critical"), f"top finding is web -> db, critical ({top['score']})")
    recs = {r["id"]: r for r in call("GET", "/recommendations")}
    check(TARGET in recs, f"recommendation {TARGET} exists: {recs.get(TARGET, {}).get('action')}")

    step("What-if simulation before touching the cluster")
    w = call("GET", f"/recommendations/{TARGET}/whatif")
    check(w["safe"], "simulator predicts no declared flow breaks")
    blocked = sorted(f"{p['source']}->{p['target']}" for p in w["newly_blocked"])
    check("hx-dmz/web->hx-data/db" in blocked, f"simulator predicts these become blocked: {', '.join(blocked)}")

    step("Human-in-the-loop gate")
    if recs[TARGET]["status"] == "approved":
        call("POST", f"/recommendations/{TARGET}/reject")
    call("POST", f"/recommendations/{TARGET}/enforce", expect=409)
    check(True, "enforcement without approval is refused (409)")
    call("POST", f"/recommendations/{TARGET}/approve")

    step("Enforce: baseline -> apply NetworkPolicy -> re-probe -> verdict")
    t0 = time.monotonic()
    v = call("POST", f"/recommendations/{TARGET}/enforce")["verdict"]
    print(f"   enforcement loop took {time.monotonic() - t0:.1f}s")
    check(v["contained"] is True, "risky flows contained")
    check(v["legitimate_traffic_preserved"] is True, "legitimate traffic preserved")
    check(v["prediction_agreement"] == 1.0, f"simulator prediction matched reality on all {v['checked_flows']} flows")

    step("Tamper-evident audit chain")
    chain = call("GET", "/audit/verify")
    check(chain["valid"], f"chain verifies ({chain['events']} events, head {chain['head'][:16]}...)")

    if args.keep:
        print("\n--keep given: leaving the db policy enforced.")
    else:
        step("Admin-approved rollback")
        call("POST", f"/recommendations/{TARGET}/rollback")
        time.sleep(2)
        snap = call("GET", "/snapshot", refresh="true")
        check(flow(snap, "hx-dmz/web", "hx-data/db")["reachable"], "web -> db reachable again after rollback")

    print(f"\nAll checks passed in {time.monotonic() - started:.1f}s.")


if __name__ == "__main__":
    try:
        main()
    except requests.ConnectionError:
        print(f"Can't reach the backend at {BASE}. Start it first (see README).")
        sys.exit(2)
