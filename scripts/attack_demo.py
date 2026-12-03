"""End-to-end check of the Phase 2/3 story against the live lab:
SIMULATED compromise -> recon -> containment -> comparison -> approval ->
enforcement -> recon again -> incident reconstruction.

Drives the real API exactly as an administrator would and asserts every
outcome, like e2e_demo.py:

    backend\\.venv\\Scripts\\python.exe scripts\\attack_demo.py [--user NAME] [--foothold hx-dmz/web] [--out FILE] [--keep]

It signs in as an admin (password from HX_PASSWORD or a prompt).

Nothing here is a real attack: the recon is a handful of read-only nmap TCP
checks from the lab-only `attacker` sidecar. Cluster load is the same as
e2e_demo.py (one enforcement with before/after probe runs) plus two recon
runs of four ports each. The incident report is saved to --out
(default: heracross-simulated-incident.html in the current directory).
Pass --keep to leave the db policy enforced at the end.
"""

import argparse
import sys
import time
from pathlib import Path

import requests

from hx_client import BASE, add_login_args, login

TARGET = "harden-hx-data-db"
DB = "hx-data/db"
HTTP: requests.Session | None = None


def step(msg):
    print(f"\n==> {msg}")


def check(cond, msg):
    print(f"   [{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        sys.exit(1)


def call(method, path, expect=200, raw=False, **params):
    resp = HTTP.request(method, f"{BASE}{path}", params=params, timeout=180)
    if resp.status_code != expect:
        print(f"   unexpected {resp.status_code} from {method} {path}: {resp.text[:300]}")
        sys.exit(1)
    return resp.text if raw else resp.json()


def main():
    global HTTP
    parser = argparse.ArgumentParser()
    add_login_args(parser)
    parser.add_argument("--foothold", default="hx-dmz/web")
    parser.add_argument("--out", default="heracross-simulated-incident.html")
    parser.add_argument("--keep", action="store_true", help="leave the db policy enforced at the end")
    args = parser.parse_args()
    HTTP = login(args.user)
    started = time.monotonic()
    print("SIMULATED COMPROMISE - controlled lab exercise; no workload is actually compromised.")

    step("Reset: roll back anything currently enforced")
    for rec in call("GET", "/recommendations"):
        if rec["status"] == "enforced":
            call("POST", f"/recommendations/{rec['id']}/rollback")
            print(f"   rolled back {rec['id']}")
    call("GET", "/snapshot", refresh="true")

    step("Pick the simulated foothold")
    footholds = {f["workload"]: f for f in call("GET", "/attack/footholds")}
    print("   live recon available from: " + ", ".join(w for w, f in footholds.items() if f["live_recon"]))
    check(footholds.get(args.foothold, {}).get("live_recon"), f"{args.foothold} carries the attacker sidecar")

    step(f"Simulated recon from {args.foothold}")
    run = call("POST", "/attack/run", foothold=args.foothold)
    check(run["simulated"], "run is flagged simulated")
    print(f"   reached {run['reached']}/{run['total']}; sensitive: {', '.join(run['sensitive_reached']) or 'none'}")
    check(DB in run["sensitive_reached"], "the foothold can reach the db before containment")

    step("Containment plan: which recommendation closes which path (what-if verified)")
    plan = call("GET", "/attack/containment", foothold=args.foothold)
    for p in plan["paths"]:
        print(f"   path ({p['kind']}): {' -> '.join(p['hops'])}")
    print(f"   recommended set: {', '.join(plan['recommended'])}")
    check(TARGET in plan["recommended"], f"{TARGET} is part of the containment")

    w = call("GET", f"/recommendations/{TARGET}/whatif", foothold=args.foothold)
    db_check = next(c for c in w["attack_path_checks"] if c["target"] == DB)
    print(f"   {db_check['explanation']}")
    check(w["safe"] and db_check["path_closed"], f"what-if: {TARGET} closes {args.foothold} -> {DB} without breaking intended flows")

    step("Compare candidates side by side (no winner is enforced)")
    cmp = call("GET", "/policies/compare", candidate=[TARGET, f"{TARGET},harden-hx-data-cache"], foothold=args.foothold)
    names = [c["name"] for c in cmp["candidates"]]
    print("   " + " | ".join(names))
    for row in cmp["rows"][:4] + cmp["rows"][6:8]:
        print(f"   {row['metric']:45} {row['values']}")

    step("Human-in-the-loop: approve and enforce")
    recs = {r["id"]: r for r in call("GET", "/recommendations")}
    if recs[TARGET]["status"] == "approved":
        call("POST", f"/recommendations/{TARGET}/reject")
    call("POST", f"/recommendations/{TARGET}/enforce", expect=409)
    check(True, "enforcement without approval is refused (409)")
    call("POST", f"/recommendations/{TARGET}/approve")
    v = call("POST", f"/recommendations/{TARGET}/enforce")["verdict"]
    check(v["contained"] is True and v["legitimate_traffic_preserved"] is True, "verdict: contained, legitimate traffic preserved")

    step(f"Simulated recon again from {args.foothold}")
    run = call("POST", "/attack/run", foothold=args.foothold)
    print(f"   reached {run['reached']}/{run['total']}; sensitive: {', '.join(run['sensitive_reached']) or 'none'}")
    check(DB not in run["sensitive_reached"], "the db is now deflected")

    step("Incident reconstruction")
    inc = call("GET", "/incidents", foothold=args.foothold)
    for s in inc["timeline"]:
        print(f"   {s['step']}. [{s['status']}] {s['title']}: {s['summary']}")
    stages = {s["key"]: s["status"] for s in inc["timeline"]}
    check(stages["reverification"] == "done", "re-verification confirms the targeted path is contained")
    html = call("GET", "/incidents/report", raw=True, foothold=args.foothold)
    Path(args.out).write_text(html, encoding="utf-8")
    print(f"   report saved to {Path(args.out).resolve()}")

    if args.keep:
        print("\n--keep given: leaving the db policy enforced.")
    else:
        step("Admin-approved rollback")
        call("POST", f"/recommendations/{TARGET}/rollback")

    print(f"\nAll checks passed in {time.monotonic() - started:.1f}s. (Simulated exercise; nothing was compromised.)")


if __name__ == "__main__":
    try:
        main()
    except requests.ConnectionError:
        print(f"Can't reach the backend at {BASE}. Start it first (scripts\\start.ps1).")
        sys.exit(2)
