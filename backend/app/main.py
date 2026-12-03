import threading
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote, urlsplit

import json

import urllib3
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from kubernetes.config import ConfigException
from pydantic import BaseModel

from app import snapshot as snapshot_mod
from app import advisor, attack, attack_story, audit_log, auth, canary, lab, change_lock, containment, drift, guardrails, incident, incident_report, policy_compare, report, store, testing, verdict
from app.approval import approve, reject
from app.attack_paths import blast_radius, blast_radius_all, reachability_graph, reachable_edges
from app.discovery import build_discovery
from app.enforcement import approve_and_enforce, enforce, rollback
from app.models import (
    AttackRun,
    AuditEvent,
    BlastRadius,
    ChainStatus,
    CompareRequest,
    ContainmentPlan,
    DiscoverySnapshot,
    Foothold as FootholdInfo,
    IncidentReconstruction,
    PolicyComparison,
    ProbeRun,
    Recommendation,
    RiskFinding,
    Snapshot,
    Verdict,
    WhatIf,
)
from app.recommend import list_recommendations, refresh_recommendations
from app.risk import assess
from app.snapshot import get_snapshot
from app.whatif import what_if

@asynccontextmanager
async def lifespan(_app: FastAPI):
    generated = auth.ensure_bootstrap_admin()
    if generated:
        bar = "=" * 64
        print(
            f"\n{bar}\n  First run: created the Heracross admin account.\n"
            f"    username: admin\n    password: {generated}\n"
            f"  (also saved to {auth.FIRST_LOGIN_FILE})\n"
            f"  Change it: .venv\\Scripts\\python.exe -m app.users passwd admin\n{bar}\n",
            flush=True,
        )
    drift.start()
    threading.Thread(target=advisor.warm_up, name="heracross-advisor-warmup", daemon=True).start()
    yield
    drift.stop()


app = FastAPI(title="Heracross", lifespan=lifespan)

CLUSTER_DOWN = (
    "Can't reach the Kubernetes cluster. Make sure Docker Desktop is running, "
    "then start everything with scripts\\start.ps1."
)


@app.exception_handler(urllib3.exceptions.HTTPError)
@app.exception_handler(ConfigException)
async def cluster_unreachable(_request: Request, _exc: Exception):
    return JSONResponse(status_code=503, content={"detail": CLUSTER_DOWN})


@app.middleware("http")
async def revalidate_dashboard(request: Request, call_next):
    """Browsers otherwise cache app.js heuristically, and a stale script next
    to a newer index.html renders an empty page after an update."""
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache"
    return response


# Reachable without a session: the login page and what it needs, and the
# health check start.ps1 polls.
PUBLIC_PATHS = {
    "/login", "/auth/login", "/health", "/static/login.js", "/static/style.css", "/favicon.ico",
    "/static/fonts/manrope.woff2", "/static/fonts/sora.woff2", "/static/fonts/jetbrains-mono.woff2",
}


@app.middleware("http")
async def authenticate(request: Request, call_next):
    """Zero trust for the tool itself: no session, no access. The user is
    resolved from the session cookie only; nothing the client says about
    who it is (the old ?approver= name) is believed."""
    request.state.user = auth.user_for_token(request.cookies.get(auth.SESSION_COOKIE))

    # The cookie is SameSite=Strict already; refusing a foreign Origin on
    # state-changing requests is a second, independent CSRF check.
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin and urlsplit(origin).netloc != request.headers.get("host"):
            return JSONResponse(status_code=403, content={"detail": "Cross-origin request refused."})

    if request.state.user is None and request.url.path not in PUBLIC_PATHS:
        if request.method == "GET" and "text/html" in request.headers.get("accept", ""):
            target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
            return RedirectResponse(f"/login?next={quote(target, safe='')}", status_code=303)
        return JSONResponse(status_code=401, content={"detail": "Sign in first."})
    return await call_next(request)


STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# Who takes a decision is whoever is signed in, and only admins may.
AdminUser = Depends(auth.require_admin)
AnyUser = Depends(auth.current_user)


class LoginRequest(BaseModel):
    username: str
    password: str


def _safe_next(target: str | None) -> str:
    """Only same-site paths, so the login page can't be used as an open redirect."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    return target


@app.get("/login")
def login_page(request: Request, next: str | None = None):
    if request.state.user is not None:
        return RedirectResponse(_safe_next(next), status_code=303)
    return FileResponse(STATIC_DIR / "login.html")


@app.post("/auth/login")
def auth_login(body: LoginRequest, request: Request):
    user, token = auth.login(body.username, body.password, client=request.client.host if request.client else "")
    response = JSONResponse({"username": user.username, "role": user.role})
    # Not `secure`: the lab serves plain HTTP on localhost / a host-only
    # network. Behind TLS this should add secure=True.
    response.set_cookie(auth.SESSION_COOKIE, token, max_age=auth.SESSION_TTL_S, httponly=True, samesite="strict", path="/")
    return response


@app.post("/auth/logout")
def auth_logout(request: Request):
    auth.logout(request.cookies.get(auth.SESSION_COOKIE), request.state.user)
    response = JSONResponse({"status": "signed out"})
    response.delete_cookie(auth.SESSION_COOKIE, path="/")
    return response


@app.get("/auth/me")
def auth_me(user: auth.User = AnyUser):
    return {"username": user.username, "role": user.role, "change_in_progress": change_lock.busy()}


def _rec_or_404(rec_id: str) -> Recommendation:
    rec = store.get_recommendation(rec_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"No recommendation '{rec_id}'")
    return Recommendation(**rec)


@app.get("/")
def dashboard():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/discovery", response_model=DiscoverySnapshot)
def discovery():
    return build_discovery()


@app.get("/snapshot", response_model=Snapshot)
def snapshot(refresh: bool = False):
    return get_snapshot(refresh=refresh)


@app.get("/risks", response_model=list[RiskFinding])
def risks():
    return assess(get_snapshot())


@app.get("/attack-paths", response_model=list[BlastRadius])
def attack_paths(source: str | None = None):
    snap = get_snapshot()
    graph = reachability_graph(reachable_edges(snap.flows))
    if source:
        return [blast_radius(graph, snap.discovery, source)]
    return blast_radius_all(graph, snap.discovery)


@app.get("/guardrails", response_model=guardrails.GuardrailReport)
def guardrail_report():
    """Every declared guardrail, proven now, against declared intent, and
    as predicted once the remaining recommendations are enforced."""
    snap = get_snapshot()
    return guardrails.report(snap, refresh_recommendations(snap))


@app.get("/recommendations", response_model=list[Recommendation])
def recommendations(refresh: bool = True):
    if refresh:
        return refresh_recommendations(get_snapshot())
    return list_recommendations()


@app.post("/recommendations/{rec_id}/approve", response_model=Recommendation)
def approve_recommendation(rec_id: str, user: auth.User = AdminUser):
    return approve(rec_id, user.username)


@app.post("/recommendations/{rec_id}/reject", response_model=Recommendation)
def reject_recommendation(rec_id: str, user: auth.User = AdminUser):
    return reject(rec_id, user.username)


@app.post("/recommendations/{rec_id}/approve-and-enforce")
def approve_and_enforce_recommendation(rec_id: str, user: auth.User = AdminUser):
    return approve_and_enforce(rec_id, user.username)


@app.get("/recommendations/{rec_id}/whatif", response_model=WhatIf)
def whatif(rec_id: str, foothold: str | None = None, use_recon: bool = True):
    """With `foothold`, also reports whether THIS recommendation closes each
    of THAT simulated foothold's paths to sensitive workloads."""
    snap = get_snapshot()
    run = None
    if foothold:
        _foothold_or_404(snap, foothold)
        run = containment.current_recon(attack.last_run(foothold)) if use_recon else None
    return what_if(_rec_or_404(rec_id), snap, foothold, run)


@app.post("/recommendations/{rec_id}/enforce")
def enforce_recommendation(rec_id: str, user: auth.User = AdminUser):
    return enforce(rec_id, user.username)


@app.post("/recommendations/{rec_id}/rollback")
def rollback_recommendation(rec_id: str, user: auth.User = AdminUser):
    return rollback(rec_id, user.username)


@app.post("/recommendations/{rec_id}/tests/{stage}", response_model=ProbeRun)
def rerun_test(rec_id: str, stage: str, _user: auth.User = AdminUser):
    """Overwrites stored before/after evidence, so it's an admin action and
    can't run in the middle of an enforcement."""
    _rec_or_404(rec_id)
    if stage not in ("before", "after"):
        raise HTTPException(status_code=400, detail="stage must be 'before' or 'after'")
    with change_lock.exclusive(f"re-running the {stage} test for {rec_id}"):
        return testing.run_probe_run(rec_id, stage)


@app.get("/recommendations/{rec_id}/tests", response_model=dict[str, ProbeRun])
def get_tests(rec_id: str):
    _rec_or_404(rec_id)
    return testing.get_runs(rec_id)


@app.get("/recommendations/{rec_id}/canary")
def get_canary(rec_id: str):
    """The canary guard's last decision for this recommendation, or null."""
    _rec_or_404(rec_id)
    return canary.last(rec_id)


@app.get("/business/health")
def business_health(refresh: bool = False):
    """A real Acme sign-in + directory load from inside the portal pod
    (cached for a few seconds). Read-only: it signs in as the fictional
    demo employee and reads the directory, nothing else."""
    return canary.health(refresh=refresh)


@app.get("/lab/scenarios")
def lab_scenarios():
    return lab.status()


@app.post("/lab/scenarios/{name}")
def set_lab_scenario(name: str, on: bool, user: auth.User = AdminUser):
    """Switch a clearly-labelled lab fault on or off (audited). Changes the
    declared intent Heracross reasons with, never cluster/intent.yaml."""
    if name not in lab.SCENARIOS:
        raise HTTPException(status_code=404, detail=f"No lab scenario '{name}'")
    with change_lock.exclusive(f"switching lab scenario {name}"):
        result = lab.set_active(name, on, user.username)
        snapshot_mod.invalidate()
    return result


@app.get("/recommendations/{rec_id}/verdict", response_model=Verdict)
def get_verdict(rec_id: str):
    _rec_or_404(rec_id)
    return verdict.compute(rec_id)


@app.get("/recommendations/{rec_id}/report", response_class=HTMLResponse)
def evidence_report(rec_id: str, download: bool = False):
    html = report.render(_rec_or_404(rec_id))
    headers = {"Content-Disposition": f'attachment; filename="heracross-{rec_id}.html"'} if download else {}
    return HTMLResponse(html, headers=headers)


Foothold = Query(attack.FOOTHOLD, min_length=3, description="Workload id treated as the SIMULATED compromised foothold, e.g. hx-dmz/web")


@app.get("/attack/footholds", response_model=list[FootholdInfo])
def attack_footholds():
    """Workloads an operator can pick as the simulated foothold, and whether
    live recon can run from each (it needs the lab attacker sidecar)."""
    return attack.list_footholds(build_discovery())


@app.get("/attack/stream")
def attack_stream(foothold: str = Foothold):
    """Server-Sent Events: one message per recon attempt as it completes,
    then a summary. Lets the dashboard fill the attack timeline live."""

    def gen():
        try:
            for msg in attack.run_recon_stream(foothold=foothold):
                yield f"data: {json.dumps(msg)}\n\n"
        except (urllib3.exceptions.HTTPError, ConfigException):
            yield f"data: {json.dumps({'event': 'error', 'detail': CLUSTER_DOWN})}\n\n"
        except HTTPException as exc:
            yield f"data: {json.dumps({'event': 'error', 'detail': exc.detail})}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/attack/story/stream")
def attack_story_stream(foothold: str = Foothold):
    """Server-Sent Events: the simulated breach as a five-stage kill chain,
    with each read-only command and its result as it happens."""

    def gen():
        try:
            for msg in attack_story.run_story(foothold=foothold):
                yield f"data: {json.dumps(msg)}\n\n"
        except (urllib3.exceptions.HTTPError, ConfigException):
            yield f"data: {json.dumps({'event': 'error', 'detail': CLUSTER_DOWN})}\n\n"
        except HTTPException as exc:
            yield f"data: {json.dumps({'event': 'error', 'detail': exc.detail})}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/attack/story/last")
def attack_story_last(foothold: str = Foothold):
    return attack_story.last_story(foothold)


@app.post("/attack/run", response_model=AttackRun)
def attack_run(foothold: str = Foothold):
    """Non-streaming recon from the chosen foothold (same scans as the stream)."""
    return attack.run_recon(foothold=foothold)


@app.get("/attack/last", response_model=AttackRun | None)
def attack_last(foothold: str | None = None):
    return attack.last_run(foothold)


@app.get("/attack/runs", response_model=list[AttackRun])
def attack_runs(foothold: str = Foothold):
    return attack.runs_for(foothold)


def _foothold_or_404(snap, foothold: str) -> None:
    if snap.discovery.workload(foothold) is None:
        raise HTTPException(status_code=404, detail=f"No lab workload '{foothold}'")


@app.get("/attack/containment", response_model=ContainmentPlan)
def attack_containment(foothold: str = Foothold, use_recon: bool = True):
    """Which recommendation(s) would close this simulated foothold's paths to
    sensitive workloads, verified path by path with the what-if simulator.
    Read-only: approval and enforcement still go through the normal flow."""
    snap = get_snapshot()
    _foothold_or_404(snap, foothold)
    refresh_recommendations(snap)
    run = containment.current_recon(attack.last_run(foothold)) if use_recon else None
    return containment.plan(snap, foothold, run, {r["id"]: r for r in store.list_recommendations()})


@app.get("/incidents", response_model=IncidentReconstruction)
def incident_json(foothold: str = Foothold, rec_id: str | None = None):
    """The SIMULATED incident for a foothold as one timeline (JSON)."""
    snap = get_snapshot()
    refresh_recommendations(snap)
    return incident.build(foothold, snap, rec_id)


@app.get("/incidents/report", response_class=HTMLResponse)
def incident_html(foothold: str = Foothold, rec_id: str | None = None, download: bool = False):
    """Printable HTML incident reconstruction, styled like the evidence report."""
    snap = get_snapshot()
    refresh_recommendations(snap)
    html = incident_report.render(incident.build(foothold, snap, rec_id))
    name = "heracross-simulated-incident-" + foothold.replace("/", "-") + ".html"
    headers = {"Content-Disposition": f'attachment; filename="{name}"'} if download else {}
    return HTMLResponse(html, headers=headers)


@app.post("/policies/compare", response_model=PolicyComparison)
def policies_compare(request: CompareRequest):
    """Compare candidate policies side by side against the current cluster.
    Read-only: nothing is approved or enforced from here."""
    snap = get_snapshot()
    refresh_recommendations(snap)
    return policy_compare.run(request, snap)


@app.get("/policies/compare", response_model=None)
def policies_compare_query(
    candidate: list[str] = Query(..., description="Repeat per candidate; comma-join recommendation ids to apply them together"),
    foothold: list[str] = Query(default=[], description="Simulated footholds for attack-path exposure (default: internet-exposed workloads)"),
    format: str = "json",
):
    """Browser-friendly form: /policies/compare?candidate=harden-hx-data-db&candidate=harden-hx-data-db,harden-hx-data-cache&format=html"""
    snap = get_snapshot()
    refresh_recommendations(snap)
    result = policy_compare.run(CompareRequest(candidates=[policy_compare.spec_from_query(c) for c in candidate], footholds=foothold), snap)
    if format == "html":
        return HTMLResponse(policy_compare.render(result))
    return result


@app.get("/audit/events", response_model=list[AuditEvent])
def audit_events(rec_id: str | None = None):
    return audit_log.events(rec_id)


@app.get("/audit/verify", response_model=ChainStatus)
def audit_verify():
    return audit_log.verify()


@app.get("/advisor/status", response_model=advisor.AdvisorStatus)
def advisor_status():
    return advisor.status()


@app.post("/advisor/explain/{rec_id}", response_model=advisor.AdvisorResult)
def advisor_explain(rec_id: str):
    rec = _rec_or_404(rec_id)
    return advisor.explain(rec, what_if(rec, get_snapshot()))


@app.get("/drift", response_model=drift.DriftStatus)
def drift_status():
    return drift.status()


@app.post("/drift/check", response_model=drift.DriftStatus)
def drift_check():
    return drift.check_once()


@app.post("/drift/acknowledge", response_model=drift.DriftStatus)
def drift_acknowledge(user: auth.User = AdminUser):
    return drift.acknowledge(user.username)
