from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app import audit_log, store, testing, verdict
from app.approval import approve, reject
from app.attack_paths import blast_radius, blast_radius_all, reachability_graph, reachable_edges
from app.discovery import build_discovery
from app.enforcement import enforce, rollback
from app.models import (
    AuditEvent,
    BlastRadius,
    ChainStatus,
    DiscoverySnapshot,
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

app = FastAPI(title="Heracross")

STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

Approver = Query(..., min_length=1, description="Name of the administrator taking this decision")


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


@app.get("/recommendations", response_model=list[Recommendation])
def recommendations(refresh: bool = True):
    if refresh:
        return refresh_recommendations(get_snapshot())
    return list_recommendations()


@app.post("/recommendations/{rec_id}/approve", response_model=Recommendation)
def approve_recommendation(rec_id: str, approver: str = Approver):
    return approve(rec_id, approver)


@app.post("/recommendations/{rec_id}/reject", response_model=Recommendation)
def reject_recommendation(rec_id: str, approver: str = Approver):
    return reject(rec_id, approver)


@app.get("/recommendations/{rec_id}/whatif", response_model=WhatIf)
def whatif(rec_id: str):
    return what_if(_rec_or_404(rec_id), get_snapshot())


@app.post("/recommendations/{rec_id}/enforce")
def enforce_recommendation(rec_id: str, approver: str = Approver):
    return enforce(rec_id, approver)


@app.post("/recommendations/{rec_id}/rollback")
def rollback_recommendation(rec_id: str, approver: str = Approver):
    return rollback(rec_id, approver)


@app.post("/recommendations/{rec_id}/tests/{stage}", response_model=ProbeRun)
def rerun_test(rec_id: str, stage: str):
    _rec_or_404(rec_id)
    if stage not in ("before", "after"):
        raise HTTPException(status_code=400, detail="stage must be 'before' or 'after'")
    return testing.run_probe_run(rec_id, stage)


@app.get("/recommendations/{rec_id}/tests", response_model=dict[str, ProbeRun])
def get_tests(rec_id: str):
    _rec_or_404(rec_id)
    return testing.get_runs(rec_id)


@app.get("/recommendations/{rec_id}/verdict", response_model=Verdict)
def get_verdict(rec_id: str):
    _rec_or_404(rec_id)
    return verdict.compute(rec_id)


@app.get("/audit/events", response_model=list[AuditEvent])
def audit_events(rec_id: str | None = None):
    return audit_log.events(rec_id)


@app.get("/audit/verify", response_model=ChainStatus)
def audit_verify():
    return audit_log.verify()
