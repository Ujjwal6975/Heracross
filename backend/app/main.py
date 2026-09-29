from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app import store
from app.approval import approve, reject
from app.audit import build_audit_record
from app.discovery import build_snapshot
from app.enforcement import enforce
from app.graph import build_graph, graph_to_json
from app.models import DiscoverySnapshot, Recommendation, RiskFinding
from app.policy_gen import build_network_policy
from app.recommend import generate_recommendations
from app.risk import assess_risks
from app.testing import run_test

app = FastAPI(title="Heracross")

DEFAULT_NAMESPACE = "heracross-lab"
STATIC_DIR = Path(__file__).resolve().parent / "static"

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def dashboard():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/discovery", response_model=DiscoverySnapshot)
def discovery(namespace: str = DEFAULT_NAMESPACE):
    return build_snapshot(namespace)


@app.get("/graph")
def graph(namespace: str = DEFAULT_NAMESPACE):
    return graph_to_json(build_graph(namespace))


@app.get("/risks", response_model=list[RiskFinding])
def risks(namespace: str = DEFAULT_NAMESPACE):
    return assess_risks(namespace)


@app.get("/recommendations", response_model=list[Recommendation])
def recommendations(namespace: str = DEFAULT_NAMESPACE):
    return generate_recommendations(namespace)


@app.post("/recommendations/{rec_id}/approve", response_model=Recommendation)
def approve_recommendation(rec_id: str, approver: str = "admin"):
    return approve(rec_id, approver)


@app.post("/recommendations/{rec_id}/reject", response_model=Recommendation)
def reject_recommendation(rec_id: str, approver: str = "admin"):
    return reject(rec_id, approver)


@app.get("/recommendations/{rec_id}/policy-preview")
def policy_preview(rec_id: str, namespace: str = DEFAULT_NAMESPACE):
    row = store.get_recommendation(rec_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"No recommendation with id '{rec_id}'")
    recommendation = Recommendation(**store.parse_reasons(row))
    return build_network_policy(namespace, recommendation)


@app.post("/enforce/{rec_id}")
def enforce_recommendation(rec_id: str, namespace: str = DEFAULT_NAMESPACE, approver: str = "admin"):
    return enforce(rec_id, namespace, approver)


@app.post("/test/{rec_id}/before")
def test_before(rec_id: str, namespace: str = DEFAULT_NAMESPACE):
    return run_test(namespace, rec_id, "before")


@app.post("/test/{rec_id}/after")
def test_after(rec_id: str, namespace: str = DEFAULT_NAMESPACE):
    return run_test(namespace, rec_id, "after")


@app.get("/test/{rec_id}")
def test_results(rec_id: str):
    return store.get_test_results(rec_id)


@app.get("/audit/{rec_id}")
def audit(rec_id: str, namespace: str = DEFAULT_NAMESPACE):
    return build_audit_record(namespace, rec_id)
