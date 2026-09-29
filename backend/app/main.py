from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.attack_paths import blast_radius, blast_radius_all, reachability_graph, reachable_edges
from app.discovery import build_discovery
from app.models import BlastRadius, DiscoverySnapshot, RiskFinding, Snapshot
from app.risk import assess
from app.snapshot import get_snapshot

app = FastAPI(title="Heracross")

STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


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
