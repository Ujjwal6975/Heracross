from fastapi import HTTPException

from app import store
from app.connectivity import get_pod_name_for_app, probe_http, probe_tcp
from app.k8s_client import get_api_clients

# The fixed set of edges in our lab topology that every before/after test
# checks, regardless of which one is currently under review -- this is what
# lets us show the blocked path AND confirm legitimate traffic survived, in
# one comparable snapshot.
PROBE_SPECS = {
    ("web", "api"): ("http", 8000),
    ("web", "db"): ("tcp", 5432),
    ("api", "db"): ("tcp", 5432),
}


def _probe_edge(core, namespace: str, source: str, target: str) -> dict:
    protocol, port = PROBE_SPECS[(source, target)]
    pod_name = get_pod_name_for_app(core, namespace, source)
    if protocol == "http":
        result = probe_http(namespace, pod_name, f"http://{target}:{port}/health")
    else:
        result = probe_tcp(namespace, pod_name, target, port)
    return {"source": source, "target": target, "protocol": protocol, "port": port, **result}


def run_test(namespace: str, rec_id: str, stage: str) -> dict:
    if stage not in ("before", "after"):
        raise HTTPException(status_code=400, detail="stage must be 'before' or 'after'")

    row = store.get_recommendation(rec_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"No recommendation with id '{rec_id}'")

    core = get_api_clients()["core"]
    results = {
        f"{source}->{target}": _probe_edge(core, namespace, source, target)
        for source, target in PROBE_SPECS
    }

    store.save_test_result(rec_id, stage, results)
    return results
