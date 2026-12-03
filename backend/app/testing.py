import hashlib
import json

from app import audit_log, store
from app.discovery import build_discovery
from app.models import ProbeResult, ProbeRun
from app.probe import probe_matrix


def run_probe_run(rec_id: str, stage: str, matrix: dict | None = None) -> ProbeRun:
    """Controlled test: the full lab connectivity matrix, probed fresh and
    stored under this recommendation as its 'before' or 'after' evidence.
    `matrix` lets a caller that has *just* probed everything reuse that pass
    instead of probing the whole lab a second time."""
    matrix = probe_matrix(build_discovery()) if matrix is None else matrix
    results = [
        ProbeResult(source=s, target=t, port=p, reachable=r["reachable"], detail=r["detail"])
        for (s, t, p), r in sorted(matrix.items())
    ]
    serialised = [r.model_dump() for r in results]
    recorded_at = store.save_probe_run(rec_id, stage, serialised)
    audit_log.record(
        f"probe_{stage}",
        rec_id=rec_id,
        payload={
            "total": len(results),
            "reachable": sum(r.reachable for r in results),
            "results_sha256": hashlib.sha256(json.dumps(serialised, sort_keys=True).encode()).hexdigest(),
        },
    )
    return ProbeRun(stage=stage, recorded_at=recorded_at, results=results)


def get_runs(rec_id: str) -> dict[str, ProbeRun]:
    return {stage: ProbeRun(**run) for stage, run in store.get_probe_runs(rec_id).items()}
