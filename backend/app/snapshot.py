import threading
import time
from datetime import datetime, timezone

from app.discovery import build_discovery
from app.intent import is_intended, load_intent
from app.models import INTERNET, DiscoverySnapshot, Flow, Snapshot
from app.probe import probe_matrix

MAX_AGE_S = 60

_lock = threading.Lock()
_cached: Snapshot | None = None
_cached_at = 0.0


def build_flows(discovery: DiscoverySnapshot, results: dict) -> list[Flow]:
    flows = [
        Flow(
            source=source,
            target=target,
            port=port,
            intended=is_intended(source, target, port),
            reachable=result["reachable"],
            detail=result["detail"],
        )
        for (source, target, port), result in sorted(results.items())
    ]
    # External sources can't be probed from inside the cluster; they still
    # belong in the picture (and in the policies) as declared intent.
    known = {w.id for w in discovery.workloads}
    for f in load_intent():
        if f.source == INTERNET and f.target in known:
            flows.append(
                Flow(
                    source=INTERNET,
                    target=f.target,
                    port=f.port,
                    intended=True,
                    reachable=None,
                    detail="external source, not probed from inside the cluster",
                )
            )
    return flows


def _build() -> Snapshot:
    started = time.monotonic()
    discovery = build_discovery()
    results = probe_matrix(discovery)
    return Snapshot(
        generated_at=datetime.now(timezone.utc).isoformat(),
        duration_ms=int((time.monotonic() - started) * 1000),
        discovery=discovery,
        flows=build_flows(discovery, results),
    )


def get_snapshot(refresh: bool = False) -> Snapshot:
    """Holding the lock while building means concurrent requests share one
    probe pass instead of each launching their own."""
    global _cached, _cached_at
    with _lock:
        stale = _cached is None or time.monotonic() - _cached_at > MAX_AGE_S
        if refresh or stale:
            _cached = _build()
            _cached_at = time.monotonic()
        return _cached


def invalidate() -> None:
    global _cached
    with _lock:
        _cached = None
