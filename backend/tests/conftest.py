import pytest

from app import store
from app.models import DiscoverySnapshot, ServiceTarget, Snapshot, Workload, ZoneInfo
from app.probe import probe_pairs
from app.snapshot import build_flows


@pytest.fixture(autouse=True)
def _isolated_store(tmp_path, monkeypatch):
    """Every test gets its own throwaway SQLite file, so nothing a test
    records (audit events, recon runs, recommendations) can reach the real
    backend/heracross.db."""
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setattr(store, "_schema_ready_for", None)


def _zone(ns, zone, order):
    return ZoneInfo(
        namespace=ns,
        zone=zone,
        order=order,
        labels={"heracross.io/zone": zone, "kubernetes.io/metadata.name": ns},
    )


def _workload(ns, name, zone, order, ip, sensitivity="low", exposed=False):
    labels = {"app": name}
    if sensitivity != "low":
        labels["heracross.io/sensitivity"] = sensitivity
    if exposed:
        labels["heracross.io/exposure"] = "internet"
    return Workload(
        id=f"{ns}/{name}",
        namespace=ns,
        name=name,
        zone=zone,
        zone_order=order,
        labels=labels,
        sensitivity=sensitivity,
        internet_exposed=exposed,
        pod_name=f"{name}-pod",
        pod_ip=ip,
        ready=True,
    )


def _service(ns, name, port):
    return ServiceTarget(workload_id=f"{ns}/{name}", namespace=ns, name=name, cluster_ip="10.96.0.1", ports=[port])


@pytest.fixture
def discovery() -> DiscoverySnapshot:
    """Mirrors the real lab: same namespaces, labels, services and ports."""
    return DiscoverySnapshot(
        zones=[_zone("hx-dmz", "dmz", 1), _zone("hx-app", "app", 2), _zone("hx-data", "data", 3)],
        workloads=[
            _workload("hx-dmz", "web", "dmz", 1, "192.168.121.13", exposed=True),
            _workload("hx-app", "api", "app", 2, "192.168.121.10"),
            _workload("hx-app", "auth", "app", 2, "192.168.121.11"),
            _workload("hx-app", "worker", "app", 2, "192.168.121.12"),
            _workload("hx-data", "db", "data", 3, "192.168.121.9", sensitivity="high"),
            _workload("hx-data", "cache", "data", 3, "192.168.121.8", sensitivity="medium"),
        ],
        services=[
            _service("hx-dmz", "web", 8000),
            _service("hx-app", "api", 8000),
            _service("hx-app", "auth", 8000),
            _service("hx-data", "db", 5432),
            _service("hx-data", "cache", 6379),
        ],
        network_policies=[],
    )


def make_snapshot(discovery, unreachable=()) -> Snapshot:
    """Default-allow lab: everything reachable except the given
    (source, target) pairs."""
    results = {
        (s.id, t.workload_id, p): {
            "reachable": (s.id, t.workload_id) not in unreachable,
            "detail": "",
        }
        for s, t, p in probe_pairs(discovery)
    }
    return Snapshot(generated_at="test", duration_ms=0, discovery=discovery, flows=build_flows(discovery, results))


@pytest.fixture
def snapshot(discovery) -> Snapshot:
    return make_snapshot(discovery)
