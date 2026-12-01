from app import attack


def _nmap_output(port: int, state: str) -> str:
    return (
        f"# Nmap 7.95 scan initiated\n"
        f"Host: 10.96.0.1 (svc)\tPorts: {port}/{state}/tcp//x///\tIgnored State: none\n"
        f"# Nmap done\n"
    )


def _install(monkeypatch, discovery, states):
    """states: {target_workload_id: nmap_state}. Mocks discovery and the exec
    layer so no cluster is needed."""
    monkeypatch.setattr(attack, "build_discovery", lambda: discovery)
    recorded = []
    monkeypatch.setattr(attack.audit_log, "record", lambda *a, **k: recorded.append((a, k)))

    def fake_exec(namespace, pod_name, command, timeout, container="probe"):
        assert container == "attacker"
        dns = command[-1]
        port = int(command[command.index("-p") + 1])
        target = next(t for t in discovery.services if t.dns_name == dns)
        return True, _nmap_output(port, states[target.workload_id])

    monkeypatch.setattr(attack, "_exec_in_pod", fake_exec)
    return recorded


def test_baseline_reaches_everything(monkeypatch, discovery):
    _install(monkeypatch, discovery, {
        "hx-app/api": "open", "hx-app/auth": "open", "hx-data/db": "open", "hx-data/cache": "open",
    })
    run = attack.run_recon()
    assert run.total == 4
    assert run.reached == 4
    assert run.sensitive_reached == ["hx-data/cache", "hx-data/db"]
    assert all(a.reached for a in run.attempts)


def test_enforced_db_is_deflected(monkeypatch, discovery):
    _install(monkeypatch, discovery, {
        "hx-app/api": "open", "hx-app/auth": "open", "hx-data/db": "filtered", "hx-data/cache": "open",
    })
    run = attack.run_recon()
    db = next(a for a in run.attempts if a.target == "hx-data/db")
    assert db.reached is False
    assert db.state == "filtered"
    assert "dropped" in db.detail
    assert run.reached == 3
    assert run.sensitive_reached == ["hx-data/cache"]


def test_most_sensitive_target_is_scanned_first(monkeypatch, discovery):
    _install(monkeypatch, discovery, {t.workload_id: "open" for t in discovery.services})
    run = attack.run_recon()
    assert run.attempts[0].target == "hx-data/db"  # high sensitivity leads


def test_recon_is_recorded_in_the_audit_chain(monkeypatch, discovery):
    recorded = _install(monkeypatch, discovery, {t.workload_id: "open" for t in discovery.services})
    attack.run_recon()
    actions = [a[0] for a, _ in recorded]
    assert "attack_recon" in actions


def test_stream_emits_start_attempts_and_summary(monkeypatch, discovery):
    _install(monkeypatch, discovery, {t.workload_id: "open" for t in discovery.services})
    events = [m["event"] for m in attack.run_recon_stream()]
    assert events[0] == "start"
    assert events[-1] == "summary"
    assert events.count("attempt") == 4


# ---------- Phase 2a: operator-selectable foothold ----------

import pytest
from fastapi import HTTPException


def _with_containers(discovery, sidecar_on=("hx-dmz/web",)):
    for w in discovery.workloads:
        w.containers = ["app", "probe"] + (["attacker"] if w.id in sidecar_on else [])
    return discovery


def _install_tracking(monkeypatch, discovery, states):
    """Like _install, but also records which namespace each exec ran in."""
    monkeypatch.setattr(attack, "build_discovery", lambda: discovery)
    monkeypatch.setattr(attack.audit_log, "record", lambda *a, **k: None)
    namespaces = []

    def fake_exec(namespace, pod_name, command, timeout, container="probe"):
        assert container == "attacker"
        namespaces.append((namespace, pod_name))
        target = next(t for t in discovery.services if t.dns_name == command[-1])
        return True, _nmap_output(int(command[command.index("-p") + 1]), states.get(target.workload_id, "open"))

    monkeypatch.setattr(attack, "_exec_in_pod", fake_exec)
    return namespaces


def test_default_foothold_is_still_web(monkeypatch, discovery):
    _install_tracking(monkeypatch, _with_containers(discovery), {})
    run = attack.run_recon()
    assert run.foothold == "hx-dmz/web"


def test_recon_runs_from_an_operator_chosen_foothold(monkeypatch, discovery):
    _with_containers(discovery, sidecar_on=("hx-dmz/web", "hx-app/api"))
    namespaces = _install_tracking(monkeypatch, discovery, {})
    run = attack.run_recon(foothold="hx-app/api")

    assert run.foothold == "hx-app/api"
    targets = {a.target for a in run.attempts}
    assert "hx-app/api" not in targets  # never scans its own service
    assert "hx-dmz/web" in targets  # web is now a target like any other
    # Scans execute from the chosen foothold's own pod and namespace.
    assert set(namespaces) == {("hx-app", "api-pod")}


def test_foothold_without_attacker_sidecar_is_refused_clearly(monkeypatch, discovery):
    _install_tracking(monkeypatch, _with_containers(discovery), {})
    with pytest.raises(HTTPException) as exc:
        attack.run_recon(foothold="hx-app/auth")
    assert exc.value.status_code == 409
    assert "attacker" in exc.value.detail and "hx-dmz/web" in exc.value.detail


def test_foothold_outside_the_lab_is_rejected(monkeypatch, discovery):
    _install_tracking(monkeypatch, _with_containers(discovery), {})
    with pytest.raises(HTTPException) as exc:
        attack.run_recon(foothold="kube-system/coredns")
    assert exc.value.status_code == 400


def test_list_footholds_marks_which_can_run_live_recon(discovery):
    footholds = {f.workload: f for f in attack.list_footholds(_with_containers(discovery))}
    assert footholds["hx-dmz/web"].live_recon is True
    assert footholds["hx-data/db"].live_recon is False
    assert "probe matrix" in footholds["hx-data/db"].reason
    assert attack.list_footholds(discovery)[0].workload == "hx-dmz/web"  # live ones first


def test_runs_are_persisted_per_foothold_and_always_marked_simulated(monkeypatch, discovery):
    _with_containers(discovery, sidecar_on=("hx-dmz/web", "hx-app/api"))
    _install_tracking(monkeypatch, discovery, {})
    attack.run_recon(foothold="hx-dmz/web")
    attack.run_recon(foothold="hx-app/api")
    attack.run_recon(foothold="hx-dmz/web")

    web_runs = attack.runs_for("hx-dmz/web")
    assert len(web_runs) == 2 and len(attack.runs_for("hx-app/api")) == 1
    assert attack.last_run("hx-app/api").foothold == "hx-app/api"
    assert all(r.simulated and "SIMULATED" in r.notice for r in web_runs)


def test_stream_announces_the_simulation_up_front(monkeypatch, discovery):
    _install_tracking(monkeypatch, _with_containers(discovery), {})
    start = next(iter(attack.run_recon_stream()))
    assert start["simulated"] is True and "SIMULATED COMPROMISE" in start["notice"]
