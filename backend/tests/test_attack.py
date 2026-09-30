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
