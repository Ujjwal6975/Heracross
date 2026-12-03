from concurrent.futures import ThreadPoolExecutor

from kubernetes import client
from kubernetes.stream import stream

from app.models import DiscoverySnapshot, ServiceTarget, Workload

PROBE_CONTAINER = "probe"
PROBE_TIMEOUT_S = 2
# A blocked flow costs the full timeout, so the probe pass takes roughly
# ceil(pairs / parallel) * timeout. 25 covers the whole lab in one wave.
MAX_PARALLEL_PROBES = 25


class OutOfScopeError(RuntimeError):
    pass


def _exec_in_pod(namespace: str, pod_name: str, command: list[str], timeout: int, container: str = PROBE_CONTAINER) -> tuple[bool, str]:
    # kubernetes.stream.stream() temporarily monkey-patches its ApiClient's
    # .request method to route through a websocket handshake. Sharing the
    # cached CoreV1Api here lets that patch leak into other threads' plain
    # API calls, so every exec gets its own throwaway client.
    core_api = client.CoreV1Api()
    resp = stream(
        core_api.connect_get_namespaced_pod_exec,
        pod_name,
        namespace,
        container=container,
        command=command,
        stderr=True,
        stdin=False,
        stdout=True,
        tty=False,
        _preload_content=False,
    )
    # The exit-status frame can arrive a moment after the command finishes,
    # so give run_forever headroom beyond the command's own timeout.
    resp.run_forever(timeout=timeout + 10)
    still_open = resp.is_open()
    # returncode must be read before read_all(), which clears the channel
    # buffers (including the exit-status channel) as a side effect.
    returncode = None if still_open else resp.returncode
    output = resp.read_all().strip()
    resp.close()
    if still_open:
        return False, output or "exec did not complete in time"
    return returncode == 0, output


def probe_tcp(source: Workload, target: ServiceTarget, port: int) -> dict:
    """One controlled connectivity check: can `source` open a TCP connection
    to `target` on `port`? Nothing is sent beyond the TCP handshake."""
    ok, output = _exec_in_pod(
        source.namespace,
        source.pod_name,
        ["nc", "-z", "-w", str(PROBE_TIMEOUT_S), target.dns_name, str(port)],
        PROBE_TIMEOUT_S,
    )
    return {"reachable": ok, "detail": "open" if ok else (output or "timeout/refused")}


def _assert_in_scope(discovery: DiscoverySnapshot, *namespaces: str) -> None:
    lab = {z.namespace for z in discovery.zones}
    for ns in namespaces:
        if ns not in lab:
            raise OutOfScopeError(f"Namespace '{ns}' is not a labeled Heracross lab zone; refusing to probe it")


def probe_pairs(discovery: DiscoverySnapshot) -> list[tuple[Workload, ServiceTarget, int]]:
    """Every (source workload, target service, port) pair in the lab,
    excluding a workload probing its own service."""
    pairs = []
    for source in discovery.workloads:
        if not source.pod_name:
            continue
        for target in discovery.services:
            if target.workload_id == source.id:
                continue
            for port in target.ports:
                pairs.append((source, target, port))
    return pairs


def probe_matrix(discovery: DiscoverySnapshot, pairs=None) -> dict[tuple[str, str, int], dict]:
    pairs = probe_pairs(discovery) if pairs is None else pairs
    for source, target, _ in pairs:
        _assert_in_scope(discovery, source.namespace, target.namespace)

    def run(pair):
        source, target, port = pair
        return (source.id, target.workload_id, port), probe_tcp(source, target, port)

    with ThreadPoolExecutor(max_workers=MAX_PARALLEL_PROBES) as pool:
        return dict(pool.map(run, pairs))
