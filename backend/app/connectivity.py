from kubernetes import client
from kubernetes.stream import stream


def get_pod_name_for_app(core_api, namespace: str, app_label: str) -> str:
    pods = core_api.list_namespaced_pod(namespace, label_selector=f"app={app_label}")
    if not pods.items:
        raise RuntimeError(f"No running pod found for app={app_label} in namespace {namespace}")
    return pods.items[0].metadata.name


def _exec_in_pod(namespace: str, pod_name: str, command: list[str], timeout: int) -> tuple[bool, str]:
    # kubernetes.stream.stream() temporarily monkey-patches its ApiClient's
    # .request method to route through a websocket handshake, then restores
    # it. The shared, cached CoreV1Api used elsewhere in this app is not
    # safe to pass in here: under concurrent requests (e.g. the dashboard
    # firing /discovery, /graph and /risks at once), that patch can leak
    # into another thread's plain list_namespaced_pod call on the same
    # client and blow up with a bogus websocket-handshake error. A fresh,
    # throwaway CoreV1Api per exec call keeps the patch fully isolated.
    core_api = client.CoreV1Api()
    resp = stream(
        core_api.connect_get_namespaced_pod_exec,
        pod_name,
        namespace,
        command=command,
        stderr=True,
        stdin=False,
        stdout=True,
        tty=False,
        _preload_content=False,
    )
    # The exit-status message can arrive on the error channel a moment after
    # the command itself finishes (websocket + kubelet proxy overhead), so we
    # give run_forever real headroom beyond the probe's own --max-time/-w cap.
    resp.run_forever(timeout=timeout + 15)
    still_open = resp.is_open()
    # returncode must be read before read_all(), which clears the internal
    # channel buffers (including the exit-status channel) as a side effect.
    returncode = None if still_open else resp.returncode
    output = resp.read_all()
    resp.close()
    success = returncode == 0
    detail = output.strip()
    if still_open:
        detail = detail or "exec did not complete in time"
    return success, detail


def probe_http(namespace: str, pod_name: str, url: str, timeout: int = 5) -> dict:
    """Exec into pod_name and curl url, reusing the curl already baked into our images."""
    command = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", str(timeout), url]
    success, output = _exec_in_pod(namespace, pod_name, command, timeout)
    reachable = success and output.startswith("2")
    return {"reachable": reachable, "detail": output or "timeout/refused"}


def probe_tcp(namespace: str, pod_name: str, host: str, port: int, timeout: int = 5) -> dict:
    """Exec into pod_name and use netcat to check if host:port accepts a connection."""
    command = ["nc", "-z", "-w", str(timeout), host, str(port)]
    success, output = _exec_in_pod(namespace, pod_name, command, timeout)
    return {"reachable": success, "detail": "open" if success else (output or "timeout/refused")}
