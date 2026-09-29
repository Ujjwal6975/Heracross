import networkx as nx

from app.connectivity import get_pod_name_for_app, probe_http, probe_tcp
from app.k8s_client import get_api_clients

# The set of workload pairs we know about in this lab and actively probe for
# reachability. This is a deliberate simplification documented in the plan:
# Heracross does not sniff live traffic in this MVP, it confirms reachability
# with a controlled connectivity probe (the same one used for before/after
# testing in Phase 9).
EDGES_TO_PROBE = [
    ("web", "api", "http", 8000),
    ("web", "db", "tcp", 5432),
    ("api", "db", "tcp", 5432),
]

SENSITIVE_APPS = {"db"}


def build_graph(namespace: str) -> nx.DiGraph:
    clients = get_api_clients()
    core = clients["core"]

    graph = nx.DiGraph()
    for app_name in {src for src, _, _, _ in EDGES_TO_PROBE} | {dst for _, dst, _, _ in EDGES_TO_PROBE}:
        graph.add_node(app_name, sensitive=app_name in SENSITIVE_APPS)

    for source_app, target_app, protocol, port in EDGES_TO_PROBE:
        pod_name = get_pod_name_for_app(core, namespace, source_app)
        if protocol == "http":
            result = probe_http(namespace, pod_name, f"http://{target_app}:{port}/health")
        else:
            result = probe_tcp(namespace, pod_name, target_app, port)

        graph.add_edge(
            source_app,
            target_app,
            protocol=protocol,
            port=port,
            reachable=result["reachable"],
            detail=result["detail"],
        )

    return graph


def graph_to_json(graph: nx.DiGraph) -> dict:
    return {
        "nodes": [
            {"name": name, **attrs} for name, attrs in graph.nodes(data=True)
        ],
        "edges": [
            {"source": u, "target": v, **attrs} for u, v, attrs in graph.edges(data=True)
        ],
    }
