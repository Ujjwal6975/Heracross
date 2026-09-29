from functools import lru_cache

from kubernetes import client, config


@lru_cache
def get_api_clients() -> dict:
    """Load kubeconfig once and hand back the API clients we need. Uses the
    active kube-context (kind sets it to kind-heracross)."""
    config.load_kube_config()
    return {
        "core": client.CoreV1Api(),
        "apps": client.AppsV1Api(),
        "networking": client.NetworkingV1Api(),
    }
