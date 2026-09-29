from functools import lru_cache

from kubernetes import client, config


@lru_cache
def get_api_clients() -> dict:
    """Load kubeconfig once and hand back the API clients we need.

    Uses whatever kube-context is currently active (kind sets this to
    kind-heracross automatically when the cluster is created), so no
    context name is hardcoded here.
    """
    config.load_kube_config()
    return {
        "core": client.CoreV1Api(),
        "apps": client.AppsV1Api(),
        "networking": client.NetworkingV1Api(),
        "rbac": client.RbacAuthorizationV1Api(),
    }
