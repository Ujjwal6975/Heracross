from fastapi import HTTPException
from kubernetes.client.rest import ApiException

from app import store
from app.k8s_client import get_api_clients
from app.models import Recommendation
from app.policy_gen import build_network_policy


def enforce(rec_id: str, namespace: str, approver: str) -> dict:
    row = store.get_recommendation(rec_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"No recommendation with id '{rec_id}'")
    if row["status"] != "approved":
        raise HTTPException(
            status_code=409,
            detail=(
                f"Recommendation '{rec_id}' is '{row['status']}', not 'approved'. "
                "An administrator must approve it before Heracross will enforce it."
            ),
        )

    recommendation = Recommendation(**store.parse_reasons(row))
    policy = build_network_policy(namespace, recommendation)
    name = policy["metadata"]["name"]

    networking = get_api_clients()["networking"]
    try:
        networking.create_namespaced_network_policy(namespace, policy)
    except ApiException as exc:
        if exc.status == 409:
            existing = networking.read_namespaced_network_policy(name, namespace)
            policy["metadata"]["resourceVersion"] = existing.metadata.resource_version
            networking.replace_namespaced_network_policy(name, namespace, policy)
        else:
            raise

    store.set_status(rec_id, "enforced", approver)
    return policy
