from typing import Optional

from pydantic import BaseModel


class PodInfo(BaseModel):
    name: str
    labels: dict[str, str]
    pod_ip: Optional[str]
    node_name: Optional[str]
    phase: str


class ServicePortInfo(BaseModel):
    port: int
    target_port: str


class ServiceInfo(BaseModel):
    name: str
    cluster_ip: Optional[str]
    selector: dict[str, str]
    ports: list[ServicePortInfo]


class NetworkPolicyInfo(BaseModel):
    name: str
    pod_selector: dict[str, str]
    policy_types: list[str]


class RoleBindingInfo(BaseModel):
    name: str
    role_ref: str
    subjects: list[str]


class RiskFinding(BaseModel):
    source: str
    target: str
    score: int
    reasons: list[str]


class Recommendation(BaseModel):
    id: str
    namespace: str
    source: str
    target: str
    score: int
    reasons: list[str]
    action: str
    status: str
    created_at: str
    decided_at: Optional[str] = None
    decided_by: Optional[str] = None


class DiscoverySnapshot(BaseModel):
    namespace: str
    pods: list[PodInfo]
    services: list[ServiceInfo]
    network_policies: list[NetworkPolicyInfo]
    role_bindings: list[RoleBindingInfo]
