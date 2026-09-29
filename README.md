# Heracross — Zero-Trust Hybrid Security Platform

B.Tech Major Project &mdash; UPES, Semester 7

**Team:** Ujjwal Rawat (500122210), Aman Rajpoot (500123398)
**Guide:** Dr. Sumitra

## What this is

Heracross is a closed-loop security workflow for Kubernetes. Given a cluster
with multiple workloads, it:

1. **Discovers** the live cluster state (pods, services, existing NetworkPolicies).
2. **Builds a communication graph** by actively probing reachability between workloads.
3. **Identifies risky paths** with a rule-based, explainable engine (not machine learning).
4. **Recommends a mitigation** (a `DENY` action with the reasoning attached).
5. Requires an **administrator to explicitly approve** the recommendation &mdash;
   Heracross never enforces anything on its own.
6. **Generates a real Kubernetes `NetworkPolicy`** from the approved recommendation.
7. **Enforces it** against the live cluster via the Kubernetes API.
8. Runs a **controlled before/after connectivity test** to prove the risky
   path is blocked while legitimate traffic still works.
9. Produces an **audit record** with a computed verdict: was the path
   actually contained, and was legitimate traffic preserved?

The worked example used throughout: a `Web` service that can unnecessarily
reach a `Database` directly, bypassing the intended `API` tier. Heracross
identifies `Web -> Database` as the risky path (while correctly leaving
`API -> Database` alone, since that access is legitimate), and demonstrates
containing it without breaking `Web -> API`.

## Current implementation status

| Area | Status |
|---|---|
| Kind cluster + Calico CNI (real NetworkPolicy enforcement) | **Implemented** |
| Web / API / Database lab workloads with an intentional risky path | **Implemented** |
| Live cluster discovery via the Kubernetes API | **Implemented** |
| Communication graph via live connectivity probes | **Implemented** |
| Rule-based explainable risk engine | **Implemented** |
| Recommendation + human-in-the-loop approval | **Implemented** |
| NetworkPolicy generation | **Implemented** |
| Enforcement via the Kubernetes API | **Implemented** |
| Controlled before/after connectivity testing | **Implemented** |
| Audit record with computed containment verdict | **Implemented** |
| Web dashboard (topology view, approve/enforce/test UI) | **Implemented** |
| AI-assisted recommendation explanations | Not built yet (planned) |
| Multi-cluster / true hybrid-cloud discovery | Not built yet (out of scope for MVP) |
| RBAC-aware risk analysis | Partial (RBAC is discovered, not yet factored into risk scoring) |

Everything above the line marked "Implemented" has been run and verified
against a real local Kubernetes cluster, not mocked.

## Architecture

```
+------------------+       kubectl-exec-style        +------------------+
|  FastAPI backend | <----- probes (curl/nc) -------> |  Kind cluster    |
|  (backend/app)   |                                  |  + Calico CNI    |
|                  | <----- Kubernetes API calls ----> |  (heracross-lab) |
|  SQLite store    |        (discovery, apply          |  Web / API / DB  |
|  (recommendations|         NetworkPolicy)            |  workloads       |
|   + test results)|                                  +------------------+
+------------------+
         ^
         | HTTP / fetch()
+------------------+
| Static dashboard |
| (backend/app/     |
|  static/*.html,js)|
+------------------+
```

The dashboard is served directly by the FastAPI backend (no separate
frontend server, no build step) at `http://127.0.0.1:8000/`.

## Why Kind + Calico (not the defaults)

Kind's default CNI (`kindnet`) and Minikube's default CNI both **silently
ignore NetworkPolicies** &mdash; a `DENY` policy would appear to apply
successfully but have zero actual effect on traffic. Calico is required for
real enforcement, which is why the cluster is created with the default CNI
disabled and Calico installed explicitly (`cluster/kind-config.yaml` +
`cluster/calico.yaml`).

## Prerequisites

- Windows 10/11 with WSL2 enabled
- Docker Desktop (WSL2 backend)
- `kubectl` and `kind` on PATH
- Python 3.12+

All free and open-source; no paid cloud services are used anywhere in this
project.

## Running it

```powershell
# 1. Bring up the cluster, Calico, and the Web/API/DB workloads
.\scripts\setup.ps1

# 2. Set up and run the backend
cd backend
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Then open **http://127.0.0.1:8000/** in a browser.

To tear the cluster down afterward: `.\scripts\teardown.ps1`

## Demo walkthrough

1. Open the dashboard. The **Communication Graph** panel shows live
   reachability between Web, API, and DB (probed in real time via the
   Kubernetes exec API).
2. The **Risk Findings** panel shows why `Web -> DB` is flagged (sensitive
   target, no existing policy, bypasses the API tier) while `API -> DB` is
   correctly not flagged.
3. In **Recommendation & Approval**, click **Approve** on the `DENY web ->
   db` recommendation.
4. Click **Preview policy** to see the actual generated `NetworkPolicy`
   YAML/JSON before anything is applied.
5. Click **Enforce** &mdash; this calls the real Kubernetes API and creates
   the `NetworkPolicy` in the cluster.
6. Click **Run BEFORE test** (ideally before step 5) and **Run AFTER
   test** (after step 5) to record the controlled connectivity check.
7. The **Verification & Audit** panel shows the computed verdict:
   `Risky path contained: YES`, `Legitimate traffic preserved: YES`.

## Project structure

```
heracross/
  cluster/            # Kind config, Calico manifest, workload manifests, Dockerfiles
  backend/
    app/
      main.py          # FastAPI routes
      discovery.py      # Phase 2: live cluster inventory
      graph.py            # Phase 3: communication graph via live probes
      risk.py               # Phase 4: rule-based risk findings
      recommend.py           # Phase 5: recommendations
      approval.py              # Phase 6: admin approve/reject
      policy_gen.py              # Phase 7: NetworkPolicy generation
      enforcement.py               # Phase 8: apply policy via Kubernetes API
      testing.py                    # Phase 9: before/after connectivity tests
      audit.py                       # Phase 10: audit record + verdict
      store.py                        # SQLite persistence
      static/                          # dashboard (HTML/CSS/vanilla JS)
    requirements.txt
  scripts/
    setup.ps1           # one-command environment bring-up
    teardown.ps1         # cluster teardown
```

## Language used when describing this project

This project demonstrates **potentially risky paths**, **potential lateral
movement**, and **potential blast radius**, verified through **controlled
testing** against a **simulated compromised workload**, with all mitigations
**administrator-approved** and backed by **measurable before-and-after
verification**. It does not claim to guarantee security, prevent all
attacks, or eliminate lateral movement entirely &mdash; it demonstrates one
complete, working, closed-loop instance of identify &rarr; analyze &rarr;
recommend &rarr; approve &rarr; enforce &rarr; test &rarr; verify.
