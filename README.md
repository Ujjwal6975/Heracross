# Heracross: Zero-Trust Hybrid Security Platform

B.Tech Major Project, UPES, Semester 7
**Team:** Ujjwal Rawat (500122210), Aman Rajpoot (500123398) · **Guide:** Dr. Sumitra

Heracross answers one question for a Kubernetes environment: *if a workload is compromised, what can an attacker reach from it, and can we safely take that reach away?* It runs a closed loop against a real cluster:

```
 discover ──► probe ──► compare with intent ──► score risk ──► attack paths / blast radius
                                                                       │
 verify ◄── re-probe ◄── enforce ◄── admin approves ◄── what-if ◄── recommend
   │
   └──► tamper-evident audit trail ──► continuous drift monitoring
```

The contribution is the integration: a finding goes all the way to an administrator-approved, enforced NetworkPolicy, with its effect **predicted before** it is applied and **measured after**. Zero trust, NetworkPolicies and attack graphs are all existing ideas.

## Headline results (live lab, reproducible with `scripts/e2e_demo.py`)

| | |
|---|---|
| Workload pairs probed | 25, in under 1 s (parallel, from inside each pod) |
| Pairs reachable in the default-allow baseline | 25 of 25 |
| Pairs actually needed (declared intent) | 7 (incl. internet → web) |
| Top finding | `web → db`, **critical (9)** |
| Enforce loop (baseline → apply → converge → re-probe → verdict) | ~6 s |
| Verdict after hardening `db` | contained ✓ · legitimate traffic preserved ✓ · **prediction agreement 100% (25/25 flows)** |
| Direct blast radius of a compromised `web`, db + cache hardened | 10 → 2 |
| All five recommendations enforced | reachable pairs **25 → 6** (exactly the declared in-cluster flows), **0** unintended, **0** findings left, 5/5 verdicts with 100% prediction agreement |
| Compromised `db`, `cache` or `auth` after full hardening | direct and transitive reach **0** |
| Fresh rebuild (`teardown.ps1` then `setup.ps1`) | ~2.75 min, then `e2e_demo.py` passes |
| AI explanation (qwen2.5:3b on the laptop's RTX 3050, via Ollama) | ~4–6 s, fully local |

## Implementation status

| Capability | Status |
|---|---|
| Kind cluster + Calico CNI (real NetworkPolicy enforcement) | Implemented |
| Zoned lab (dmz / app / data) with probe sidecars and declared intent | Implemented |
| Discovery of zones, workloads, services and full NetworkPolicy specs | Implemented |
| Parallel in-pod TCP probe matrix, restricted to labeled lab namespaces | Implemented |
| Intent vs observed comparison | Implemented |
| Rule-based, explainable risk scoring | Implemented |
| Attack paths and sensitivity-weighted blast radius (direct + transitive) | Implemented |
| NetworkPolicy what-if simulator | Implemented |
| Least-privilege policy generation (per target, from intent) | Implemented |
| Human-in-the-loop approve / reject / enforce / rollback, with named actor | Implemented |
| Automatic before/after testing and verdict with prediction agreement | Implemented |
| Hash-chained audit log with verification | Implemented |
| Per-recommendation HTML evidence report | Implemented |
| Continuous drift monitoring | Implemented |
| Advisory AI explanations (local Ollama) with grounding checks and fallback | Implemented |
| Adversary view: live in-cluster recon (nmap) streamed to the dashboard, deflected by enforcement | Implemented |
| Kali VM as attacker console (bridged/NAT), scanning the exposed entry point | Implemented (scripts + docs) |
| Dashboard | Implemented |
| Real multi-cloud / multi-cluster | **Not built.** Hybrid is represented by zone namespaces on one cluster |
| Observed production traffic (flow logs, eBPF) | **Not built.** Reachability comes from controlled probes |
| Egress policies, service identity / mTLS | **Not built** (future work) |

Everything marked Implemented has been run against a real local cluster, not mocked, and is covered by the unit tests and the end-to-end script.

## The lab

Hybrid infrastructure is **simulated** as zone namespaces on one Kind cluster, and this README says so rather than claiming multi-cloud:

| Zone (namespace) | Workloads | Notes |
|---|---|---|
| `hx-dmz` | `web` | internet-facing |
| `hx-app` | `api`, `auth`, `worker` | `worker` is a background job with no Service |
| `hx-data` | `db` (PostgreSQL), `cache` (Redis) | high / medium sensitivity |

`cluster/intent.yaml` declares the seven flows the application actually needs. Everything else that is reachable counts as unintended.

Every pod has a small `probe` sidecar. It shares the pod's network, so a TCP check from it is exactly a check from that workload, including from PostgreSQL and Redis. Controlled testing is TCP connect checks only, and the probe engine refuses to touch any namespace that isn't labeled `heracross.io/zone`.

**Why Calico:** the default CNIs of Kind and Minikube silently ignore NetworkPolicies. A DENY policy would appear to apply and have no effect at all.

## How the analysis works

### Risk scoring (a transparent rule table, not machine learning)

Only flows that are reachable **and** not in the declared intent are scored. Each rule adds fixed points:

| Rule | Points |
|---|---|
| Target holds high / medium sensitivity data | +3 / +2 |
| Source is internet-facing (likeliest first foothold) | +2 |
| Skips a zone (dmz → data) / crosses one zone boundary | +2 / +1 |
| Target has no ingress policy | +1 |
| Bypasses a legitimate intermediary that already reaches the target | +1 |

Bands: **critical ≥ 7**, high 5–6, medium 3–4, low < 3. Example: `web → db` = 3 + 2 + 2 + 1 + 1 = 9. `api → db` is declared intent, so it is never scored.

### Blast radius

Treat a workload as compromised:

- **Direct reach:** everything it can connect to in one hop.
- **Potential transitive reach:** everything it could reach if each hop were compromised in turn. This is an upper bound, not a prediction.

Each reachable workload is weighted by sensitivity (high 5, medium 3, low 1).

Hardening `db` and `cache` cuts a compromised `web`'s direct reach from 10 to 2. The path `web → api → db` still exists, because `api → db` is legitimately needed. Segmentation contains lateral movement; it doesn't remove every path. That remaining path is where defense in depth (service identity, mTLS) would come next.

### What-if simulator

Heracross evaluates Kubernetes NetworkPolicy ingress *and egress* semantics itself: pod isolation, podSelector and namespaceSelector as full label selectors (matchLabels **and** matchExpressions: In, NotIn, Exists, DoesNotExist), ipBlock with except, numeric ports, named container ports (resolved against the destination workload), port ranges via endPort, and egress rules (evaluated independently of ingress, exactly as Kubernetes does — a connection needs both legs to allow it). This lets it predict exactly which flows a proposed policy will block before it is applied. Enforcement is refused if the prediction shows any declared flow breaking, **or** if a policy touching the simulated flows uses something the simulator can't evaluate with confidence (currently: non-TCP port rules) — unsupported features are detected and reported, never silently ignored, and this check is scoped to the policies actually relevant to the recommendation being evaluated, not every policy in the cluster.

Heracross still only *generates* ingress policies (egress policy generation and enforcement is future work); the simulator's egress support exists so it can correctly predict the effect of any egress policy already present in the cluster, and so future egress-aware recommendations have something to evaluate them against.

### Enforcement and verification

`enforce` does five things:
1. Captures a fresh baseline, so "before" can never be stale.
2. Applies the policy through the Kubernetes API.
3. Waits for Calico to program the dataplane.
4. Re-probes all 25 flows.
5. Computes a verdict.

The verdict has three parts:
- **contained:** every flow meant to be blocked is now blocked.
- **legitimate traffic preserved:** every declared flow that worked before still works.
- **prediction agreement:** the share of flows where the simulator's prediction matched what was observed.

The internet → web flow can't be probed from inside a pod. With every policy enforced, it was checked separately: an HTTP request from the Kind node (outside the pod range) reached `web`, while `api → web` from inside the cluster was blocked. Calico may also permit node-to-local-pod traffic by default, so this shows the external path works; it doesn't isolate the ipBlock rule as the cause.

Rollback restores the previous policy, or removes Heracross's own. Enforce, rollback, approve, reject and drift acknowledgement all require a named administrator.

### Tamper-evident audit trail

Every event is stored with `hash = sha256(previous hash + canonical event)`. Events recorded:
- recommendation created, approved, rejected
- probe runs, including a hash of the probe results
- enforcement, including a hash of the exact policy
- verdicts
- rollbacks
- drift alerts and resolutions
- AI advice generated

`GET /audit/verify` recomputes the chain and names the first modified or missing event.

*Known limit:* truncating events from the end still leaves a valid, shorter chain. The evidence report prints the chain head at the time it was generated so this can be detected. Anchoring the head externally is future work.

### Drift monitoring

A background monitor (every 30 s by default; `HX_DRIFT_INTERVAL`) alerts when:
- an enforced policy is deleted or edited outside Heracross
- a flow that was blocked becomes reachable again
- a new high or critical unintended flow appears

It only reports. It never changes the cluster.

### AI advisor (advisory only)

A local model (`qwen2.5:3b` via Ollama; free, runs on the laptop GPU, no data leaves the machine) explains a recommendation and suggests a priority. Guardrails:
- The model only receives structured facts Heracross computed.
- Its output must match a schema.
- Any workload it names must exist, or the answer is discarded.
- If Ollama is unavailable, a deterministic template explanation is used, and the UI labels which one you're seeing.
- The advisor module imports no Kubernetes or enforcement code. A unit test enforces this, so AI cannot change the cluster.

### Adversary view — live lateral-movement recon

The dashboard's **Adversary view** shows the attacker's side of the story. An `attacker` sidecar in the `web` pod represents a compromised web server; on demand it runs `nmap` reconnaissance against the other services and streams each result to the dashboard live (target, port, REACHED / BLOCKED). This is the mirror of the defensive probe: same TCP-reachability idea, reachability-only, read-only, in the controlled lab — no exploitation, credentials or exfiltration.

The point is the **before/after**: at baseline the compromised `web` reaches `db` and `cache`; after the admin approves and enforces the `db` policy, the same recon shows `db` as BLOCKED ("packets dropped — segmented") while intended paths stay open. Deflection stays **human-in-the-loop** — the recon never changes anything; only an approved enforcement does. Every recon run is recorded in the audit chain (`attack_recon`).

**Choosing the foothold.** The simulated foothold is operator-selectable (dashboard dropdown, or `?foothold=` on `/attack/stream`, `/attack/run`, `/attack/last`; `/attack/footholds` lists the choices). Live recon needs the lab `attacker` sidecar, which only `web` carries in this lab; any other workload is refused with a clear 409, and its incident view is modelled from the controlled probe matrix instead. Every run is persisted and flagged `simulated: true`.

### From simulated attack to verified containment

`GET /attack/containment?foothold=hx-dmz/web` takes the foothold's latest recon (its observed direct reach) plus the probe matrix (every other hop), lists every **direct and transitive** lateral-movement path to a sensitive workload with each hop marked intended/unintended, and finds the recommendation(s) that cut them. It doesn't assume: each candidate is run through the what-if simulator **path by path**, and the smallest safe set that closes everything closable is checked again as a combination. `GET /recommendations/{id}/whatif?foothold=...` answers the narrower question "does THIS recommendation close THIS foothold's paths?".

Each path gets one of three plain results: **closed** (unreachable by any route), **legitimate-only** (the risky route is cut and what remains uses only declared flows, so the attacker would have to compromise an intermediate such as `api` as well; policy can't remove those without breaking the app), or **still-exposed** (an unintended flow still gives the attacker a shortcut). A recon run older than the last enforcement/rollback is treated as stale and not used.

### Incident reconstruction (simulated)

`GET /incidents/report?foothold=hx-dmz/web` (JSON at `/incidents`) is a printable, offline HTML report in the style of the evidence report that tells one **simulated** incident end to end: simulated compromise → live recon results → lateral-movement paths → containment recommendation (what-if verified) → administrator approval (from the audit trail) → enforcement (exact policy) → re-verification (the verdict's before/after matrix and blast-radius deltas, the attack paths re-checked on the *observed* after-probe, and the recon re-run showing the deflection). It is labelled SIMULATED in the title, a banner, every timeline stage and the footer. It runs no scans of its own.

### Policy comparison

`GET /policies/compare?candidate=harden-hx-data-db&candidate=harden-hx-data-db,harden-hx-data-cache&format=html` (or `POST /policies/compare` with recommendation ids and/or raw NetworkPolicy manifests) compares candidates side by side against the current cluster: sensitive pairs reachable (direct/transitive), attack paths still exposed vs contained, weighted blast radius, declared flows broken (the what-if gate), unintended connections remaining, and plain complexity counts (policies, rules, selector terms, ports). Each row marks the best candidate on that one metric; there is no overall score and nothing is enforced. An administrator still approves and enforces through the normal flow.

**What NetworkPolicy does and does not govern (important, stated honestly):** NetworkPolicy controls traffic *inside* the cluster. The deflected attack above is genuine in-cluster lateral movement, which is exactly what a segmentation policy contains. Traffic that enters through `kubectl port-forward` from an outside machine is proxied via the API server and **bypasses NetworkPolicy**, so it is not a valid way to show deflection.

### Attacking from a Kali VM

You can drive the demo from a real attacker machine (Kali in VirtualBox):

1. **Reach the host.** Give the Kali VM a **bridged** network adapter (it gets a LAN IP and reaches the Windows host by the host's IP), or use **NAT** (the host is reachable from the guest at `10.0.2.2`).
2. **Open the dashboard from Kali:** run `.\scripts\start.ps1 -BindAll` on Windows, then browse to `http://<windows-host-ip>:8000/` in Kali and drive the whole demo (launch recon, approve, enforce, watch `db` close). `-BindAll` exposes the approve/enforce controls to the network, so only do it on a trusted lab network.
3. **Scan the entry point from Kali:** run `.\scripts\expose.ps1` on Windows (publishes the `web` app on host port 8080), then from Kali `nmap -Pn -p 8080 <windows-host-ip>` shows the intended public door is open, while `db`/`cache` are not reachable from outside at all.

Honest scoping for the panel: the Kali VM demonstrates the *external attacker reaching only the intended entry point*. The **deflection** — a policy defeating an attack — is shown on the in-cluster lateral movement in the Adversary view, because that is the traffic NetworkPolicy actually governs. Reaching the app from Kali over port-forward is deliberately *not* presented as the deflection.

## Running it

Prerequisites (all free): Windows 10/11 with WSL2, Docker Desktop, `kubectl`, `kind`, Python 3.12. Optional: [Ollama](https://ollama.com/download) with `ollama pull qwen2.5:3b`.

**One command** (from `D:\Projects\heracross`):

```powershell
.\scripts\start.ps1
```

It starts Docker Desktop if needed, builds the lab on first run (about 3 min) or waits for it to be ready, sets up the Python environment the first time, starts the backend, and opens **http://127.0.0.1:8000/** in your browser. Keep that window open while you use Heracross; Ctrl+C stops it. API docs are at `/docs`.

If the dashboard can't get data, for example because Docker isn't running, it shows a banner saying so and retries every 10 s. It never just sits empty. Open it at `http://127.0.0.1:8000/`, not by double-clicking `index.html`, which can't reach the backend.

Other scripts: `.\scripts\setup.ps1` rebuilds the lab from scratch; `.\scripts\teardown.ps1` deletes it.

## Demo walkthrough (for the panel)

1. **The problem.** KPIs show 25 of 25 pairs reachable while only 7 are needed. The graph is full of red dashed unintended flows.
2. **Attack paths.** Click `web` (internet-facing) to simulate its compromise. It can reach `db` in one hop.
3. **Why.** Open the `hx-data/db` recommendation. Each finding lists its rule points. `web → db` is critical 9.
4. **Before touching anything.** The what-if shows exactly which flows will be blocked, "Safe to apply", and the projected blast-radius drop. Click **Explain** for the advisor's view.
5. **Human in the loop.** Set *Acting as*, click **Approve**, then **Enforce**.
6. **Measured result.** The verdict shows contained ✓, legitimate traffic preserved ✓, prediction agreement 100%. The graph and matrix update from live probes.
7. **Adversary view — the deflection, live.** In the Adversary view, pick the simulated foothold (`hx-dmz/web`) and click **Launch simulated recon**: `db` and `cache` stream in as REACHED. Approve + enforce the `db` policy, click launch again, and `db` flips to BLOCKED while the rest stay open — the attack is contained in real time. (Optional: drive this from the Kali VM per "Attacking from a Kali VM" above.)
8. **Evidence.** Open the evidence report. The audit trail shows every step with who did it, and **Verify chain** passes. Click **Incident reconstruction** in the Adversary view for the whole simulated story on one page, and **Compare candidates side by side** above the recommendations to weigh `db` alone against `db + cache`.
9. **Tamper and drift (optional).** Run `scripts\tamper_demo.py` to show an edited event being caught (it works on a copy of the log). Then delete the policy behind Heracross's back with `kubectl delete networkpolicy heracross-harden-db -n hx-data`: the drift banner appears within about 30 s. Recover with **Roll back → Approve → Enforce**.

Rehearse the whole loop with assertions:

```powershell
backend\.venv\Scripts\python.exe scripts\e2e_demo.py --actor your-name
backend\.venv\Scripts\python.exe scripts\attack_demo.py --actor your-name   # simulated compromise -> containment -> incident report
```

## Tests

```powershell
cd backend
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pytest -q
```

120 unit tests run without a cluster (each test uses its own throwaway SQLite file). They cover simulator semantics (including matchExpressions, named ports, endPort, egress and unsupported-feature refusal), risk rules and bands, blast radius, intent, policy generation, what-if, the hash chain with tampering and deletion, drift de-duplication, advisor fallback and grounding (including the structural "AI can't touch the cluster" check), the adversary recon classifier and foothold selection, attack-path containment checks, the incident timeline end to end, and the policy comparison.

## Project structure

```
cluster/
  kind-config.yaml, calico.yaml     cluster with default CNI disabled + Calico
  intent.yaml                       declared required flows
  manifests/                        zone namespaces and workloads
  images/app, images/probe          generic service image, probe sidecar
  images/attacker                   adversary foothold (nmap/ncat) sidecar
backend/app/
  discovery.py   probe.py   snapshot.py   intent.py
  risk.py   attack_paths.py   simulator.py   whatif.py
  policy_gen.py   recommend.py   approval.py   enforcement.py
  testing.py   verdict.py   audit_log.py   report.py   drift.py   advisor.py
  attack.py (adversary recon)   store.py (SQLite)   main.py (API)   static/ (dashboard)
  containment.py (attack -> containment)   incident.py + incident_report.py (simulated incident)
  policy_compare.py (side-by-side candidates)
backend/tests/                      unit tests
scripts/  start.ps1  setup.ps1  teardown.ps1  expose.ps1  e2e_demo.py  attack_demo.py  tamper_demo.py
```

## Wording

Heracross demonstrates **potentially risky paths**, **potential lateral movement** and **potential blast radius** in a **controlled lab**, with **administrator-approved** mitigations and **measurable before-and-after verification**. It does not guarantee security, prevent all attacks, or eliminate lateral movement.
