# Heracross: Zero-Trust Hybrid Security Platform

B.Tech Major Project, UPES, Semester 7
**Team:** Ujjwal Rawat (500122210), Aman Rajpoot (500123398) · **Guide:** Dr. Sumitra

Heracross answers one question for a Kubernetes environment: *if a workload is compromised, what can an attacker reach from it, and can we safely take that reach away?* It runs a closed loop against a real cluster:

```
 discover ──► probe ──► compare with intent ──► score risk ──► attack paths / blast radius
                                                                       │
 verify ◄── re-probe ◄── enforce ◄── admin approves ◄── what-if + guardrail proof ◄── recommend
   │
   └──► tamper-evident audit trail ──► continuous drift monitoring
```

The contribution is the integration: a finding goes all the way to an administrator-approved, enforced NetworkPolicy, with its effect **predicted before** it is applied and **measured after**, and every change checked against declared **security guardrails** (reachability invariants such as "the internet edge never reaches the data zone directly") that Heracross proves over the live reachability graph. Zero trust, NetworkPolicies and attack graphs are all existing ideas.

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
| **Security guardrails:** declared reachability invariants (deny / no-path / only-via), proven now, against intent and after every proposed change; enforcement refused if a holding guardrail would break | Implemented |
| Least-privilege policy generation (per target, from intent) | Implemented |
| Human-in-the-loop approve / reject / enforce / rollback, attributed to the signed-in admin | Implemented |
| Operator sign-in: hashed passwords, sessions, admin / analyst roles, lockout, CSRF check | Implemented |
| One cluster change at a time (server-side lock; no double enforcement) | Implemented |
| Realistic workload: fictional "Acme Corp" portal whose real traffic is exactly the declared flows | Implemented |
| Attack story: simulated breach as a five-stage kill chain, showing where enforcement breaks it | Implemented |
| **Canary enforcement:** real business transaction before/after every enforcement, automatic rollback if the change broke it | Implemented |
| Lab scenarios (audited, overlay only): incomplete dependency map | Implemented |
| Enterprise console: Monitor / Protect / Validate / Govern navigation, enforcement modes (Visibility only → Staged → Enforced) | Implemented |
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

**The workload is a real (fictional) company app, "Acme Corp".** One image runs four roles, and their genuine traffic is exactly the declared intent, so "legitimate traffic preserved" is something you can see, not just a probe result:

| Workload | Does | Talks to (declared) |
|---|---|---|
| `web` | employee portal: sign-in, home page, staff directory | `auth` (check session), `api` (login, data) |
| `api` | business API: password check, directory, stats | `auth`, `db` (PostgreSQL), `cache` (Redis, 30 s directory cache) |
| `auth` | issues and validates signed session tokens | nothing |
| `worker` | payroll job every 20 s | `db` |

The database holds 24 fictional employees, including salaries and placeholder national IDs, which is why it is high sensitivity: the portal never shows those columns. Credentials are Kubernetes Secrets given only to `api` and `worker`; `web` has none. With every Heracross policy enforced, the portal still signs in and shows the directory (demo account `riya.kapoor` / `Acme@2026`).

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

### Canary enforcement — prove the business still works, or undo the change

The verdict proves the *network* behaves as predicted. It can't prove the *business* still works: if the declared intent is missing a dependency (analysts name poor knowledge of application dependencies as a top reason segmentation projects fail), the what-if trusts the intent and calls a breaking policy "safe". Segmentation products answer this with monitor-only or test modes before enforcement; Heracross also guards the live enforcement itself:

1. **Before** applying the policy it runs the business transaction once: a real Acme employee session (open the portal → sign in → verify the session → load the directory), driven from inside the portal pod so every hop goes through the enforced policies.
2. **After** enforcement and the verdict it runs the transaction up to 3 times. Two failures roll the policy back automatically (one blip doesn't); two passes end the watch early.
3. After a rollback it checks once more and records whether the business recovered.
4. If the business was **already failing before** the change, the guard reports *skipped* and changes nothing: a failure can't be blamed on this policy.

Everything is in the audit chain (`canary_passed` / `canary_rolled_back` / `canary_skipped`, and the rollback itself under the actor `canary-guard`, with the reason). The workbench shows each check (before, after #1, #2, after undo) with timings; the Policy board marks the recommendation "auto-rolled back by the canary guard"; the top bar and Dashboard show live **Business health**.

**Demo it with a lab scenario.** *Policy board → Lab scenarios → Incomplete dependency map* hides `web → auth:8000` from the intent Heracross reasons with (an audited overlay; `intent.yaml` is untouched). Roll back `hx-app/auth`, then **Approve & enforce** it: the what-if says *Safe to apply*, the policy blocks the portal's session check, the canary sees sign-in bounce back to the login page and rolls the policy back in about a second and a half. Turn the scenario off and enforce again: the canary passes.

### Attack story — the breach as a kill chain

The **Attack story** panel tells the same simulated breach in five stages named after MITRE ATT&CK tactics, so a non-specialist can follow it:

| Stage | What happens |
|---|---|
| 1. Reconnaissance | Find the internet-facing entry point (from discovery: the Acme portal). |
| 2. Initial access | **Assumed, not performed.** Zero trust assumes the edge can be breached. |
| 3. Internal discovery | Real `nmap -Pn -p <port>` reachability checks from the foothold, typed out live. |
| 4. Lateral movement | Can the foothold reach `db` / `cache` directly? |
| 5. Impact | What that would expose (modelled; Heracross never reads application data). |

Before enforcement, stages 4 and 5 go red: *"Breach: the attacker reaches sensitive data."* After **Approve & enforce** on `db` and `cache`, the same commands come back `filtered`, the chain breaks at stage 4, and the verdict names the policy that broke it (`heracross-harden-db`), compares with the previous run (*breach → contained*) and confirms all in-cluster declared flows still work. Runs are recorded in the audit chain (`attack_story`) and stored like recon runs, so the incident reconstruction includes them. `GET /attack/story/stream?foothold=hx-dmz/web` is the SSE feed.

### From simulated attack to verified containment

`GET /attack/containment?foothold=hx-dmz/web` takes the foothold's latest recon (its observed direct reach) plus the probe matrix (every other hop), lists every **direct and transitive** lateral-movement path to a sensitive workload with each hop marked intended/unintended, and finds the recommendation(s) that cut them. It doesn't assume: each candidate is run through the what-if simulator **path by path**, and the smallest safe set that closes everything closable is checked again as a combination. `GET /recommendations/{id}/whatif?foothold=...` answers the narrower question "does THIS recommendation close THIS foothold's paths?".

Each path gets one of three plain results: **closed** (unreachable by any route), **legitimate-only** (the risky route is cut and what remains uses only declared flows, so the attacker would have to compromise an intermediate such as `api` as well; policy can't remove those without breaking the app), or **still-exposed** (an unintended flow still gives the attacker a shortcut). A recon run older than the last enforcement/rollback is treated as stale and not used.

### Incident reconstruction (simulated)

`GET /incidents/report?foothold=hx-dmz/web` (JSON at `/incidents`) is a printable, offline HTML report in the style of the evidence report that tells one **simulated** incident end to end: simulated compromise → live recon results → lateral-movement paths → containment recommendation (what-if verified) → administrator approval (from the audit trail) → enforcement (exact policy) → re-verification (the verdict's before/after matrix and blast-radius deltas, the attack paths re-checked on the *observed* after-probe, and the recon re-run showing the deflection). It is labelled SIMULATED in the title, a banner, every timeline stage and the footer. It runs no scans of its own.

### Policy comparison

`GET /policies/compare?candidate=harden-hx-data-db&candidate=harden-hx-data-db,harden-hx-data-cache&format=html` (or `POST /policies/compare` with recommendation ids and/or raw NetworkPolicy manifests) compares candidates side by side against the current cluster: sensitive pairs reachable (direct/transitive), attack paths still exposed vs contained, weighted blast radius, declared flows broken (the what-if gate), unintended connections remaining, and plain complexity counts (policies, rules, selector terms, ports). Each row marks the best candidate on that one metric; there is no overall score and nothing is enforced. An administrator still approves and enforces through the normal flow.

### Security guardrails (proven reachability invariants)

Recommendations say what to change; guardrails say what must stay true whatever changes. They are declared in [`cluster/guardrails.yaml`](cluster/guardrails.yaml) in plain terms, selecting workloads by zone, id, sensitivity or internet exposure:

| Kind | Meaning | Shipped example |
|---|---|---|
| `deny` | no direct connection from any `from` workload to any `to` workload | the internet edge never talks to the data zone directly; data stores never open connections |
| `no-path` | no route at all, over any number of hops | a compromised batch worker can never reach the internet edge |
| `only-via` | every route from `from` to `to` passes through a `via` workload | crown-jewel data is reachable from the edge only through `api` |

Each rule is evaluated as a graph property over three reachability graphs (`backend/app/guardrails.py`):

- **Now:** the graph the probe matrix actually observed. A violation comes with its evidence: the exact offending route, e.g. `web → auth → db` for an only-via bypass.
- **Against intent:** the declared flows alone. If a rule fails here, no policy can satisfy it without breaking the application, so the rule (or the intent) is wrong, and Heracross says so before anything is enforced.
- **Predicted:** the simulator's graph after one recommendation, after the whole plan, or after a rollback.

The what-if reports which guardrails a recommendation fixes or breaks, and **enforcement is refused** if the simulator predicts that a guardrail which holds today would stop holding (for example a policy that replaces a stricter one). A rollback is never blocked, since it is the safety valve, but the audit event records which guardrails it reopens. `GET /guardrails` returns the full report, including which single recommendation closes each violation. On the dashboard, the Guardrails card on the Overview shows each rule *now* and *after plan*. In the default-allow lab it reads 0 of 4 now and 4 of 4 predicted with every recommended policy enforced. This is network verification (checking reachability invariants before a change ships) applied to east-west Kubernetes traffic.

**What NetworkPolicy does and does not govern (important, stated honestly):** NetworkPolicy controls traffic *inside* the cluster. The deflected attack above is genuine in-cluster lateral movement, which is exactly what a segmentation policy contains. Traffic that enters through `kubectl port-forward` from an outside machine is proxied via the API server and **bypasses NetworkPolicy**, so it is not a valid way to show deflection.

### The outside view from a Kali VM

A Kali VM in VirtualBox plays the attacker on the internet:

1. **Network.** In VirtualBox, set the VM's adapter to **Host-only Adapter** (create one under *File → Tools → Network Manager* if none exists). The PC and the VM then share a private network (usually `192.168.56.x`) that nothing else can reach.
2. **Publish the portal.** On Windows run `.\scripts\expose.ps1`. It publishes the Acme portal on port 8080 of localhost and the host-only adapter only (never the Wi-Fi/LAN) and prints the address to use.
3. **From Kali:** browse `http://192.168.56.1:8080` (the Acme portal, sign in as `riya.kapoor`) and scan `nmap -Pn -p 1-10000 192.168.56.1`: the company's only published door is the portal; `db` and `cache` are not reachable from outside at all.
4. **Optionally drive the dashboard from Kali** with `.\scripts\start.ps1 -BindAll`. Sign-in is required, so the approve/enforce controls aren't open to anyone who can reach the port.

Honest scoping for the panel: Kali shows the *external* attacker's view, one front door. What happens after a foothold is the in-cluster lateral movement in the **Attack story** and Adversary view, because that is the traffic NetworkPolicy governs. Traffic entering through `kubectl port-forward` bypasses NetworkPolicy, so it is never presented as the deflection.

## Running it

Prerequisites (all free): Windows 10/11 with WSL2, Docker Desktop, `kubectl`, `kind`, Python 3.12. Optional: [Ollama](https://ollama.com/download) with `ollama pull qwen2.5:3b`.

**One command** (from `D:\Projects\heracross`):

```powershell
.\scripts\start.ps1
```

It starts Docker Desktop if needed, builds the lab on first run (about 3 min) or waits for it to be ready, sets up the Python environment the first time, starts the backend, and opens **http://127.0.0.1:8000/** in your browser.

**Signing in.** On the very first start the backend creates an `admin` account with a random password, prints it in the backend window and saves it to `backend\FIRST_LOGIN.txt` (git-ignored). Change it and manage accounts from the `backend` folder:

```powershell
.venv\Scripts\python.exe -m app.users passwd admin            # also deletes FIRST_LOGIN.txt
.venv\Scripts\python.exe -m app.users add aman --role analyst  # read-only account
.venv\Scripts\python.exe -m app.users list
.venv\Scripts\python.exe -m app.users rename admin ops@example.com  # usernames may be email addresses; keeps password and role
```

**admin** can approve, reject, enforce, roll back and acknowledge drift; **analyst** sees everything and can run the simulations but can't change the cluster. Every decision in the audit trail is attributed to the signed-in account; the server ignores any name the client claims. Passwords are salted PBKDF2, sessions are HttpOnly SameSite=Strict cookies stored only as hashes, an account locks for a minute after 5 failed attempts, and state-changing requests from another origin are refused. Keep that window open while you use Heracross; Ctrl+C stops it. API docs are at `/docs`.

If the dashboard can't get data, for example because Docker isn't running, it shows a banner saying so and retries every 10 s. It never just sits empty. Open it at `http://127.0.0.1:8000/`, not by double-clicking `index.html`, which can't reach the backend.

Other scripts: `.\scripts\setup.ps1` rebuilds the lab from scratch; `.\scripts\teardown.ps1` deletes it.

## Demo walkthrough (for the panel)

The short version, with what to say at each beat, is in [PITCH.md](PITCH.md). Lead with the attacker moving through the network, not with the database.

0. **The outside view.** From Kali: `nmap` shows one published door (8080, the portal); `db` and `cache` are invisible from outside.
1. **The problem.** The Overview shows every connection open while only a few are needed (*Open connections* vs *Allowed by intent*). The **Guardrails** card shows the security rules the company wants, all *Violated* now, each with the exact route that breaks it, and all predicted to *Hold* once the recommended policies are enforced.
2. **Attack paths.** In **Live connections**, click `web` (internet-facing) to simulate its compromise. It can reach `db` in one hop.
3. **Why.** Open the `db` policy on the Policy board. Each finding lists its rule points. `web → db` is critical 9.
4. **Before touching anything.** The what-if shows exactly which flows will be blocked, "Safe to apply", the projected blast-radius drop, and which guardrails this policy fixes (`db` alone fixes "crown-jewel data only through the api"). Click **Explain** for the advisor's view.
5. **Human in the loop.** Signed in as an admin, click **Approve &amp; enforce** (or **Approve only**, then **Enforce**). Both steps are recorded under your account; the buttons lock with a timer until the loop finishes.
6. **Measured result.** The verdict shows contained ✓, legitimate traffic preserved ✓, prediction agreement 100%. The graph and matrix update from live probes.
7. **Attack story.** With `db` and `cache` not enforced, click **Run attack story**: the five stages play out and end in *Breach*. Enforce `db` (*Partial*), then `cache`, and run it again: the chain breaks at lateral movement (*Contained*), the verdict names the policies, the guardrails turn to *Holds* one by one, and the Acme portal still works (reload it in Kali).
8. **Adversary view — the deflection, live.** In the Adversary view, pick the simulated foothold (`hx-dmz/web`) and click **Launch simulated recon**: `db` and `cache` stream in as REACHED. Approve + enforce the `db` policy, click launch again, and `db` flips to BLOCKED while the rest stay open — the attack is contained in real time. (Optional: drive this from the Kali VM per "Attacking from a Kali VM" above.)
9. **Evidence.** Open the evidence report. The audit trail shows every step with who did it, and **Verify chain** passes. Click **Incident reconstruction** in the Adversary view for the whole simulated story on one page, and **Compare candidates side by side** above the recommendations to weigh `db` alone against `db + cache`.
10. **Canary guard.** Policy board → Lab scenarios → turn on *Incomplete dependency map*. Roll back `hx-app/auth`, then Approve &amp; enforce it: the what-if calls it safe, the Acme sign-in breaks, and Heracross rolls it back by itself (red banner, before/after checks, business healthy again). Turn the scenario off and enforce again: the canary passes.
11. **Tamper and drift (optional).** Run `scripts\tamper_demo.py` to show an edited event being caught (it works on a copy of the log). Then delete the policy behind Heracross's back with `kubectl delete networkpolicy heracross-harden-db -n hx-data`: the drift banner appears within about 30 s. Recover with **Roll back → Approve → Enforce**.

Rehearse the whole loop with assertions (they sign in as an admin; the password comes from `HX_PASSWORD` or a prompt):

```powershell
backend\.venv\Scripts\python.exe scripts\e2e_demo.py --user admin
backend\.venv\Scripts\python.exe scripts\attack_demo.py --user admin   # simulated compromise -> containment -> incident report
```

## Tests

```powershell
cd backend
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pytest -q
```

180 unit tests run without a cluster (each test uses its own throwaway SQLite file). They cover the canary guard's decision rules (pass, roll back, one blip, already broken, failed recovery), the incomplete-intent lab scenario, sign-in, roles, lockout, session expiry, CSRF and open-redirect checks, the one-change-at-a-time lock, rollback never restoring Heracross's own policy, the attack story's stages and verdicts, simulator semantics (including matchExpressions, named ports, endPort, egress and unsupported-feature refusal), risk rules and bands, blast radius, intent, policy generation, what-if, the hash chain with tampering and deletion, drift de-duplication, advisor fallback and grounding (including the structural "AI can't touch the cluster" check), the adversary recon classifier and foothold selection, attack-path containment checks, the incident timeline end to end, the policy comparison, and the guardrails (each rule kind with its evidence route, rules that contradict intent, what a single policy fixes, the plan, enforcement-time breaks and rollback prediction).

## Project structure

```
cluster/
  kind-config.yaml, calico.yaml     cluster with default CNI disabled + Calico
  intent.yaml                       declared required flows
  guardrails.yaml                   declared security invariants, proven before every change
  manifests/                        zone namespaces and workloads
  images/app                        fictional "Acme Corp" app (web / api / auth / worker roles)
  images/probe                      probe sidecar
  images/attacker                   adversary foothold (nmap/ncat) sidecar
backend/app/
  discovery.py   probe.py   snapshot.py   intent.py
  risk.py   attack_paths.py   simulator.py   whatif.py
  policy_gen.py   recommend.py   approval.py   enforcement.py
  testing.py   verdict.py   audit_log.py   report.py   drift.py   advisor.py
  attack.py (adversary recon)   store.py (SQLite)   main.py (API)   static/ (dashboard)
  containment.py (attack -> containment)   incident.py + incident_report.py (simulated incident)
  policy_compare.py (side-by-side candidates)   attack_story.py (five-stage simulated kill chain)
  auth.py + users.py (sign-in, roles, account CLI)   change_lock.py (one cluster change at a time)
  canary.py (business transaction + automatic rollback)   lab.py (audited lab scenarios)
  guardrails.py (reachability invariants: now / against intent / predicted)
backend/tests/                      unit tests
scripts/  start.ps1  setup.ps1  teardown.ps1  expose.ps1  e2e_demo.py  attack_demo.py  tamper_demo.py  hx_client.py
```

## Wording

Heracross demonstrates **potentially risky paths**, **potential lateral movement** and **potential blast radius** in a **controlled lab**, with **administrator-approved** mitigations and **measurable before-and-after verification**. It does not guarantee security, prevent all attacks, or eliminate lateral movement.
