# Heracross — what it is, in one breath

**Heracross is verified network segmentation. It doesn't just apply a security
policy — it predicts the policy's effect before enforcing it, measures the
effect after, and refuses to apply anything that would break the business.**

That one sentence is the whole project. Everything below defends it.

---

## The 30-second pitch (say this first)

> A firewall guards the front door. We assume the front door *will* be broken —
> a phished password, an unpatched bug — and we make sure the intruder can't
> move any further inside. Before we lock a door we predict what it blocks;
> after we lock it we prove the business still works; and every decision is
> recorded in a tamper-evident log. It's not a new firewall. It's a system that
> *verifies* its own security instead of assuming it worked.

---

## Why faculty misread it as "database security"

Because the demo ends at the database, it looks like the point is protecting the
database. It isn't. The database is just the prize. The point is the **path** an
attacker takes to get there, and cutting that path everywhere, not only in front
of one server. Fix the framing: lead with the *attacker's lateral movement*, not
with the database.

---

## "Isn't this just a firewall?" — the four answers

A firewall (or a cloud security group, or a database's own access control) is
**static and unverified**: an admin writes a rule and hopes it's right. Heracross
is different on four points, and this is the novel contribution:

1. **Predict before enforcing (what-if).** Before a policy goes live, Heracross
   simulates it against the real observed traffic and shows exactly which flows
   it will block and which it will keep. A firewall gives you no preview — you
   apply the rule and find out in production.

2. **Measure after enforcing (the canary).** Right after enforcing, Heracross
   runs a real employee transaction through the live system. If the new policy
   broke the business, it **rolls the policy back by itself**. No firewall
   checks whether its own rule broke the application.

3. **Refuses to break intended traffic.** Policies are derived from declared
   intent *and* observed traffic. Heracross won't block a flow the business
   needs. It is least-privilege that is afraid of breaking you — the opposite of
   a human writing deny-rules by hand.

4. **Assume-breach, and prove containment.** It doesn't ask "is the perimeter
   safe?" It assumes a workload is already compromised and measures the blast
   radius — then proves, by attacking itself safely, that enforcement shrinks
   that radius. Predict → enforce → re-measure → verdict, recorded in a hash-
   chained audit trail.

**One line for the panel:** *Commercial microsegmentation (Illumio, Guardicore,
Calico Enterprise) does the segmentation. What's novel here is the verification
loop around it — predict, enforce, measure, auto-roll-back, prove — on a live
cluster, explainable end to end.*

---

## vs. the three things they'll compare it to

| They say… | The honest answer |
| --- | --- |
| "A firewall does this." | A firewall filters at the perimeter and is static. Heracross works east-west between internal workloads, predicts and verifies each rule, and undoes rules that break the app. |
| "This is database security / SQLi." | We never touch the app login path. A legitimate `web → api → db` request still works. We block the *illegitimate pivot* — a compromised `web` talking straight to `db`. That's a network control, not an application control. |
| "Microsegmentation already exists." | Yes, and we build on Calico. The research contribution is the *verified* loop: measured blast-radius before/after, a what-if that refuses to break intended flows, and a tamper-evident record. |

---

## The demo, as a story (not a feature tour)

Keep the narrative to four beats. Say the beat out loud before you click.

1. **"Here's the company from the outside."** From Kali: one open door (the
   portal, 8080). The database and cache are invisible. *(nmap)*

2. **"Now assume the website gets hacked — what can the attacker reach?"**
   Roll back the db and cache policies, run the attack story → **Breach**. The
   attacker pivots from the website to the database. This is the blast radius.

3. **"Heracross closes the path — and checks it didn't break anything."**
   Approve & enforce db, then cache. Point at the what-if prediction *before*,
   and the green canary check *after* (the business still works).

4. **"Prove it."** Run the attack story again → **Contained**, stopped by the
   policies. Then reload the portal in Kali — employees are unaffected. Finish
   on the Audit log → Verify chain: every decision recorded, nothing altered.

The shape of the demo *is* the argument: Breach → Partial → Contained, measured
each time, business never broken.

---

## The answer to "this is too basic": guardrails

Most tools let you write rules and hope. Heracross lets you write **security
guarantees** in plain terms, such as *"the internet-facing website never talks
to the data zone directly"* or *"crown-jewel data is reachable from the edge
only through the api"*. It then **proves** them over the live reachability
graph, including multi-hop routes an attacker would chain together.

Each guardrail is checked three ways:
- **Now:** does it hold on the traffic actually observed? If not, here is the
  exact route that breaks it (`web → auth → db`).
- **Against intent:** can it be satisfied at all without breaking the app? If
  not, the rule or the intent is wrong, and Heracross says so before anyone
  enforces anything.
- **After a change:** the what-if predicts which guardrails a policy fixes, and
  Heracross **refuses to enforce** any change that would break one that holds
  today. A rollback records which guardrails it reopens in the audit trail.

This is the same idea as network verification in industry (formal checks of
reachability invariants before a change ships), applied to Kubernetes
east-west traffic. Say it like that.

---

## If they push on novelty, name the six differentiators

Verified enforcement · predict-before / measure-after · refuses to break
intended flows · intent-vs-observed reasoning · explainable risk scoring ·
proven guardrails (reachability invariants checked before every change), all
under assume-breach. That list is the thesis.
