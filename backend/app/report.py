"""Self-contained HTML evidence report for one recommendation: what was
found, why, what was approved and by whom, the exact policy applied, the
predicted vs observed before/after matrix, and the audit events with their
hashes. Everything is escaped; no external assets, so it prints to PDF and
works offline."""

from html import escape

import yaml

from app import audit_log, store, verdict
from app.models import Recommendation


def _e(value) -> str:
    return escape("" if value is None else str(value))


def _state(value) -> str:
    if value is None:
        return '<span class="na">n/a</span>'
    return '<span class="ok">reachable</span>' if value else '<span class="bad">blocked</span>'


def _flow_table(rec_id: str) -> str:
    runs = store.get_probe_runs(rec_id)
    enforcement = store.get_enforcement(rec_id)
    if "before" not in runs or "after" not in runs or enforcement is None:
        return "<p class='na'>Not enforced yet, so there is no before/after evidence.</p>"

    def key(r):
        return r["source"], r["target"], r["port"]

    before = {key(r): r["reachable"] for r in runs["before"]["results"]}
    after = {key(r): r["reachable"] for r in runs["after"]["results"]}
    predicted = {key(p): p for p in enforcement["predicted"]}
    rows = []
    for k in sorted(after):
        p = predicted.get(k)
        match = p is not None and p["predicted_reachable"] == after[k]
        rows.append(
            f"<tr><td>{_e(k[0])} &rarr; {_e(k[1])}:{k[2]}</td>"
            f"<td>{'intended' if p and p['intended'] else 'unintended'}</td>"
            f"<td>{_state(before.get(k))}</td><td>{_state(p['predicted_reachable'] if p else None)}</td>"
            f"<td>{_state(after[k])}</td><td>{'&#10003;' if match else '&#10007;'}</td></tr>"
        )
    return (
        f"<p>Before recorded {_e(runs['before']['recorded_at'])}; after recorded {_e(runs['after']['recorded_at'])}.</p>"
        "<table><tr><th>Flow</th><th>Intent</th><th>Before</th><th>Predicted</th><th>After</th><th>Prediction held</th></tr>"
        + "".join(rows)
        + "</table>"
    )


def render(rec: Recommendation) -> str:
    v = verdict.compute(rec.id)
    chain = audit_log.verify()
    events = audit_log.events(rec.id)
    enforcement = store.get_enforcement(rec.id)

    findings = "".join(
        f"<tr><td>{_e(f.source)} &rarr; {_e(f.target)}:{f.port}</td><td class='sev-{_e(f.severity)}'>{_e(f.severity)} ({f.score})</td>"
        f"<td><ul>{''.join(f'<li>+{x.points} {_e(x.explanation)}</li>' for x in f.factors)}</ul></td></tr>"
        for f in rec.findings
    )
    policy = _e(yaml.safe_dump(enforcement["policy"], sort_keys=False)) if enforcement else "Not enforced."
    blast = "".join(
        f"<tr><td>{_e(d.source)}</td><td>{d.direct_before} &rarr; {d.direct_after}</td><td>{d.transitive_before} &rarr; {d.transitive_after}</td></tr>"
        for d in v.blast_radius
    ) or "<tr><td colspan='3' class='na'>No change recorded.</td></tr>"
    audit = "".join(
        f"<tr><td>#{e.seq}</td><td>{_e(e.ts)}</td><td>{_e(e.action)}</td><td>{_e(e.actor)}</td><td class='mono'>{_e(e.hash[:16])}&hellip;</td></tr>"
        for e in events
    )
    agreement = f"{v.prediction_agreement:.0%}" if v.prediction_agreement is not None else "n/a"

    return f"""<!doctype html><html><head><meta charset="utf-8"><title>Heracross evidence: {_e(rec.id)}</title>
<style>
body{{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#111;max-width:960px;margin:2rem auto;padding:0 1rem}}
h1{{font-size:1.4rem;margin-bottom:.2rem}} h2{{font-size:1.05rem;margin-top:1.8rem;border-bottom:1px solid #ddd;padding-bottom:.2rem}}
table{{border-collapse:collapse;width:100%;font-size:13px}} th,td{{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #eee;vertical-align:top}}
th{{background:#f6f6f6}} ul{{margin:0;padding-left:1.1rem}} pre{{background:#f6f6f6;padding:.8rem;overflow-x:auto;font-size:12px}}
.ok{{color:#15803d;font-weight:600}} .bad{{color:#b91c1c;font-weight:600}} .na{{color:#777}}
.mono{{font-family:Consolas,monospace}} .pill{{display:inline-block;padding:.2rem .6rem;border-radius:999px;border:1px solid #ccc;margin-right:.4rem}}
.sev-critical{{color:#b91c1c;font-weight:600}} .sev-high{{color:#c2410c;font-weight:600}} .sev-medium{{color:#a16207}} .sev-low{{color:#555}}
</style></head><body>
<h1>Heracross evidence report</h1>
<p class="na">Recommendation <span class="mono">{_e(rec.id)}</span> &middot; generated from a controlled lab environment</p>

<h2>Verdict</h2>
<p><span class="pill">Risky flows contained: <b>{_e(v.contained)}</b></span>
<span class="pill">Legitimate traffic preserved: <b>{_e(v.legitimate_traffic_preserved)}</b></span>
<span class="pill">Prediction agreement: <b>{agreement}</b> over {v.checked_flows} flows</span></p>
<p>{_e(v.note)}</p>

<h2>Recommendation</h2>
<p><b>{_e(rec.action)}</b><br>Target: {_e(rec.target)} &middot; highest severity: {_e(rec.max_severity)} &middot;
status: {_e(rec.status)} &middot; decided by {_e(rec.decided_by or 'n/a')} at {_e(rec.decided_at or 'n/a')}</p>

<h2>Findings and reasoning</h2>
<table><tr><th>Flow</th><th>Severity</th><th>Why (rule points)</th></tr>{findings}</table>

<h2>Policy applied</h2>
<pre>{policy}</pre>

<h2>Controlled test: predicted vs observed</h2>
{_flow_table(rec.id)}

<h2>Blast radius (weighted reach of a compromised workload)</h2>
<table><tr><th>If compromised</th><th>Direct</th><th>Transitive</th></tr>{blast}</table>

<h2>Audit trail</h2>
<p>Chain status at generation time: <b>{'valid' if chain.valid else 'INVALID'}</b> ({chain.events} events).
Chain head: <span class="mono">{_e(chain.head)}</span>. Keep this head value: if events are later removed from the end of the log, the chain will no longer reach it.</p>
<table><tr><th>Seq</th><th>Time</th><th>Action</th><th>Actor</th><th>Hash</th></tr>{audit}</table>
</body></html>"""
