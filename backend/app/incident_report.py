"""Self-contained HTML incident reconstruction for a SIMULATED compromise,
in the same style as report.py's evidence report: everything escaped, no
external assets, prints to PDF and works offline. The simulated nature is
stated in the title, a banner at the top, on every timeline stage, and in
the footer, so the document can't be mistaken for a real incident."""

from html import escape

import yaml

from app.models import AttackPathCheck, IncidentReconstruction

_STATUS_CLASS = {"done": "ok", "pending": "na", "skipped": "na", "attention": "bad"}
_CHECK_CLASS = {"closed": "ok", "legitimate-only": "ok", "still-exposed": "bad"}


def _e(value) -> str:
    return escape("" if value is None else str(value))


def _hops(hops: list[str]) -> str:
    return " &rarr; ".join(_e(h) for h in hops) or "<span class='na'>none</span>"


def _checks_table(checks: list[AttackPathCheck], empty: str) -> str:
    if not checks:
        return f"<p class='na'>{_e(empty)}</p>"
    rows = "".join(
        f"<tr><td>{_e(c.target)} <span class='na'>({_e(c.sensitivity)})</span></td><td>{_hops(c.hops_before)}</td>"
        f"<td class='{_CHECK_CLASS.get(c.status, 'na')}'>{_e(c.status)}</td><td>{_hops(c.residual_hops)}</td><td>{_e(c.explanation)}</td></tr>"
        for c in checks
    )
    return f"<table><tr><th>Sensitive target</th><th>Path before</th><th>Result</th><th>Remaining route</th><th>Why</th></tr>{rows}</table>"


def render(inc: IncidentReconstruction) -> str:
    plan = inc.containment
    timeline = "".join(
        f"<li><span class='step {_STATUS_CLASS.get(s.status, 'na')}'>{_e(s.status)}</span> <b>{_e(s.title)}</b>"
        f" <span class='sim'>simulated exercise</span>"
        f"{f' <span class=na>&middot; {_e(s.at)}</span>' if s.at else ''}<br>{_e(s.summary)}</li>"
        for s in inc.timeline
    )

    if inc.recon_run:
        r = inc.recon_run
        recon = (
            f"<p>Run {_e(r.started_at)} &rarr; {_e(r.finished_at)}: {r.reached} of {r.total} services reachable.</p>"
            "<table><tr><th>Target</th><th>Port</th><th>Zone</th><th>Sensitivity</th><th>State</th><th>Detail</th></tr>"
            + "".join(
                f"<tr><td>{_e(a.target)}</td><td>{a.port}</td><td>{_e(a.zone)}</td><td>{_e(a.sensitivity)}</td>"
                f"<td class='{'bad' if a.reached else 'ok'}'>{'REACHED' if a.reached else 'blocked'} ({_e(a.state)})</td><td>{_e(a.detail)}</td></tr>"
                for a in r.attempts
            )
            + "</table>"
        )
    else:
        recon = "<p class='na'>No usable live recon run from this foothold. Its direct reach is modelled from the controlled probe matrix.</p>"

    paths = "".join(
        f"<tr><td>{_e(p.target)} <span class='na'>({_e(p.sensitivity)})</span></td><td>{_e(p.kind)}</td><td>"
        + " &rarr; ".join(
            [_e(p.hops[0])] + [f"<span class='{'ok' if e.intended else 'bad'}'>{_e(e.target)}</span>" for e in p.edges]
        )
        + f"</td><td>{sum(not e.intended for e in p.edges)} of {len(p.edges)}</td></tr>"
        for p in plan.paths
    ) or "<tr><td colspan='4' class='na'>No path to a sensitive workload.</td></tr>"

    candidates = "".join(
        f"<tr><td class='mono'>{_e(c.recommendation_id)}{' &#9733;' if c.recommendation_id in plan.recommended else ''}</td><td>{_e(c.action)}</td>"
        f"<td>{_e(', '.join(c.closes) or '-')}</td><td class='{'ok' if c.safe else 'bad'}'>{'safe' if c.safe else 'UNSAFE'}</td>"
        f"<td>{_e(c.status)}{'' if c.persisted else ' (not stored yet)'}</td></tr>"
        for c in plan.candidates
    ) or "<tr><td colspan='5' class='na'>No containment needed.</td></tr>"

    rec = inc.recommendation
    approval = (
        f"<p>Approved by <b>{_e(inc.approval.actor)}</b> at {_e(inc.approval.ts)} (audit event #{inc.approval.seq}, "
        f"hash <span class='mono'>{_e(inc.approval.hash[:16])}&hellip;</span>).</p>"
        if inc.approval
        else "<p class='na'>No approval recorded. Heracross never enforces without an administrator's explicit approval.</p>"
    )
    enforcement = (
        f"<p>Applied by {_e(inc.enforcement['enforced_by'])} at {_e(inc.enforcement['enforced_at'])}.</p>"
        f"<pre>{_e(yaml.safe_dump(inc.enforcement['policy'], sort_keys=False))}</pre>"
        if inc.enforcement
        else "<p class='na'>Not enforced.</p>"
    )

    v = inc.verdict
    if v is not None and v.complete:
        agreement = f"{v.prediction_agreement:.0%}" if v.prediction_agreement is not None else "n/a"
        verdict = (
            f"<p><span class='pill'>Risky flows contained: <b>{_e(v.contained)}</b></span>"
            f"<span class='pill'>Legitimate traffic preserved: <b>{_e(v.legitimate_traffic_preserved)}</b></span>"
            f"<span class='pill'>Prediction agreement: <b>{agreement}</b> over {v.checked_flows} flows</span></p><p>{_e(v.note)}</p>"
            "<h3>Blast radius of each workload if compromised (before &rarr; after)</h3><table><tr><th>If compromised</th><th>Direct</th><th>Transitive</th></tr>"
            + (
                "".join(
                    f"<tr><td>{_e(d.source)}</td><td>{d.direct_before} &rarr; {d.direct_after}</td><td>{d.transitive_before} &rarr; {d.transitive_after}</td></tr>"
                    for d in v.blast_radius
                )
                or "<tr><td colspan='3' class='na'>No change recorded.</td></tr>"
            )
            + "</table><h3>Attack paths, observed after enforcement</h3>"
            + _checks_table(inc.observed_checks, "No observed after-run yet.")
        )
    else:
        verdict = "<p class='na'>Not re-verified yet: needs enforcement plus before and after probe runs.</p>"

    if inc.reverification_run:
        rr = inc.reverification_run
        reverify = (
            f"<p>Recon re-run from the same simulated foothold at {_e(rr.started_at)}: {rr.reached} of {rr.total} services reachable; "
            f"sensitive reached: <b>{_e(', '.join(rr.sensitive_reached) or 'none')}</b>.</p>"
        )
    else:
        reverify = "<p class='na'>No recon re-run after enforcement yet.</p>"

    audit = "".join(
        f"<tr><td>#{e.seq}</td><td>{_e(e.ts)}</td><td>{_e(e.action)}</td><td>{_e(e.actor)}</td><td class='mono'>{_e(e.hash[:16])}&hellip;</td></tr>"
        for e in inc.audit_events
    ) or "<tr><td colspan='5' class='na'>No events.</td></tr>"
    chain = inc.chain
    chain_text = (
        f"Chain status at generation time: <b>{'valid' if chain.valid else 'INVALID'}</b> ({chain.events} events). "
        f"Chain head: <span class='mono'>{_e(chain.head)}</span>."
        if chain
        else ""
    )
    caveats = "".join(f"<li>{_e(c)}</li>" for c in inc.caveats)

    return f"""<!doctype html><html><head><meta charset="utf-8"><title>Heracross SIMULATED incident: {_e(inc.foothold)}</title>
<style>
body{{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#111;max-width:1000px;margin:2rem auto;padding:0 1rem}}
h1{{font-size:1.4rem;margin-bottom:.2rem}} h2{{font-size:1.05rem;margin-top:1.8rem;border-bottom:1px solid #ddd;padding-bottom:.2rem}} h3{{font-size:.95rem;margin-top:1.2rem}}
table{{border-collapse:collapse;width:100%;font-size:13px}} th,td{{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #eee;vertical-align:top}}
th{{background:#f6f6f6}} ul,ol{{margin:0;padding-left:1.3rem}} pre{{background:#f6f6f6;padding:.8rem;overflow-x:auto;font-size:12px}}
.ok{{color:#15803d;font-weight:600}} .bad{{color:#b91c1c;font-weight:600}} .na{{color:#777}}
.mono{{font-family:Consolas,monospace}} .pill{{display:inline-block;padding:.2rem .6rem;border-radius:999px;border:1px solid #ccc;margin-right:.4rem}}
.banner{{border:2px solid #b45309;background:#fffbeb;color:#78350f;padding:.7rem 1rem;border-radius:6px;font-weight:600}}
.sim{{font-size:11px;color:#b45309;border:1px solid #f59e0b;border-radius:4px;padding:0 .3rem}}
.step{{display:inline-block;min-width:5.5rem;font-size:12px;text-transform:uppercase}}
ol.timeline li{{margin:.5rem 0}}
</style></head><body>
<div class="banner">{_e(inc.notice)}</div>
<h1>Heracross incident reconstruction (SIMULATED)</h1>
<p class="na">Simulated foothold <span class="mono">{_e(inc.foothold)}</span> &middot; generated {_e(inc.generated_at)} from a controlled lab environment</p>
{f'<h2>Caveats</h2><ul>{caveats}</ul>' if caveats else ''}

<h2>Timeline</h2>
<ol class="timeline">{timeline}</ol>

<h2>1&ndash;2. Simulated compromise and live recon (read-only TCP checks)</h2>
{recon}

<h2>3. Lateral-movement paths to sensitive workloads</h2>
<p class="na">{_e(plan.evidence)} Hops in <span class="bad">red</span> use unintended flows; <span class="ok">green</span> hops are declared-legitimate.</p>
<table><tr><th>Sensitive target</th><th>Kind</th><th>Path</th><th>Unintended hops</th></tr>{paths}</table>

<h2>4. Containment recommendation (verified by what-if, per path)</h2>
<p>&#9733; = in the smallest set of safe recommendations that closes every closable path: <b>{_e(', '.join(plan.recommended) or 'none needed')}</b>.</p>
<table><tr><th>Recommendation</th><th>Action</th><th>Closes path to</th><th>What-if gate</th><th>Status</th></tr>{candidates}</table>
<h3>Predicted effect of the recommended set on this foothold's paths</h3>
{_checks_table(plan.combined_checks, "No paths to check.")}
{f"<p>Focus of this incident: <span class='mono'>{_e(rec.id)}</span> &middot; {_e(rec.action)} &middot; status {_e(rec.status)}</p>" if rec else ''}

<h2>5. Administrator approval</h2>
{approval}

<h2>6. Enforcement</h2>
{enforcement}

<h2>7. Re-verification</h2>
{verdict}
{reverify}

<h2>Audit trail</h2>
<p>{chain_text}</p>
<table><tr><th>Seq</th><th>Time</th><th>Action</th><th>Actor</th><th>Hash</th></tr>{audit}</table>

<p class="banner" style="margin-top:2rem">End of SIMULATED incident reconstruction. Nothing in this document describes a real compromise.</p>
</body></html>"""
