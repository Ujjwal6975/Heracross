"use strict";

const $ = (id) => document.getElementById(id);
const state = {
  snapshot: null,
  risks: [],
  recs: [],
  radius: [],
  selected: null,
  compromise: "",
  compromiseRadius: null,
};

// ---------- helpers ----------
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
const short = (id) => (id === "internet" ? "internet" : id.split("/")[1]);
const actor = () => $("actor").value.trim();

async function api(path, options = {}) {
  let res;
  try {
    res = await fetch(path, options);
  } catch (_) {
    throw new Error("Can't reach the Heracross backend. Start it with scripts\\start.ps1 and keep that window open.");
  }
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch (_) {}
    throw new Error(detail);
  }
  return (res.headers.get("content-type") || "").includes("json") ? res.json() : res.text();
}

function withActor(path) {
  return `${path}${path.includes("?") ? "&" : "?"}approver=${encodeURIComponent(actor())}`;
}

function requireActor() {
  if (!actor()) {
    alert("Enter your name in 'Acting as' first. Every decision is recorded with who made it.");
    $("actor").focus();
    return false;
  }
  return true;
}

function ago(iso) {
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  return s < 60 ? `${s}s ago` : `${Math.round(s / 60)}m ago`;
}

// ---------- KPIs ----------
function renderKpis() {
  const flows = state.snapshot.flows.filter((f) => f.reachable !== null);
  const reachable = flows.filter((f) => f.reachable).length;
  const intended = state.snapshot.flows.filter((f) => f.intended).length;
  const risky = flows.filter((f) => f.reachable && !f.intended).length;
  const serious = state.risks.filter((r) => r.severity === "critical" || r.severity === "high").length;
  const worst = state.radius.reduce((m, r) => (r.direct_score > m.direct_score ? r : m), { direct_score: 0, source: "-" });
  const kpi = (v, l, cls = "") => `<div class="kpi ${cls}"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`;
  $("kpis").innerHTML =
    kpi(`${reachable} / ${flows.length}`, "workload pairs that can connect") +
    kpi(intended, "flows declared as needed (intent)", "good") +
    kpi(risky, "unintended flows still reachable", risky ? "bad" : "good") +
    kpi(serious, "critical or high findings", serious ? "bad" : "good") +
    kpi(worst.direct_score, `worst direct blast radius (${short(worst.source)})`, worst.direct_score > 5 ? "warn" : "good");
}

// ---------- topology ----------
const W = 820;
const H = 440;
const R = 25;

function layout() {
  const zones = state.snapshot.discovery.zones;
  const pos = { internet: { x: 62, y: H / 2 } };
  const colX = (i) => 235 + i * ((W - 330) / Math.max(1, zones.length - 1));
  zones.forEach((z, i) => {
    const members = state.snapshot.discovery.workloads.filter((w) => w.namespace === z.namespace).sort((a, b) => a.name.localeCompare(b.name));
    const top = 70;
    const span = H - top - 30;
    members.forEach((w, j) => (pos[w.id] = { x: colX(i), y: top + (j + 0.5) * (span / members.length) }));
  });
  return { zones, pos, colX };
}

function edgeClass(f) {
  if (f.reachable === null) return "s-external";
  if (f.reachable && f.intended) return "s-ok";
  if (f.reachable) return "s-risk";
  return f.intended ? "s-broken" : "s-denied";
}

function curve(p1, p2) {
  const dx = p2.x - p1.x;
  const dy = p2.y - p1.y;
  const len = Math.hypot(dx, dy) || 1;
  const sameColumn = Math.abs(dx) < 5;
  const off = sameColumn ? 38 : 16;
  const c = { x: (p1.x + p2.x) / 2 + (-dy / len) * off, y: (p1.y + p2.y) / 2 + (dx / len) * off };
  const toward = (p, q, d) => {
    const l = Math.hypot(q.x - p.x, q.y - p.y) || 1;
    return { x: p.x + ((q.x - p.x) / l) * d, y: p.y + ((q.y - p.y) / l) * d };
  };
  const s = toward(p1, c, R);
  const e = toward(p2, c, R + 5);
  return `M${s.x.toFixed(1)},${s.y.toFixed(1)} Q${c.x.toFixed(1)},${c.y.toFixed(1)} ${e.x.toFixed(1)},${e.y.toFixed(1)}`;
}

function renderTopology() {
  const { zones, pos, colX } = layout();
  const showDenied = $("show-denied").checked;
  const cr = state.compromiseRadius;
  const reached = cr ? new Set([cr.source, ...cr.transitive]) : null;
  const direct = cr ? new Set(cr.direct) : new Set();
  const transitive = cr ? new Set(cr.transitive) : new Set();

  const markers = [
    ["ok", "#22c55e"], ["risk", "#ef4444"], ["denied", "#3a4152"], ["external", "#22c55e"], ["broken", "#f59e0b"],
  ]
    .map(([n, c]) => `<marker id="m-${n}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="${c}"/></marker>`)
    .join("");

  const zoneRects = zones
    .map((z, i) => `<rect class="zone-bg" x="${colX(i) - 82}" y="22" width="164" height="${H - 34}" rx="10"/>
      <text class="zone-label" x="${colX(i)}" y="44" text-anchor="middle">${esc(z.zone)} &middot; ${esc(z.namespace)}</text>`)
    .join("");

  const edges = state.snapshot.flows
    .filter((f) => pos[f.source] && pos[f.target])
    .filter((f) => showDenied || f.reachable !== false || f.intended)
    .map((f) => {
      const cls = edgeClass(f);
      let extra = "";
      if (reached) extra = f.reachable && reached.has(f.source) && reached.has(f.target) ? " hot" : " dim";
      const marker = cls.replace("s-", "m-");
      const title = `${f.source} → ${f.target}:${f.port} — ${f.intended ? "intended" : "unintended"}, ${f.reachable === null ? "external (not probed)" : f.reachable ? "reachable" : "blocked"}`;
      return `<path class="edge ${cls}${extra}" d="${curve(pos[f.source], pos[f.target])}" marker-end="url(#${marker})"><title>${esc(title)}</title></path>`;
    })
    .join("");

  const nodeFor = (id, label, sub, cls) => {
    const p = pos[id];
    return `<g class="node ${cls}" data-id="${esc(id)}" transform="translate(${p.x},${p.y})">
      <circle class="ring" r="${R + 6}"/>
      <circle class="core" r="${R}"/>
      <text class="name" dy="4">${esc(label)}</text>
      ${sub ? `<text class="sub" dy="${R + 15}">${esc(sub)}</text>` : ""}
      ${cls.includes("exposed") ? `<circle class="exposed" cx="${R - 4}" cy="${-R + 4}" r="5"/>` : ""}
    </g>`;
  };

  const nodes =
    nodeFor("internet", "net", "internet", reached ? "dim" : "") +
    state.snapshot.discovery.workloads
      .map((w) => {
        let cls = `sens-${w.sensitivity}${w.internet_exposed ? " exposed" : ""}`;
        if (cr) {
          if (w.id === cr.source) cls += " compromised";
          else if (direct.has(w.id)) cls += " hit-direct";
          else if (transitive.has(w.id)) cls += " hit-transitive";
          else cls += " dim";
        }
        const sub = w.sensitivity !== "low" ? `${w.sensitivity} sensitivity` : w.internet_exposed ? "internet-facing" : "";
        return nodeFor(w.id, w.name, sub, cls);
      })
      .join("");

  $("topology").innerHTML = `<defs>${markers}</defs>${zoneRects}${edges}${nodes}`;
  $("topology").querySelectorAll(".node[data-id]").forEach((n) =>
    n.addEventListener("click", () => {
      const id = n.dataset.id;
      if (id === "internet") return;
      $("compromise-select").value = id === state.compromise ? "" : id;
      selectCompromise($("compromise-select").value);
    })
  );
}

// ---------- attack-path explorer ----------
function populateCompromiseSelect() {
  const sel = $("compromise-select");
  const current = sel.value;
  sel.innerHTML =
    `<option value="">— pick a workload —</option>` +
    state.snapshot.discovery.workloads.map((w) => `<option value="${esc(w.id)}">${esc(w.id)}${w.internet_exposed ? " (internet-facing)" : ""}</option>`).join("");
  sel.value = current;
}

async function selectCompromise(id) {
  state.compromise = id;
  state.compromiseRadius = null;
  if (!id) {
    $("explorer-body").innerHTML = `<p class="empty">Pick a workload to see its potential blast radius.</p>`;
    renderTopology();
    return;
  }
  const [r] = await api(`/attack-paths?source=${encodeURIComponent(id)}`);
  state.compromiseRadius = r;
  const chips = (list, cls) => list.map((x) => `<span class="chip ${cls}">${esc(short(x))}</span>`).join("") || `<span class="empty">none</span>`;
  const paths = r.paths_to_sensitive
    .map((p) => `<div class="path">${p.hops.map((h, i) => `<span class="${i === p.hops.length - 1 ? `tgt-${esc(p.sensitivity)}` : ""}">${esc(short(h))}</span>`).join('<span class="arrow">→</span>')}
      <span class="chip ${p.hops.length === 2 ? "red" : "amber"}">${p.hops.length - 1} hop${p.hops.length > 2 ? "s" : ""}</span></div>`)
    .join("");
  $("explorer-body").innerHTML = `
    <div class="radius-scores">
      <div class="score-box"><div class="v">${r.direct_score}</div><div class="l">direct reach (sensitivity-weighted)</div></div>
      <div class="score-box"><div class="v">${r.transitive_score}</div><div class="l">potential transitive reach</div></div>
    </div>
    <div class="k hint">Reachable in one hop</div><div class="chips">${chips(r.direct, "red")}</div>
    <div class="k hint">Reachable if each hop were also compromised</div><div class="chips">${chips(r.transitive, "amber")}</div>
    <div class="k hint">Shortest paths to sensitive data</div>
    ${paths || '<p class="empty">No path to sensitive data.</p>'}
    <p class="hint" style="margin-top:.7rem">Scores: high = 5, medium = 3, low = 1 per reachable workload. Transitive reach is a potential upper bound, not a prediction.</p>`;
  renderTopology();
}

// ---------- matrix ----------
function renderMatrix() {
  const d = state.snapshot.discovery;
  const byOrder = (a, b) => a.zone_order - b.zone_order || a.name.localeCompare(b.name);
  const rows = [...d.workloads].sort(byOrder);
  const targetIds = new Set(d.services.map((s) => s.workload_id));
  const cols = rows.filter((w) => targetIds.has(w.id));
  const flowMap = new Map(state.snapshot.flows.map((f) => [`${f.source}|${f.target}`, f]));
  const riskMap = new Map(state.risks.map((r) => [`${r.source}|${r.target}`, r]));

  const header = `<tr><th></th>${cols.map((c) => `<th>${esc(c.name)}<br><span class="hint">${esc(c.zone)}</span></th>`).join("")}</tr>`;
  const body = rows
    .map((r) => {
      const cells = cols
        .map((c) => {
          if (r.id === c.id) return `<td class="c-self">—</td>`;
          const f = flowMap.get(`${r.id}|${c.id}`);
          if (!f) return `<td class="c-self"></td>`;
          const risk = riskMap.get(`${r.id}|${c.id}`);
          let cls = "c-denied";
          let text = "·";
          if (f.reachable && f.intended) [cls, text] = ["c-ok", "✓"];
          else if (f.reachable) [cls, text] = ["c-risk", risk ? risk.severity[0].toUpperCase() + risk.score : "!"];
          else if (f.intended) [cls, text] = ["c-broken", "!"];
          const title = `${r.id} → ${c.id}:${f.port}\n${f.intended ? "declared as needed" : "not declared"}; ${f.reachable ? "reachable" : "blocked"}${risk ? `\nrisk ${risk.severity} (${risk.score})` : ""}`;
          return `<td class="${cls}" title="${esc(title)}">${esc(text)}</td>`;
        })
        .join("");
      return `<tr><th class="row">${esc(r.name)} <span class="hint">${esc(r.zone)}</span></th>${cells}</tr>`;
    })
    .join("");
  $("matrix").innerHTML = `<table class="matrix">${header}${body}</table>`;
}

// ---------- recommendations ----------
function renderRecs() {
  if (!state.recs.length) {
    $("recs").innerHTML = `<p class="empty">No recommendations: no workload receives unintended traffic.</p>`;
    return;
  }
  $("recs").innerHTML = state.recs
    .map(
      (r) => `<div class="rec ${r.id === state.selected ? "selected" : ""}" data-id="${esc(r.id)}">
        <div class="rec-top"><span class="rec-target">${esc(r.target)}</span><span class="sev sev-${esc(r.max_severity)}">${esc(r.max_severity)} ${r.score}</span></div>
        <div class="rec-action">${esc(r.action)}</div>
        <div class="chips">${r.blocks.map((b) => `<span class="chip red">✕ ${esc(short(b))}</span>`).join("")}</div>
        <span class="status st-${esc(r.status)}">${esc(r.status.replace("_", " "))}</span>
        ${r.decided_by ? `<span class="hint"> by ${esc(r.decided_by)}</span>` : ""}
      </div>`
    )
    .join("");
  $("recs").querySelectorAll(".rec").forEach((el) => el.addEventListener("click", () => openWorkbench(el.dataset.id)));
}

// ---------- workbench ----------
function progress(text) {
  $("wb-progress").hidden = !text;
  $("wb-progress").textContent = text || "";
}

function actionButtons(rec) {
  const b = (action, label, cls) => `<button class="btn btn-sm ${cls}" data-act="${action}">${label}</button>`;
  const out = [];
  if (["pending", "rejected", "rolled_back"].includes(rec.status)) out.push(b("approve", "Approve", "btn-approve"));
  if (["pending", "approved"].includes(rec.status)) out.push(b("reject", "Reject", "btn-reject"));
  if (rec.status === "approved") out.push(b("enforce", "Enforce", "btn-enforce"));
  if (rec.status === "enforced") out.push(b("rollback", "Roll back", "btn-rollback"));
  out.push(b("report", "Evidence report", "btn-ghost"));
  return out.join("");
}

function renderFindings(rec) {
  $("wb-findings").innerHTML = rec.findings
    .map((f) => `<div class="finding f-${esc(f.severity)}">
      <div class="flow">${esc(short(f.source))} → ${esc(short(f.target))}:${f.port} <span class="sev sev-${esc(f.severity)}">${esc(f.severity)} ${f.score}</span></div>
      <ul class="factors">${f.factors.map((x) => `<li data-pts="+${x.points}">${esc(x.explanation)}</li>`).join("")}</ul>
    </div>`)
    .join("");
}

function renderBars(deltas) {
  if (!deltas.length) return `<p class="empty">No change in blast radius.</p>`;
  const max = Math.max(...deltas.map((d) => d.direct_before), 1);
  return `<div class="bars">${deltas
    .map((d) => `<div class="bar-row"><span class="who" title="if ${esc(d.source)} is compromised">${esc(short(d.source))}</span>
      <div class="bar-track"><div class="bar-before" style="width:${(d.direct_before / max) * 100}%"></div>
      <div class="bar-after" style="width:${(d.direct_after / max) * 100}%"></div>
      <span class="bar-label">${d.direct_before} → ${d.direct_after}</span></div></div>`)
    .join("")}</div>`;
}

function renderWhatIf(rec, w) {
  const flowChips = (list, cls) => list.map((p) => `<span class="chip ${cls}">${esc(short(p.source))} → ${esc(short(p.target))}:${p.port}</span>`).join("");
  const enforcedNote = rec.status === "enforced" ? `<p class="hint">Already enforced, so the simulation of the current state predicts no further change. The prediction recorded at enforcement is checked under Verification.</p>` : "";
  $("wb-whatif").innerHTML = `
    ${enforcedNote}
    <p>${w.safe ? '<span class="safe">✓ Safe to apply</span> — no declared flow is predicted to break.' : '<span class="unsafe">✕ Unsafe</span> — this policy would block declared flows:'}</p>
    ${w.broken_intended.length ? `<div class="chips">${flowChips(w.broken_intended, "amber")}</div>` : ""}
    <div class="hint">Predicted to be blocked (${w.newly_blocked.length})</div>
    <div class="chips">${flowChips(w.newly_blocked, "red") || '<span class="empty">nothing new</span>'}</div>
    <div class="hint">Projected direct blast radius if each workload were compromised (sensitivity-weighted)</div>
    ${renderBars(w.blast_radius)}`;
  $("wb-policy").textContent = JSON.stringify(w.policy, null, 2);
}

function renderVerdict(v) {
  if (!v.complete) {
    $("wb-verdict").innerHTML = `<p class="empty">Not enforced yet. Enforcing captures a fresh baseline, applies the policy, then re-probes every flow and compares the result with the simulator's prediction.</p>`;
    return;
  }
  const pill = (label, val, fmt) => {
    const cls = val === null ? "na" : val === true || (typeof val === "number" && val >= 0.999) ? "good" : "bad";
    return `<div class="vpill ${cls}"><b>${esc(label)}:</b> ${esc(fmt(val))}</div>`;
  };
  const yn = (x) => (x === null ? "n/a" : x ? "YES" : "NO");
  const pct = (x) => (x === null ? "n/a" : `${Math.round(x * 100)}%`);
  const state_ = (x) => (x === null ? "—" : x ? '<span class="ok">reachable</span>' : '<span class="bad">blocked</span>');
  const rows = [...v.mismatches, ...v.still_open, ...v.broken_legitimate];
  $("wb-verdict").innerHTML = `
    <div class="verdict-pills">
      ${pill("Contained", v.contained, yn)}
      ${pill("Legitimate traffic preserved", v.legitimate_traffic_preserved, yn)}
      ${pill("Prediction agreement", v.prediction_agreement, pct)}
    </div>
    <p class="hint">${esc(v.note)} Checked ${v.checked_flows} flows.</p>
    ${rows.length
      ? `<table class="diff"><tr><th>Flow</th><th>Before</th><th>Predicted</th><th>After</th></tr>${rows
          .map((c) => `<tr><td>${esc(short(c.source))} → ${esc(short(c.target))}:${c.port}</td><td>${state_(c.before)}</td><td>${state_(c.predicted)}</td><td>${state_(c.after)}</td></tr>`)
          .join("")}</table>`
      : '<p class="safe">Every flow ended up exactly as predicted.</p>'}
    ${v.blast_radius.length ? `<div class="hint" style="margin-top:.6rem">Measured direct blast radius if each workload were compromised, before → after</div>${renderBars(v.blast_radius)}` : ""}`;
}

function renderAdvice(a) {
  $("wb-ai-source").textContent = a.source === "ai" ? `AI · ${a.model} · advisory` : "template · AI offline";
  $("wb-ai-source").className = `chip ${a.source === "ai" ? "blue" : ""}`;
  const x = a.advice;
  $("wb-advice").innerHTML = `<div class="advice">
      <div class="k">Summary</div><p>${esc(x.summary)}</p>
      <div class="k">Why it matters</div><p>${esc(x.why_it_matters)}</p>
      <div class="k">Potential impact</div><p>${esc(x.potential_impact)}</p>
      <div class="k">Priority</div><p><span class="chip ${x.priority === "now" ? "red" : x.priority === "soon" ? "amber" : ""}">${esc(x.priority)}</span> ${esc(x.priority_reason)}</p>
      <div class="k">Caveats</div><ul>${x.caveats.map((c) => `<li>${esc(c)}</li>`).join("")}</ul>
      <p class="hint">The advisor only explains. It cannot approve or change anything.</p>
    </div>`;
}

async function openWorkbench(id) {
  state.selected = id;
  renderRecs();
  const rec = state.recs.find((r) => r.id === id);
  if (!rec) return;
  $("workbench").hidden = false;
  $("wb-title").textContent = `Workbench · ${rec.target}`;
  $("wb-subtitle").textContent = `${rec.action} · status: ${rec.status.replace("_", " ")}${rec.decided_by ? ` (by ${rec.decided_by})` : ""}`;
  $("wb-actions").innerHTML = actionButtons(rec);
  $("wb-actions").querySelectorAll("[data-act]").forEach((btn) => btn.addEventListener("click", () => act(rec, btn.dataset.act)));
  $("wb-ai-source").textContent = "";
  $("wb-advice").innerHTML = `<button class="btn btn-ghost btn-sm" id="wb-advice-btn">Explain this recommendation</button>`;
  $("wb-advice-btn").addEventListener("click", () => explain(rec.id));
  renderFindings(rec);
  $("wb-whatif").innerHTML = `<p class="empty">Simulating…</p>`;
  $("wb-verdict").innerHTML = "";
  const [w, v] = await Promise.all([api(`/recommendations/${id}/whatif`), api(`/recommendations/${id}/verdict`)]);
  if (state.selected !== id) return;
  renderWhatIf(rec, w);
  renderVerdict(v);
}

async function explain(id) {
  $("wb-advice").innerHTML = `<p class="empty">Asking the advisor… (a local model can take a few seconds)</p>`;
  try {
    renderAdvice(await api(`/advisor/explain/${id}`, { method: "POST" }));
  } catch (e) {
    $("wb-advice").innerHTML = `<p class="bad">${esc(e.message)}</p>`;
  }
  loadAudit();
}

async function act(rec, action) {
  if (action === "report") {
    window.open(`/recommendations/${rec.id}/report`, "_blank", "noopener");
    return;
  }
  if (!requireActor()) return;
  const who = actor();
  if (action === "enforce" && !confirm(`Apply least-privilege ingress policy to ${rec.target} as "${who}"?\n\nHeracross will capture a baseline, apply the NetworkPolicy to the live cluster, and re-test every flow.`)) return;
  if (action === "rollback" && !confirm(`Roll back the policy on ${rec.target} as "${who}"?\n\nThe blocked flows will become reachable again.`)) return;

  try {
    if (action === "enforce") progress("Capturing baseline → applying NetworkPolicy → waiting for the dataplane → re-probing all flows…");
    else if (action === "rollback") progress("Rolling back…");
    await api(withActor(`/recommendations/${rec.id}/${action}`), { method: "POST" });
  } catch (e) {
    alert(e.message);
  } finally {
    progress("");
  }
  await loadAll(action === "enforce" || action === "rollback");
  await openWorkbench(rec.id);
}

// ---------- audit ----------
async function loadAudit() {
  const [events, chain] = await Promise.all([api("/audit/events"), api("/audit/verify")]);
  const badge = $("chain-badge");
  badge.className = `badge-lg ${chain.valid ? "good" : "bad"}`;
  badge.textContent = chain.valid ? `✓ audit chain verified · ${chain.events} events` : `✕ audit chain broken at #${chain.first_bad_seq}`;
  $("audit-verify").innerHTML = chain.valid
    ? `<span class="ok">✓ Chain intact.</span> <span class="hint">${chain.events} events · head <code>${esc(chain.head.slice(0, 24))}…</code></span>`
    : `<span class="bad">✕ ${esc(chain.reason)} at event #${chain.first_bad_seq}.</span>`;
  $("audit-events").innerHTML = [...events]
    .reverse()
    .map((e) => `<div class="ev ${!chain.valid && e.seq === chain.first_bad_seq ? "bad-row" : ""}">
      <span class="seq">#${e.seq}</span><span class="ts">${esc(new Date(e.ts).toLocaleString())}</span>
      <span class="act a-${esc(e.action)}">${esc(e.action)}</span><span>${esc(e.actor)}</span>
      <span class="ev-rec hint">${esc(e.rec_id || "")}</span><span class="hash" title="${esc(e.hash)}">${esc(e.hash.slice(0, 12))}…</span></div>`)
    .join("");
}

// ---------- drift + AI status ----------
async function loadDrift() {
  try {
    const d = await api("/drift");
    const banner = $("drift-banner");
    if (d.alerts.length) {
      banner.hidden = false;
      banner.innerHTML = `<strong>⚠ Drift detected (${d.alerts.length})</strong> — the cluster no longer matches what was enforced or approved.
        <ul>${d.alerts.map((a) => `<li>${esc(a.message)}</li>`).join("")}</ul>`;
    } else {
      banner.hidden = true;
    }
  } catch (_) {}
}

async function loadAdvisorStatus() {
  const s = await api("/advisor/status");
  const b = $("ai-badge");
  b.className = `badge-lg ${s.reachable && s.model_present ? "info" : ""}`;
  b.textContent = s.reachable && s.model_present ? `AI advisor · ${s.model}` : "AI offline · template explanations";
}

// ---------- load ----------
async function loadAll(refresh = false) {
  $("probe-meta").textContent = "probing…";
  state.snapshot = await api(`/snapshot${refresh ? "?refresh=true" : ""}`);
  [state.risks, state.recs, state.radius] = await Promise.all([api("/risks"), api("/recommendations"), api("/attack-paths")]);
  const s = state.snapshot;
  $("probe-meta").textContent = `probed ${ago(s.generated_at)} · ${s.flows.filter((f) => f.reachable !== null).length} flows in ${(s.duration_ms / 1000).toFixed(1)}s`;
  renderKpis();
  populateCompromiseSelect();
  renderMatrix();
  renderRecs();
  if (state.compromise) await selectCompromise(state.compromise);
  else renderTopology();
  await loadFootholds();
  await Promise.all([loadAudit(), loadDrift(), loadLastAttack()]);
}

function attackFoothold() {
  return $("attack-foothold").value || "hx-dmz/web";
}

async function loadFootholds() {
  try {
    const list = await api("/attack/footholds");
    const sel = $("attack-foothold");
    const current = attackFoothold();
    sel.innerHTML = list
      .map((f) => `<option value="${esc(f.workload)}" ${f.live_recon ? "" : "disabled"} title="${esc(f.reason)}">${esc(f.workload)}${f.live_recon ? "" : " (no sidecar)"}</option>`)
      .join("");
    if (list.some((f) => f.workload === current && f.live_recon)) sel.value = current;
    updateIncidentLink();
  } catch (_) {}
}

function updateIncidentLink() {
  $("incident-link").href = `/incidents/report?foothold=${encodeURIComponent(attackFoothold())}`;
}

async function loadLastAttack() {
  try {
    renderLastAttack(await api(`/attack/last?foothold=${encodeURIComponent(attackFoothold())}`));
  } catch (_) {}
}

// ---------- adversary view ----------
let attackSource = null;

function attackRow(a) {
  const sensCls = a.sensitivity === "high" ? "sens-high" : a.sensitivity === "medium" ? "sens-medium" : "";
  const sens = a.sensitivity !== "low" ? ` &middot; <span class="${sensCls}">${esc(a.sensitivity)}</span>` : "";
  const dot = a.reached ? '<span style="color:var(--red)">&#9679;</span>' : '<span style="color:var(--green)">&#9679;</span>';
  return `<div class="attack-row ${a.reached ? "reached" : "blocked"}">
      <span class="icon">${dot}</span>
      <span class="who">${esc(short(a.target))} <span class="zone">${esc(a.zone)}${sens}</span></span>
      <span class="port">:${a.port}</span>
      <span class="detail">${esc(a.detail)}</span>
      <span class="${a.reached ? "verdict-reached" : "verdict-blocked"}">${a.reached ? "REACHED" : "BLOCKED"}</span>
    </div>`;
}

function renderAttackSummary(s) {
  const el = $("attack-summary");
  if (s.sensitive_reached.length) {
    el.innerHTML = `<span class="pill-reached">Foothold reached ${s.reached} of ${s.total} services</span>, including sensitive: ${s.sensitive_reached.map((t) => esc(short(t))).join(", ")}. Enforce the matching recommendation and run again.`;
  } else if (s.reached > 0) {
    el.innerHTML = `<span class="pill-reached">Foothold reached ${s.reached} of ${s.total} services</span>, but no sensitive data services. Keep hardening.`;
  } else {
    el.innerHTML = `<span class="pill-contained">Contained.</span> The compromised foothold reached none of the ${s.total} scanned services.`;
  }
}

function renderLastAttack(run) {
  if (!run) return;
  $("attack-timeline").innerHTML = run.attempts.map(attackRow).join("");
  renderAttackSummary({ total: run.total, reached: run.reached, sensitive_reached: run.sensitive_reached });
}

function launchAttack() {
  if (attackSource) attackSource.close();
  const btn = $("attack-btn");
  btn.disabled = true;
  btn.classList.add("running");
  btn.innerHTML = "Scanning&hellip;";
  $("attack-summary").innerHTML = "";
  const foothold = attackFoothold();
  $("attack-timeline").innerHTML = `<div class="attack-scanning">SIMULATED recon in progress from the ${esc(foothold)} foothold (no real compromise)</div>`;
  let first = true;

  attackSource = new EventSource(`/attack/stream?foothold=${encodeURIComponent(foothold)}`);
  attackSource.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.event === "attempt") {
      if (first) {
        $("attack-timeline").innerHTML = "";
        first = false;
      }
      $("attack-timeline").insertAdjacentHTML("beforeend", attackRow(msg));
    } else if (msg.event === "summary") {
      renderAttackSummary(msg);
      finishAttack();
      loadAudit();
    } else if (msg.event === "error") {
      $("attack-timeline").innerHTML = `<p class="empty">${esc(msg.detail)}</p>`;
      finishAttack();
    }
  };
  attackSource.onerror = () => {
    // EventSource fires onerror when the finite stream closes normally too;
    // only surface it if we never got a summary.
    if (btn.disabled && first) {
      $("attack-timeline").innerHTML = `<p class="empty">Couldn't reach the recon stream. Is the backend running?</p>`;
    }
    finishAttack();
  };
}

function finishAttack() {
  if (attackSource) {
    attackSource.close();
    attackSource = null;
  }
  const btn = $("attack-btn");
  btn.disabled = false;
  btn.classList.remove("running");
  btn.innerHTML = "&#9654; Launch simulated recon";
}

// A failed load used to leave the page silently empty. Say what's wrong and
// keep retrying, so the dashboard recovers by itself once the cluster is up.
const RETRY_MS = 10000;

function showLoadError(message) {
  $("probe-meta").textContent = "not connected";
  const banner = $("error-banner");
  banner.hidden = false;
  banner.innerHTML = `<strong>No data yet.</strong> ${esc(message)}<br>
    <span class="hint">Retrying automatically every ${RETRY_MS / 1000} seconds…</span>`;
}

async function boot() {
  try {
    await loadAll();
    $("error-banner").hidden = true;
  } catch (e) {
    showLoadError(e.message);
    setTimeout(boot, RETRY_MS);
  }
}

function init() {
  try {
    const saved = localStorage.getItem("hx-actor");
    if (saved) $("actor").value = saved;
  } catch (_) {}
  $("actor").addEventListener("change", () => {
    try {
      localStorage.setItem("hx-actor", actor());
    } catch (_) {}
  });
  $("refresh-btn").addEventListener("click", () =>
    loadAll(true)
      .then(() => ($("error-banner").hidden = true))
      .catch((e) => showLoadError(e.message))
  );
  $("show-denied").addEventListener("change", renderTopology);
  $("compromise-select").addEventListener("change", (e) => selectCompromise(e.target.value).catch((err) => alert(err.message)));
  $("verify-btn").addEventListener("click", () => loadAudit().catch((e) => alert(e.message)));
  $("attack-btn").addEventListener("click", launchAttack);
  $("attack-foothold").addEventListener("change", () => {
    updateIncidentLink();
    $("attack-summary").innerHTML = "";
    $("attack-timeline").innerHTML = `<p class="empty">No recon run yet from this foothold.</p>`;
    loadLastAttack();
  });
  boot();
  loadAdvisorStatus().catch(() => {});
  setInterval(() => loadDrift(), 15000);
  setInterval(() => loadAdvisorStatus().catch(() => {}), 60000);
}

init();
