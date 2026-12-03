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
  me: null, // { username, role } of the signed-in operator, from the server session
  busy: false, // a cluster change is in flight; every action button is locked
};

// ---------- helpers ----------
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
const short = (id) => (id === "internet" ? "internet" : id.split("/")[1]);
const cap = (s) => String(s || "").charAt(0).toUpperCase() + String(s || "").slice(1);
// "'hx-data/cache' holds ... (app -> data)" -> "cache holds ... (app → data)"
const plain = (text) => String(text || "").replace(/'?hx-[a-z]+\/([a-z0-9-]+)'?/g, "$1").replace(/ -> /g, " → ");
const zoneName = (z) => (String(z).toLowerCase() === "dmz" ? "DMZ" : cap(z));
const policyTarget = (name) => String(name).replace(/^heracross-harden-/, "");
function when(iso) {
  const d = new Date(iso);
  const mins = Math.round((Date.now() - d.getTime()) / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min ago`;
  if (mins < 24 * 60) return `${Math.round(mins / 60)} h ago`;
  return d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
}
const isAdmin = () => state.me?.role === "admin";

// Enforcement modes in the vocabulary segmentation consoles use
// (Illumio: visibility only -> enforced; Guardicore: draft -> alert -> block;
// Calico: staged policies). Mapped from a recommendation's status.
const MODE = {
  pending: { key: "visibility", label: "Visibility only", note: "observed, nothing blocked" },
  approved: { key: "staged", label: "Staged", note: "approved, waiting to enforce" },
  enforced: { key: "enforced", label: "Enforced", note: "unintended traffic blocked" },
  rejected: { key: "visibility", label: "Visibility only", note: "rejected by an admin" },
  rolled_back: { key: "visibility", label: "Visibility only", note: "rolled back" },
};
const modeOf = (status) => MODE[status] || MODE.pending;
const MODE_TITLE = { enforced: "enforced", staged: "staged (approved)", visibility: "visibility only" };

function modeForWorkload(id) {
  const rec = state.recs.find((r) => r.target === id);
  return rec ? modeOf(rec.status).key : null;
}

// ---------- routing ----------
const VIEWS = {
  overview: ["Monitor", "Dashboard"],
  graph: ["Monitor", "Service graph"],
  flows: ["Monitor", "Flow matrix"],
  policies: ["Protect", "Policy board"],
  attack: ["Validate", "Attack simulation"],
  audit: ["Govern", "Audit log"],
};

function currentView() {
  const v = location.hash.replace(/^#\/?/, "").split("/")[0];
  return VIEWS[v] ? v : "overview";
}

function showView() {
  const view = currentView();
  document.querySelectorAll("section.view").forEach((s) => (s.hidden = s.dataset.view !== view));
  document.querySelectorAll(".sn-nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === view));
  $("page-title").textContent = VIEWS[view][1];
  document.title = `${VIEWS[view][1]} · Heracross`;
  window.scrollTo(0, 0);
  // Pages that show a changing record refresh when opened.
  if (view === "audit" && state.me) loadAudit().catch(() => {});
  if (view === "overview" && state.me) loadBusiness();
}

function toLogin() {
  location.replace(`/login?next=${encodeURIComponent(location.pathname + location.search)}`);
}

async function api(path, options = {}) {
  let res;
  try {
    res = await fetch(path, options);
  } catch (_) {
    throw new Error("Can't reach the Heracross backend. Start it with scripts\\start.ps1 and keep that window open.");
  }
  if (res.status === 401) {
    // Session expired or signed out elsewhere.
    toLogin();
    throw new Error("Signed out. Redirecting to the sign-in page…");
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
    kpi(`${reachable}/${flows.length}`, "Open connections") +
    kpi(intended, "Allowed by intent", "good") +
    kpi(risky, "Unintended, still open", risky ? "bad" : "good") +
    kpi(serious, "Critical or high risks", serious ? "bad" : "good") +
    kpi(worst.direct_score, `Largest blast radius · ${short(worst.source)}`, worst.direct_score > 5 ? "warn" : "good");
}

// ---------- business health (canary transaction) ----------
const BIZ_STEPS = [
  ["open portal", "Open the employee portal"],
  ["sign in", "Sign in"],
  ["load home", "Verify the session"],
  ["load directory", "Load the staff directory"],
];

function bizStepsHtml(h) {
  // Steps before the failing one passed; later ones never ran.
  let idx = BIZ_STEPS.findIndex(([k]) => k === h.step);
  if (idx < 0) idx = 0;
  return `<ul class="biz-steps">${BIZ_STEPS.map(([, label], i) => {
    const cls = h.ok || i < idx ? "" : i === idx ? "fail" : "skip";
    return `<li class="${cls}">${esc(label)}</li>`;
  }).join("")}</ul>`;
}

function renderBusiness(h) {
  const badge = $("biz-badge");
  badge.className = `badge ${h.ok ? "good" : "bad"}`;
  badge.textContent = h.ok ? "Business OK" : "Business failing";
  $("ov-business").innerHTML = h.ok
    ? `<div class="biz-big"><b class="ok">Healthy</b></div>
       <p class="hint" style="margin:0">An employee can sign in and use the Acme portal. Checked ${esc(when(h.at))}.</p>`
    : `<div class="biz-big"><b class="bad">Failing</b></div>
       ${bizStepsHtml(h)}
       <p class="hint" style="margin:0">${esc(cap(h.detail))}.</p>`;
}

async function loadBusiness(refresh = false) {
  try {
    if (refresh) $("biz-refresh").disabled = true;
    state.business = await api(`/business/health${refresh ? "?refresh=true" : ""}`);
    renderBusiness(state.business);
  } catch (_) {
  } finally {
    $("biz-refresh").disabled = false;
  }
}

function checkRow(label, c) {
  return `<tr><td>${esc(label)}</td><td class="res ${c.ok ? "ok" : "bad"}">${c.ok ? "OK" : "FAIL"}</td><td>${esc(c.ok ? c.detail : `${c.step}: ${c.detail}`)}</td><td class="ms">${c.ms} ms</td></tr>`;
}

function renderCanary(c) {
  if (!c) {
    $("wb-canary").innerHTML = `<p class="empty">Not guarded yet. After every enforcement Heracross signs in to the Acme portal as a real employee; if the business breaks because of the new policy, it rolls the policy back by itself.</p>`;
    return;
  }
  const head = {
    passed: ["✓", "Passed: the business still works"],
    rolled_back: ["↺", "Rolled back automatically"],
    skipped: ["!", "Skipped: the business was already failing"],
  }[c.status];
  const rows = [checkRow("before", c.baseline), ...c.checks.map((x, i) => checkRow(`after #${i + 1}`, x))];
  if (c.status === "rolled_back") rows.push(checkRow("after undo", c.recovery));
  $("wb-canary").innerHTML = `<div class="canary ${esc(c.status)}">
      <div class="canary-head"><span>${head[0]}</span>${esc(head[1])}</div>
      <p>${esc(c.reason)}${c.status === "rolled_back" ? ` Undone in ${c.rollback_ms} ms; business ${c.recovered ? "recovered" : "still failing"}.` : ""}</p>
      <table class="checks">${rows.join("")}</table>
      <p class="hint" style="margin:.5rem 0 0">${esc(new Date(c.at).toLocaleString())} · recorded in the audit chain as <code>canary_${esc(c.status)}</code></p>
    </div>`;
}

function canaryNotice(rec, c) {
  if (!c) return null;
  if (c.status === "rolled_back") {
    return `<div class="notice bad"><span class="n-ico">↺</span><div><b>The canary guard rolled this policy back.</b>${esc(c.reason)} Undone in ${c.rollback_ms} ms; the business ${c.recovered ? "is healthy again" : "is still failing"}.</div></div>`;
  }
  if (c.status === "passed") {
    return `<div class="notice good"><span class="n-ico">✓</span><div><b>Enforced, and the business still works.</b>${esc(c.reason)}</div></div>`;
  }
  return `<div class="notice warn"><span class="n-ico">!</span><div><b>Enforced without a canary verdict.</b>${esc(c.reason)}</div></div>`;
}

// ---------- lab scenarios ----------
async function loadLab() {
  try {
    state.lab = await api("/lab/scenarios");
  } catch (_) {
    return;
  }
  const active = state.lab.filter((s) => s.active);
  const banner = $("lab-banner");
  banner.hidden = !active.length;
  banner.innerHTML = active
    .map((s) => `<strong>Lab scenario active: ${esc(s.title)}.</strong> ${esc(plain(s.summary))} Policies generated now can break the business; the canary guard is the safety net. <a href="#/policies">Policy board</a>`)
    .join("<br>");
  $("lab-scenarios").innerHTML = state.lab
    .map((s) => `<div class="scenario ${s.active ? "on" : ""}">
        <div>
          <h4>${esc(s.title)} ${s.active ? '<span class="pill-on">on</span>' : ""}</h4>
          <p>${esc(plain(s.summary))}</p>
          <p class="how">${esc(plain(s.how))}</p>
        </div>
        ${isAdmin()
          ? `<button class="btn ${s.active ? "btn-secondary" : "btn-violet"} btn-sm" data-scenario="${esc(s.name)}" data-on="${s.active ? "false" : "true"}">${s.active ? "Turn off" : "Turn on"}</button>`
          : '<span class="hint" style="margin:0">admin only</span>'}
      </div>`)
    .join("");
  $("lab-scenarios").querySelectorAll("[data-scenario]").forEach((btn) =>
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        await api(`/lab/scenarios/${btn.dataset.scenario}?on=${btn.dataset.on}`, { method: "POST" });
      } catch (e) {
        alert(e.message);
      }
      await loadLab();
      loadAll().catch((e) => showLoadError(e.message));
    })
  );
}

// ---------- dashboard overview ----------
function renderOverview() {
  const counts = { enforced: 0, staged: 0, visibility: 0 };
  state.recs.forEach((r) => counts[modeOf(r.status).key]++);
  const total = state.recs.length || 1;
  const pct = (n) => `${(n / total) * 100}%`;
  $("ov-coverage").innerHTML = state.recs.length
    ? `<div class="cov-bar" title="share of exposed workloads in each mode">
        <span class="cov-enforced" style="width:${pct(counts.enforced)}"></span>
        <span class="cov-staged" style="width:${pct(counts.staged)}"></span>
        <span class="cov-visibility" style="width:${pct(counts.visibility)}"></span>
      </div>
      <div class="cov-list">
        <div class="cov-item"><b class="ok">${counts.enforced}</b><span>Enforced</span></div>
        <div class="cov-item"><b style="color:var(--accent)">${counts.staged}</b><span>Staged</span></div>
        <div class="cov-item"><b style="color:var(--amber)">${counts.visibility}</b><span>Visibility only</span></div>
      </div>
      <p class="hint" style="margin:.8rem 0 0">${counts.enforced} of ${state.recs.length} exposed workloads are protected.</p>`
    : `<p class="empty">No workload receives unintended traffic.</p>`;

  const top = state.risks.slice(0, 5);
  $("ov-findings").innerHTML = top.length
    ? `<div class="table-wrap"><table class="data"><thead><tr><th>Connection</th><th>Risk</th><th>Why it matters</th><th>Policy</th></tr></thead><tbody>${top
        .map((f) => {
          const rec = state.recs.find((r) => r.target === f.target);
          const m = rec ? modeOf(rec.status) : null;
          return `<tr><td class="mono">${esc(short(f.source))} → ${esc(short(f.target))}:${f.port}</td>
            <td><span class="sev sev-${esc(f.severity)}">${esc(cap(f.severity))}</span></td>
            <td>${esc(cap(plain(f.factors[0]?.explanation)))}</td>
            <td>${m ? `<span class="status st-${esc(rec.status)}">${esc(m.label)}</span>` : "—"}</td></tr>`;
        })
        .join("")}</tbody></table></div>`
    : `<p class="empty">No open findings. Every reachable flow is declared intent.</p>`;

  renderOverviewAttack();
}

// ---------- guardrails ----------
const route = (hops) => hops.map(short).join(" → ");

function guardCell(c, achievable = true) {
  if (!achievable) return `<span class="status st-rejected" title="No policy can satisfy this rule without blocking a declared flow">Conflicts with intent</span>`;
  return c.passed ? `<span class="guard-ok">Holds</span>` : `<span class="guard-bad">Violated</span>`;
}

function renderGuardrails() {
  const g = state.guardrails;
  if (!g) return;
  if (!g.total) {
    $("guard-summary").textContent = "No guardrails declared. Add rules to cluster/guardrails.yaml.";
    $("ov-guardrails").innerHTML = "";
    return;
  }
  $("guard-summary").textContent =
    g.passing === g.total
      ? `All ${g.total} hold, proven against live reachability.`
      : `${g.passing} of ${g.total} hold now · ${g.passing_after_plan} of ${g.total} predicted with every recommended policy enforced.`;
  const recTarget = (id) => short(state.recs.find((r) => r.id === id)?.target || id);
  $("ov-guardrails").innerHTML = `<div class="table-wrap"><table class="data guard-table"><thead><tr><th>Rule</th><th>Now</th><th>After plan</th><th>Evidence</th></tr></thead><tbody>${g.rules
    .map((r) => {
      const ev = r.now.passed
        ? `<span class="dim">No route breaks it</span>`
        : `<span class="mono">${r.now.evidence.map((h) => esc(route(h))).join("<br>")}</span>${
            r.fixed_by.length ? `<div class="hint">Closed by the ${esc(r.fixed_by.map(recTarget).join(" or "))} policy</div>` : `<div class="hint">Needs several policies together</div>`
          }`;
      return `<tr><td><b>${esc(r.title)}</b><div class="hint">${esc(r.why)}</div></td>
        <td>${guardCell(r.now, r.achievable.passed)}</td>
        <td>${r.after_plan ? guardCell(r.after_plan, r.achievable.passed) : "—"}</td>
        <td>${ev}</td></tr>`;
    })
    .join("")}</tbody></table></div>`;
}

async function loadGuardrails() {
  try {
    state.guardrails = await api("/guardrails");
  } catch (e) {
    $("ov-guardrails").innerHTML = `<p class="empty">Guardrails unavailable: ${esc(e.message)}</p>`;
    return;
  }
  renderGuardrails();
}

function guardrailTitle(id) {
  return state.guardrails?.rules.find((r) => r.id === id)?.title || id;
}

function renderOverviewAttack() {
  const s = state.lastStory;
  if (!s) {
    $("ov-attack").innerHTML = `<p class="empty">No attack simulation has run yet. <a href="#/attack">Run the attack story</a> to validate the current policies.</p>`;
    return;
  }
  const [cls, text] = { breach: ["bad", "Breach"], partial: ["warn", "Partial exposure"], contained: ["good", "Contained"] }[s.outcome];
  $("ov-attack").innerHTML = `<div class="ov-attack"><p class="big ${cls}">${esc(text)}</p>
    <dl>
      <dt>Attacker started at</dt><dd>${esc(short(s.foothold))}</dd>
      <dt>Data reached</dt><dd>${s.sensitive_reached.length ? s.sensitive_reached.map((t) => `<span class="bad">${esc(short(t))}</span>`).join(", ") : '<span class="ok">None</span>'}</dd>
      <dt>Stopped by</dt><dd>${s.broken_by.length ? esc(s.broken_by.map(policyTarget).join(", ") + " policies") : "—"}</dd>
      <dt>Business</dt><dd>${s.business_working === s.business_total ? "Unaffected" : `${s.business_working} of ${s.business_total} flows working`}</dd>
      <dt>Last run</dt><dd>${esc(when(s.finished_at))}</dd>
    </dl></div>`;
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
    ["ok", "#3f9d70"], ["risk", "#f2555a"], ["denied", "#3a3a42"], ["external", "#3f9d70"], ["broken", "#f1a10d"],
  ]
    .map(([n, c]) => `<marker id="m-${n}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="${c}"/></marker>`)
    .join("");

  const zoneRects = zones
    .map((z, i) => `<rect class="zone-bg" x="${colX(i) - 82}" y="22" width="164" height="${H - 34}" rx="10"/>
      <text class="zone-label" x="${colX(i)}" y="44" text-anchor="middle">${esc(zoneName(z.zone))}</text>`)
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

  const nodeFor = (id, label, sub, cls, sensitivity) => {
    const p = pos[id];
    const title = id === "internet" ? "internet" : `${id} · ${MODE_TITLE[modeForWorkload(id)] || "no inbound exposure"}`;
    return `<g class="node ${cls}" data-id="${esc(id)}" transform="translate(${p.x},${p.y})"><title>${esc(title)}</title>
      <circle class="ring" r="${R + 6}"/>
      <circle class="core" r="${R}"/>
      <text class="name" dy="4">${esc(label)}</text>
      ${sub ? `<text class="sub" dy="${R + 15}">${esc(sub)}</text>` : ""}
      ${cls.includes("exposed") ? `<circle class="exposed" cx="${R - 4}" cy="${-R + 4}" r="5"/>` : ""}
      ${sensitivity && sensitivity !== "low" ? `<circle class="sensdot ${sensitivity}" cx="${-R + 4}" cy="${-R + 4}" r="5"/>` : ""}
    </g>`;
  };

  const nodes =
    nodeFor("internet", "net", "internet", reached ? "dim" : "") +
    state.snapshot.discovery.workloads
      .map((w) => {
        const mode = modeForWorkload(w.id);
        let cls = `sens-${w.sensitivity}${w.internet_exposed ? " exposed" : ""}${mode ? ` mode-${mode}` : ""}`;
        if (cr) {
          if (w.id === cr.source) cls += " compromised";
          else if (direct.has(w.id)) cls += " hit-direct";
          else if (transitive.has(w.id)) cls += " hit-transitive";
          else cls += " dim";
        }
        const sub = w.sensitivity !== "low" ? `${w.sensitivity} sensitivity` : w.internet_exposed ? "internet-facing" : "";
        return nodeFor(w.id, w.name, sub, cls, w.sensitivity);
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
    state.snapshot.discovery.workloads.map((w) => `<option value="${esc(w.id)}">${esc(w.name || short(w.id))}${w.internet_exposed ? " (internet-facing)" : ""}</option>`).join("");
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

// ---------- policy board ----------
function renderRecs() {
  const pending = state.recs.filter((r) => r.status === "pending").length;
  $("nav-pending").hidden = !pending;
  $("nav-pending").textContent = pending;
  if (!state.recs.length) {
    $("recs").innerHTML = `<p class="empty" style="padding:1rem">No recommendations: no workload receives unintended traffic.</p>`;
    return;
  }
  const zoneOf = (id) => state.snapshot?.discovery.workloads.find((w) => w.id === id)?.zone || "";
  const rows = state.recs
    .map((r) => {
      const m = { ...modeOf(r.status) };
      if (r.status === "rolled_back" && r.decided_by === "canary-guard") m.note = "rolled back by the canary guard";
      const note = ["rolled_back", "rejected"].includes(r.status) ? m.note : "";
      return `<tr class="rec ${r.id === state.selected ? "selected" : ""}" data-id="${esc(r.id)}">
        <td><span class="rec-target">${esc(short(r.target))}</span><span class="rec-sub">${esc(zoneName(zoneOf(r.target)))} zone</span></td>
        <td><span class="status st-${esc(r.status)}">${esc(m.label)}</span>${note ? `<span class="mode-label">${esc(cap(note))}</span>` : ""}</td>
        <td><span class="sev sev-${esc(r.max_severity)}">${esc(cap(r.max_severity))}</span></td>
        <td>${r.blocks.map((b) => `<span class="chip red">${esc(short(b))}</span>`).join(" ")}</td>
        <td>${esc(r.allow.map((a) => short(a.source)).filter((v, i, all) => all.indexOf(v) === i).join(", ")) || "—"}</td>
        <td>${r.decided_by ? `${esc(r.decided_by)}<span class="rec-sub">${esc(r.decided_at ? when(r.decided_at) : "")}</span>` : '<span class="rec-sub">—</span>'}</td>
      </tr>`;
    })
    .join("");
  $("recs").innerHTML = `<table class="data board">
    <thead><tr><th>Workload</th><th>Status</th><th>Risk</th><th>Blocks</th><th>Allows only</th><th>Decided by</th></tr></thead>
    <tbody>${rows}</tbody></table>`;
  $("recs").querySelectorAll(".rec").forEach((el) => {
    if (state.busy) el.classList.add("locked");
    el.addEventListener("click", () => {
      if (state.busy) return;
      openWorkbench(el.dataset.id);
      $("workbench").scrollIntoView({ behavior: "smooth", block: "start" });
    });
  });
}

// ---------- workbench ----------
let progressTimer = null;

function progress(text) {
  clearInterval(progressTimer);
  progressTimer = null;
  $("wb-progress").hidden = !text;
  if (!text) {
    $("wb-progress").textContent = "";
    return;
  }
  // A ticking clock, so a long enforcement never looks like a dead click.
  const started = Date.now();
  const paint = () => {
    $("wb-progress").innerHTML = `${esc(text)}<span class="elapsed">${Math.floor((Date.now() - started) / 1000)}s</span>`;
  };
  paint();
  progressTimer = setInterval(paint, 500);
}

function actionButtons(rec) {
  const b = (action, label, cls, busy) => `<button class="btn btn-sm ${cls}" data-act="${action}" data-busy="${busy || ""}">${label}</button>`;
  const out = [];
  if (isAdmin()) {
    if (["pending", "rejected", "rolled_back"].includes(rec.status)) {
      out.push(b("approve-and-enforce", "Approve &amp; enforce", "btn-enforce", "Enforcing…"));
      out.push(b("approve", "Approve only", "btn-ghost", "Approving…"));
    }
    if (rec.status === "approved") out.push(b("enforce", "Enforce", "btn-enforce", "Enforcing…"));
    if (["pending", "approved"].includes(rec.status)) out.push(b("reject", "Reject", "btn-reject", "Rejecting…"));
    if (rec.status === "enforced") out.push(b("rollback", "Roll back", "btn-rollback", "Rolling back…"));
  } else if (state.me) {
    out.push(`<span class="hint" style="margin:0">Analyst: read-only. An admin approves and enforces.</span>`);
  }
  out.push(b("report", "Evidence report", "btn-ghost"));
  return out.join("");
}

function lockActions(clicked) {
  state.busy = true;
  $("wb-actions").querySelectorAll("button").forEach((btn) => (btn.disabled = true));
  if (clicked) clicked.classList.add("busy");
  document.querySelectorAll(".rec").forEach((el) => el.classList.add("locked"));
}

function unlockActions() {
  state.busy = false;
  document.querySelectorAll(".rec.locked").forEach((el) => el.classList.remove("locked"));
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

function guardrailLine(g) {
  if (!g) return "";
  const list = (ids, cls) => ids.map((id) => `<span class="chip ${cls}">${esc(guardrailTitle(id))}</span>`).join("");
  return `<div class="hint">Guardrails</div><div class="chips">${
    list(g.breaks, "red") + list(g.fixes, "green") || '<span class="empty">no guardrail changes state</span>'
  }</div>${g.breaks.length ? '<p class="unsafe">✕ Would violate a guardrail that holds today. Heracross will refuse to enforce it.</p>' : ""}`;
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
    ${guardrailLine(w.guardrails)}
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
  $("wb-subtitle").textContent = `${rec.action} · mode: ${modeOf(rec.status).label} (${modeOf(rec.status).note})${rec.decided_by ? ` · by ${rec.decided_by}` : ""}`;
  $("wb-actions").innerHTML = actionButtons(rec);
  $("wb-actions").querySelectorAll("[data-act]").forEach((btn) => {
    btn.disabled = state.busy && btn.dataset.act !== "report";
    btn.addEventListener("click", () => act(rec, btn.dataset.act, btn));
  });
  $("wb-ai-source").textContent = "";
  $("wb-advice").innerHTML = `<button class="btn btn-ghost btn-sm" id="wb-advice-btn">Explain this recommendation</button>`;
  $("wb-advice-btn").addEventListener("click", () => explain(rec.id));
  renderFindings(rec);
  $("wb-whatif").innerHTML = `<p class="empty">Simulating…</p>`;
  $("wb-verdict").innerHTML = "";
  $("wb-canary").innerHTML = "";
  const notice = state.notice && state.notice.rec === id ? state.notice.html : null;
  $("wb-notice").hidden = !notice;
  $("wb-notice").innerHTML = notice || "";
  const [w, v, c] = await Promise.all([
    api(`/recommendations/${id}/whatif`),
    api(`/recommendations/${id}/verdict`),
    api(`/recommendations/${id}/canary`),
  ]);
  if (state.selected !== id) return;
  renderWhatIf(rec, w);
  renderVerdict(v);
  renderCanary(c);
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

const CONFIRM = {
  "approve-and-enforce": (rec, who) =>
    `Approve and enforce the least-privilege ingress policy on ${rec.target} as ${who}?\n\n` +
    `Both steps are recorded under your account. Heracross captures a baseline, applies the NetworkPolicy to the live cluster, and re-tests every flow.`,
  enforce: (rec, who) =>
    `Apply the least-privilege ingress policy to ${rec.target} as ${who}?\n\nHeracross will capture a baseline, apply the NetworkPolicy to the live cluster, and re-test every flow.`,
  rollback: (rec, who) => `Roll back the policy on ${rec.target} as ${who}?\n\nThe blocked flows will become reachable again.`,
};

const PROGRESS = {
  "approve-and-enforce": "Approving → baseline (network + Acme sign-in) → applying NetworkPolicy → re-probing all flows → canary: is the business still working?",
  enforce: "Baseline (network + Acme sign-in) → applying NetworkPolicy → re-probing all flows → canary: is the business still working?",
  rollback: "Rolling back the policy…",
  approve: "Recording approval…",
  reject: "Recording rejection…",
};

async function act(rec, action, button) {
  if (action === "report") {
    window.open(`/recommendations/${rec.id}/report`, "_blank", "noopener");
    return;
  }
  // The first click wins. Later clicks while a change is running are ignored
  // here, and refused by the server's change lock if one ever got through.
  if (state.busy) return;
  const ask = CONFIRM[action];
  if (ask && !confirm(ask(rec, state.me.username))) return;

  lockActions(button);
  // A previous result for this policy must not linger while a new one runs.
  state.notice = null;
  $("wb-notice").hidden = true;
  $("wb-notice").innerHTML = "";
  progress(PROGRESS[action]);
  let failed = null;
  let result = null;
  try {
    result = await api(`/recommendations/${rec.id}/${action}`, { method: "POST" });
  } catch (e) {
    failed = e.message;
  } finally {
    progress("");
    unlockActions();
  }
  if (failed) alert(failed);
  const notice = canaryNotice(rec, result && result.canary);
  state.notice = notice ? { rec: rec.id, html: notice } : null;
  if (result && result.canary) loadBusiness();

  // Show the new status straight away from the cheap list, then refresh the
  // graph, matrix and attack paths (a full re-probe) in the background.
  try {
    state.recs = await api("/recommendations?refresh=false");
    renderRecs();
    await openWorkbench(rec.id);
  } catch (e) {
    alert(e.message);
  }
  const changedCluster = ["enforce", "approve-and-enforce", "rollback"].includes(action);
  loadAll(changedCluster).catch((e) => showLoadError(e.message));
}

// ---------- audit ----------
async function loadAudit() {
  const [events, chain] = await Promise.all([api("/audit/events"), api("/audit/verify")]);
  const badge = $("chain-badge");
  badge.className = `badge ${chain.valid ? "good" : "bad"}`;
  badge.textContent = chain.valid ? "Audit verified" : "Audit tampered";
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
      const tidy = (m) => cap(plain(m).replace(/\s*\(score \d+\)/, "").replace(/^new /i, ""));
      banner.innerHTML = `<strong>Drift detected.</strong> The cluster no longer matches what was enforced or approved.
        <ul>${d.alerts.map((a) => `<li>${esc(tidy(a.message))}</li>`).join("")}</ul>`;
    } else {
      banner.hidden = true;
    }
  } catch (_) {}
}

async function loadAdvisorStatus() {
  const s = await api("/advisor/status");
  const b = $("ai-badge");
  b.className = `badge ${s.reachable && s.model_present ? "info" : ""}`;
  b.textContent = s.reachable && s.model_present ? `AI advisor · ${s.model}` : "AI offline · template explanations";
}

// ---------- load ----------
async function loadAll(refresh = false) {
  $("probe-meta").textContent = "Refreshing…";
  state.snapshot = await api(`/snapshot${refresh ? "?refresh=true" : ""}`);
  [state.risks, state.recs, state.radius] = await Promise.all([api("/risks"), api("/recommendations"), api("/attack-paths")]);
  const s = state.snapshot;
  $("probe-meta").textContent = "Refresh";
  $("refresh-btn").title = `Last checked ${ago(s.generated_at)}: ${s.flows.filter((f) => f.reachable !== null).length} connections in ${(s.duration_ms / 1000).toFixed(1)} s`;
  renderKpis();
  populateCompromiseSelect();
  renderMatrix();
  renderRecs();
  renderOverview();
  if (state.compromise) await selectCompromise(state.compromise);
  else renderTopology();
  await loadFootholds();
  await Promise.all([loadAudit(), loadDrift(), loadLastAttack(), loadLab(), loadGuardrails()]);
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
      .map((f) => `<option value="${esc(f.workload)}" ${f.live_recon ? "" : "disabled"} title="${esc(f.reason)}">${esc(short(f.workload))}${f.live_recon ? "" : " (unavailable)"}</option>`)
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

// ---------- attack story ----------
const STORY_STAGES = [
  { id: "recon", name: "Reconnaissance", goal: "Find a way in from the internet" },
  { id: "initial_access", name: "Initial access", goal: "Get a foothold (assumed, not performed)" },
  { id: "discovery", name: "Internal discovery", goal: "Map what the foothold can talk to" },
  { id: "lateral", name: "Lateral movement", goal: "Reach the sensitive data stores" },
  { id: "impact", name: "Impact", goal: "Take the data" },
];
const STAGE_LABEL = {
  pending: "waiting", running: "in progress…", done: "done", assumed: "assumed",
  succeeded: "attacker succeeds", partial: "partly succeeds", blocked: "blocked", prevented: "prevented",
};
let storySource = null;
let storyQueue = [];
let storyPlaying = false;

function renderStoryStages(stages = STORY_STAGES) {
  $("story-stages").innerHTML = stages
    .map((s) => `<li class="story-stage st-pending" id="stage-${esc(s.id)}">
        <span class="s-name">${esc(s.name)}</span>${esc(s.goal)}
        <span class="s-status">${STAGE_LABEL.pending}</span><span class="s-head"></span></li>`)
    .join("");
}

function setStage(id, status, headline) {
  const el = $(`stage-${id}`);
  if (!el) return;
  el.className = `story-stage st-${status}`;
  el.querySelector(".s-status").textContent = STAGE_LABEL[status] || status;
  if (headline) el.querySelector(".s-head").textContent = headline;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function typeLine(msg) {
  const term = $("story-terminal");
  const line = document.createElement("div");
  const tone = msg.tone ? ` t-${msg.tone}` : "";
  line.className = msg.kind === "cmd" ? "t-cmd" : msg.kind === "comment" ? "t-comment" : `t-out${tone}`;
  term.appendChild(line);
  if (msg.kind === "cmd") {
    // Type commands out so an audience can follow what is being run.
    const caret = document.createElement("span");
    caret.className = "caret";
    caret.innerHTML = "&nbsp;";
    for (let i = 1; i <= msg.text.length; i++) {
      line.textContent = msg.text.slice(0, i);
      line.appendChild(caret);
      term.scrollTop = term.scrollHeight;
      await sleep(14);
    }
    caret.remove();
  } else {
    line.textContent = msg.text;
    await sleep(msg.kind === "comment" ? 220 : 120);
  }
  term.scrollTop = term.scrollHeight;
}

function renderStoryVerdict(s, business) {
  const outcome = {
    breach: ["bad", "Breach: the attacker reaches sensitive data"],
    partial: ["warn", "Partial: some sensitive data is still reachable"],
    contained: ["good", "Contained: the attack chain is broken"],
  }[s.outcome];
  const prev = state.storyPrevious;
  const compare =
    prev && prev.outcome !== s.outcome
      ? `<dt>Before</dt><dd>${esc(cap(prev.outcome))} → now <b>${esc(s.outcome)}</b></dd>`
      : "";
  const biz = business || { working: s.business_working, total: s.business_total, broken: [] };
  $("story-verdict").innerHTML = `
    <p class="big ${outcome[0]}">${esc(outcome[1])}</p>
    <dl>
      <dt>Attacker started at</dt><dd>${esc(short(s.foothold))}</dd>
      <dt>Stopped at</dt><dd>${s.chain_broken_at ? "Lateral movement" : '<span class="bad">Not stopped</span>'}</dd>
      <dt>Stopped by</dt><dd>${s.broken_by.length ? esc(s.broken_by.map(policyTarget).join(", ") + " policies") : "—"}</dd>
      <dt>Data reached</dt><dd>${s.sensitive_reached.length ? s.sensitive_reached.map((t) => `<span class="bad">${esc(short(t))}</span>`).join(", ") : '<span class="ok">None</span>'}</dd>
      <dt>Business</dt><dd><span class="${biz.working === biz.total ? "ok" : "bad"}">${biz.working === biz.total ? "Unaffected" : `${biz.working} of ${biz.total} flows working`}</span>${biz.broken && biz.broken.length ? ` (broken: ${esc(biz.broken.join(", "))})` : ""}</dd>
      ${compare}
    </dl>
    ${s.outcome !== "contained" ? '<p class="hint" style="margin:.7rem 0 0">Next: approve and enforce the matching policy on the Policy board, then run this again.</p>' : ""}`;
}

async function playStory() {
  if (storyPlaying) return;
  storyPlaying = true;
  let business = null;
  while (storyQueue.length) {
    const msg = storyQueue.shift();
    if (msg.event === "start") {
      state.storyPrevious = msg.previous;
      renderStoryStages(msg.stages);
    } else if (msg.event === "stage") {
      setStage(msg.id, msg.status, msg.headline);
      if (msg.status !== "running") await sleep(350);
    } else if (msg.event === "line") {
      await typeLine(msg);
    } else if (msg.event === "business") {
      business = msg;
    } else if (msg.event === "summary") {
      renderStoryVerdict(msg, business);
      state.lastStory = msg;
      renderOverviewAttack();
      finishStory();
      loadAudit().catch(() => {});
      loadLastAttack();
    } else if (msg.event === "error") {
      await typeLine({ kind: "out", tone: "bad", text: msg.detail });
      finishStory();
    }
  }
  storyPlaying = false;
}

function runStory() {
  if (storySource) storySource.close();
  const btn = $("story-btn");
  btn.disabled = true;
  btn.classList.add("running");
  btn.innerHTML = "Running&hellip;";
  storyQueue = [];
  $("story-terminal").innerHTML = "";
  $("story-verdict").innerHTML = '<p class="empty">Story in progress…</p>';
  renderStoryStages();
  let gotAny = false;
  storySource = new EventSource(`/attack/story/stream?foothold=${encodeURIComponent(attackFoothold())}`);
  storySource.onmessage = (ev) => {
    gotAny = true;
    const msg = JSON.parse(ev.data);
    storyQueue.push(msg);
    if (msg.event === "summary" || msg.event === "error") {
      storySource.close();
      storySource = null;
    }
    playStory();
  };
  storySource.onerror = () => {
    if (storySource) storySource.close();
    storySource = null;
    if (!gotAny) {
      storyQueue.push({ event: "error", detail: "Couldn't reach the attack-story stream. Is the backend running?" });
      playStory();
    }
  };
}

function finishStory() {
  const btn = $("story-btn");
  btn.disabled = false;
  btn.classList.remove("running");
  btn.innerHTML = "&#9654; Run attack story";
}

// A failed load used to leave the page silently empty. Say what's wrong and
// keep retrying, so the dashboard recovers by itself once the cluster is up.
const RETRY_MS = 10000;

function showLoadError(message) {
  $("probe-meta").textContent = "Retry";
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

async function loadMe() {
  state.me = await api("/auth/me");
  $("whoami-initial").textContent = state.me.username.slice(0, 1);
  $("whoami-name").textContent = state.me.username;
  $("whoami-role").textContent = state.me.role;
  $("whoami-role").className = `role-chip ${state.me.role}`;
}

async function init() {
  showView();
  window.addEventListener("hashchange", showView);
  try {
    await loadMe();
  } catch (e) {
    if (e.message.startsWith("Signed out")) return; // already redirecting to sign-in
    showLoadError(e.message);
    setTimeout(init, RETRY_MS);
    return;
  }
  $("logout-btn").addEventListener("click", async () => {
    try {
      await fetch("/auth/logout", { method: "POST" });
    } finally {
      location.replace("/login");
    }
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
  $("story-btn").addEventListener("click", runStory);
  renderStoryStages();
  api(`/attack/story/last?foothold=${encodeURIComponent(attackFoothold())}`)
    .then((s) => {
      if (s) {
        state.lastStory = s;
        renderOverviewAttack();
      }
    })
    .catch(() => {});
  $("attack-foothold").addEventListener("change", () => {
    updateIncidentLink();
    $("attack-summary").innerHTML = "";
    $("attack-timeline").innerHTML = `<p class="empty">No recon run yet from this foothold.</p>`;
    loadLastAttack();
  });
  boot();
  loadBusiness();
  $("biz-refresh").addEventListener("click", () => loadBusiness(true));
  setInterval(() => loadBusiness(), 30000);
  loadAdvisorStatus().catch(() => {});
  setInterval(() => loadDrift(), 15000);
  setInterval(() => loadAdvisorStatus().catch(() => {}), 60000);
}

init();
