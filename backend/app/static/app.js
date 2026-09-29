const NAMESPACE = "heracross-lab";
let selectedRecId = null;

async function api(path, options) {
  const res = await fetch(path, options);
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || `${res.status} ${res.statusText}`);
  }
  return res.status === 204 ? null : res.json();
}

function applyEdgeColors(edges) {
  for (const edge of edges) {
    const line = document.getElementById(`edge-${edge.source}-${edge.target}`);
    if (!line) continue;
    line.classList.remove("edge-reachable", "edge-blocked");
    if (edge.reachable === true) {
      line.classList.add("edge-reachable");
      line.setAttribute("marker-end", "url(#arrow-green)");
    } else if (edge.reachable === false) {
      line.classList.add("edge-blocked");
      line.setAttribute("marker-end", "url(#arrow-red)");
    }
  }
}

async function loadGraph() {
  const graph = await api(`/graph?namespace=${NAMESPACE}`);
  applyEdgeColors(graph.edges);
}

function scoreBadge(score) {
  return `<span class="badge badge-score">score ${score}</span>`;
}

async function loadRisks() {
  const el = document.getElementById("risks-list");
  const risks = await api(`/risks?namespace=${NAMESPACE}`);
  if (risks.length === 0) {
    el.innerHTML = `<p class="empty">No risky paths currently detected.</p>`;
    return;
  }
  el.innerHTML = risks
    .map(
      (r) => `
      <div class="card">
        <div class="card-title">
          <strong>${r.source} &rarr; ${r.target}</strong>
          ${scoreBadge(r.score)}
        </div>
        <ul class="reasons">${r.reasons.map((reason) => `<li>${reason}</li>`).join("")}</ul>
      </div>`
    )
    .join("");
}

function statusBadge(status) {
  const map = {
    pending: "badge-pending",
    approved: "badge-approved",
    rejected: "badge-rejected",
    enforced: "badge-enforced",
  };
  return `<span class="badge ${map[status] || ""}">${status}</span>`;
}

function renderRecommendationCard(rec) {
  const isSelected = rec.id === selectedRecId;
  const decidedLine = rec.decided_by
    ? `<p class="hint">decided by <strong>${rec.decided_by}</strong> at ${new Date(rec.decided_at).toLocaleString()}</p>`
    : "";

  const actions = [];
  if (rec.status === "pending") {
    actions.push(`<button class="btn btn-approve btn-sm" data-action="approve" data-id="${rec.id}">Approve</button>`);
    actions.push(`<button class="btn btn-reject btn-sm" data-action="reject" data-id="${rec.id}">Reject</button>`);
  }
  actions.push(`<button class="btn btn-ghost btn-sm" data-action="preview" data-id="${rec.id}">Preview policy</button>`);
  if (rec.status === "approved") {
    actions.push(`<button class="btn btn-sm" data-action="enforce" data-id="${rec.id}">Enforce</button>`);
  }

  return `
    <div class="card ${isSelected ? "card-selected" : ""}" data-card-id="${rec.id}">
      <div class="card-title">
        <strong>${rec.source} &rarr; ${rec.target}</strong>
        ${statusBadge(rec.status)}
      </div>
      <p class="action-text">${rec.action}</p>
      <ul class="reasons">${rec.reasons.map((r) => `<li>${r}</li>`).join("")}</ul>
      ${decidedLine}
      <div class="card-actions">${actions.join("")}</div>
    </div>`;
}

async function loadRecommendations() {
  const el = document.getElementById("recommendations-list");
  const recs = await api(`/recommendations?namespace=${NAMESPACE}`);
  if (recs.length === 0) {
    el.innerHTML = `<p class="empty">No recommendations yet &mdash; none of the current paths crossed the risk threshold.</p>`;
    return;
  }
  el.innerHTML = recs.map(renderRecommendationCard).join("");

  if (!selectedRecId && recs.length > 0) {
    selectRecommendation(recs[0].id);
  }

  el.querySelectorAll("[data-action]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const { action, id } = btn.dataset;
      selectRecommendation(id);
      try {
        if (action === "preview") {
          // Preview doesn't change any stored state, so there's nothing
          // else to refresh -- avoids piling extra live-probe calls on
          // top of the ones selectRecommendation() already kicked off.
          await previewPolicy(id);
          return;
        }
        if (action === "approve") await api(`/recommendations/${encodeURIComponent(id)}/approve`, { method: "POST" });
        if (action === "reject") await api(`/recommendations/${encodeURIComponent(id)}/reject`, { method: "POST" });
        if (action === "enforce") await api(`/enforce/${encodeURIComponent(id)}?namespace=${NAMESPACE}`, { method: "POST" });
        await loadRecommendations();
        await loadAudit(id);
      } catch (err) {
        alert(err.message);
      }
    });
  });

  el.querySelectorAll("[data-card-id]").forEach((card) => {
    card.addEventListener("click", () => selectRecommendation(card.dataset.cardId));
  });
}

async function previewPolicy(id) {
  const policy = await api(`/recommendations/${encodeURIComponent(id)}/policy-preview?namespace=${NAMESPACE}`);
  document.getElementById("policy-preview").textContent = JSON.stringify(policy, null, 2);
  document.getElementById("policy-preview").classList.remove("empty-state");
}

function selectRecommendation(id) {
  selectedRecId = id;
  document.getElementById("run-before").disabled = false;
  document.getElementById("run-after").disabled = false;
  // Just toggle the highlight on already-rendered cards -- no need to
  // refetch /recommendations, which would kick off another live-probe
  // round trip for a change that's purely visual.
  document.querySelectorAll("[data-card-id]").forEach((card) => {
    card.classList.toggle("card-selected", card.dataset.cardId === id);
  });
  loadStoredTestResults(id);
  loadAudit(id);
}

function renderTestTable(label, results) {
  if (!results) return `<p class="empty">${label}: not run yet.</p>`;
  const rows = Object.values(results)
    .map(
      (r) => `
      <tr>
        <td>${r.source} &rarr; ${r.target}</td>
        <td>${r.protocol}:${r.port}</td>
        <td class="${r.reachable ? "status-ok" : "status-blocked"}">${r.reachable ? "REACHABLE" : "BLOCKED"}</td>
        <td>${r.detail}</td>
      </tr>`
    )
    .join("");
  return `
    <h3>${label}</h3>
    <table class="test-table">
      <thead><tr><th>Path</th><th>Check</th><th>Result</th><th>Detail</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
}

async function loadStoredTestResults(id) {
  const stored = await api(`/test/${encodeURIComponent(id)}`);
  const el = document.getElementById("test-results");
  el.innerHTML =
    renderTestTable("BEFORE", stored.before && stored.before.results) +
    renderTestTable("AFTER", stored.after && stored.after.results);

  if (stored.after) applyEdgeColors(Object.values(stored.after.results));
  else if (stored.before) applyEdgeColors(Object.values(stored.before.results));
}

async function runTest(stage) {
  if (!selectedRecId) return;
  const results = await api(`/test/${encodeURIComponent(selectedRecId)}/${stage}?namespace=${NAMESPACE}`, { method: "POST" });
  applyEdgeColors(Object.values(results));
  await loadStoredTestResults(selectedRecId);
  await loadAudit(selectedRecId);
}

function verdictPill(label, value) {
  const cls = value === true ? "good" : value === false ? "bad" : "unknown";
  const text = value === true ? "YES" : value === false ? "NO" : "N/A";
  return `<div class="verdict-pill ${cls}"><strong>${label}:</strong> ${text}</div>`;
}

async function loadAudit(id) {
  if (!id) return;
  try {
    const record = await api(`/audit/${encodeURIComponent(id)}?namespace=${NAMESPACE}`);
    const verdict = record.verdict || {};
    document.getElementById("audit-verdict").innerHTML =
      verdictPill("Risky path contained", verdict.contained) +
      verdictPill("Legitimate traffic preserved", verdict.legitimate_traffic_preserved);
    document.getElementById("audit-json").textContent = JSON.stringify(record, null, 2);
  } catch (err) {
    document.getElementById("audit-verdict").innerHTML = `<p class="empty">${err.message}</p>`;
  }
}

async function refreshAll() {
  await Promise.all([loadGraph(), loadRisks(), loadRecommendations()]);
}

document.getElementById("refresh-btn").addEventListener("click", refreshAll);
document.getElementById("run-before").addEventListener("click", () => runTest("before").catch((e) => alert(e.message)));
document.getElementById("run-after").addEventListener("click", () => runTest("after").catch((e) => alert(e.message)));

refreshAll();
