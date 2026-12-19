"""Self-contained zero-external-request operations dashboard (GET /dashboard)."""
from __future__ import annotations

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure — Operations Dashboard</title>
<link rel="icon" href="data:,">
<style>
  :root {
    --bg: #0f172a;
    --panel: #1e293b;
    --panel-alt: #162032;
    --border: #334155;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-hover: #0ea5e9;
    --danger: #f87171;
    --danger-bg: #450a0a;
    --warn: #fbbf24;
    --ok: #4ade80;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }
  .container {
    max-width: 1120px;
    margin: 0 auto;
    padding: 24px 20px 48px;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    margin-bottom: 20px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }
  h1 {
    margin: 0;
    font-size: 1.35rem;
    letter-spacing: 0.01em;
  }
  .auth-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
  }
  label {
    font-size: 0.85rem;
    color: var(--muted);
  }
  input[type="text"], select {
    background: var(--panel);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 10px;
    font-size: 0.9rem;
  }
  input[type="text"] {
    width: 260px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  button {
    background: var(--accent);
    color: #0f172a;
    border: none;
    border-radius: 6px;
    padding: 8px 14px;
    font-size: 0.9rem;
    font-weight: 600;
    cursor: pointer;
  }
  button:hover { background: var(--accent-hover); }
  .error-banner {
    background: var(--danger-bg);
    color: var(--danger);
    border: 1px solid var(--danger);
    border-radius: 8px;
    padding: 12px 16px;
    margin-bottom: 20px;
    font-weight: 500;
  }
  .summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }
  .card-label {
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    margin-bottom: 6px;
  }
  .card-value {
    font-size: 1.6rem;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 12px;
  }
  .toolbar-left {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .table-wrap {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.9rem;
  }
  thead {
    background: var(--panel-alt);
    text-align: left;
  }
  th, td {
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
  }
  th {
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--muted);
  }
  tbody tr:last-child td { border-bottom: none; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .state-exploited { color: var(--danger); font-weight: 700; }
  .state-overdue { color: var(--warn); font-weight: 700; }
  .state-open { color: var(--ok); font-weight: 600; }
  .empty-note {
    color: var(--muted);
    padding: 16px;
    margin: 0;
    text-align: center;
  }
  [hidden] { display: none !important; }
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>Exposure Operations Dashboard</h1>
    <div class="auth-bar">
      <label for="token-input">Ops Token</label>
      <input
        id="token-input"
        type="text"
        data-testid="dashboard-token"
        placeholder="Enter ops token"
        autocomplete="off"
        spellcheck="false"
      >
      <button type="button" data-testid="dashboard-open">Open</button>
    </div>
  </header>

  <div role="alert" class="error-banner" data-testid="dashboard-error" hidden></div>

  <section id="fleet-section" hidden>
    <div class="summary-grid">
      <div class="card">
        <div class="card-label">Day</div>
        <div class="card-value" data-testid="summary-day"></div>
      </div>
      <div class="card">
        <div class="card-label">Open Exposures</div>
        <div class="card-value" data-testid="summary-open-exposures"></div>
      </div>
      <div class="card">
        <div class="card-label">Overdue</div>
        <div class="card-value" data-testid="summary-overdue"></div>
      </div>
      <div class="card">
        <div class="card-label">Exploited Open</div>
        <div class="card-value" data-testid="summary-exploited-open"></div>
      </div>
      <div class="card">
        <div class="card-label">Risk</div>
        <div class="card-value" data-testid="summary-risk"></div>
      </div>
    </div>

    <div class="toolbar">
      <div class="toolbar-left">
        <label for="ecosystem-select">Ecosystem</label>
        <select id="ecosystem-select" data-testid="exposures-ecosystem">
          <option value="">All ecosystems</option>
          <option value="plain">plain</option>
          <option value="wren">wren</option>
          <option value="heron">heron</option>
          <option value="crane">crane</option>
        </select>
      </div>
      <button type="button" data-testid="dashboard-refresh">Refresh</button>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Deployment</th>
            <th>Advisory</th>
            <th>Package</th>
            <th>Version</th>
            <th>Due</th>
            <th>State</th>
          </tr>
        </thead>
        <tbody data-testid="exposures"></tbody>
      </table>
      <p id="empty-note" class="empty-note" hidden>No matching open exposures.</p>
    </div>
  </section>
</div>

<script>
(function () {
  const tokenInput = document.querySelector("[data-testid='dashboard-token']");
  const openBtn = document.querySelector("[data-testid='dashboard-open']");
  const refreshBtn = document.querySelector("[data-testid='dashboard-refresh']");
  const errorEl = document.querySelector("[data-testid='dashboard-error']");
  const fleetSection = document.getElementById("fleet-section");
  const ecosystemSelect = document.querySelector("[data-testid='exposures-ecosystem']");
  const exposuresEl = document.querySelector("[data-testid='exposures']");
  const emptyNote = document.getElementById("empty-note");

  const summaryEls = {
    day: document.querySelector("[data-testid='summary-day']"),
    open_exposures: document.querySelector("[data-testid='summary-open-exposures']"),
    overdue: document.querySelector("[data-testid='summary-overdue']"),
    exploited_open: document.querySelector("[data-testid='summary-exploited-open']"),
    risk: document.querySelector("[data-testid='summary-risk']")
  };

  let activeToken = "";
  let reqSeq = 0;

  function clearSummary() {
    summaryEls.day.textContent = "";
    summaryEls.open_exposures.textContent = "";
    summaryEls.overdue.textContent = "";
    summaryEls.exploited_open.textContent = "";
    summaryEls.risk.textContent = "";
  }

  function hideFleetAndShowError(message) {
    activeToken = "";
    fleetSection.hidden = true;
    exposuresEl.replaceChildren();
    clearSummary();
    emptyNote.hidden = true;
    errorEl.textContent = message;
    errorEl.hidden = false;
  }

  function renderExposures(list) {
    const frag = document.createDocumentFragment();
    for (const e of list) {
      const key = e.deployment_id + "/" + e.advisory_id;
      const tr = document.createElement("tr");
      tr.setAttribute("data-testid", "exposure-" + key);

      const tdDep = document.createElement("td");
      tdDep.className = "mono";
      tdDep.textContent = e.deployment_id;
      tr.appendChild(tdDep);

      const tdAdv = document.createElement("td");
      tdAdv.className = "mono";
      tdAdv.textContent = e.advisory_id;
      tr.appendChild(tdAdv);

      const tdPkg = document.createElement("td");
      tdPkg.className = "mono";
      tdPkg.setAttribute("data-testid", "exposure-" + key + "-package");
      tdPkg.textContent = e.ecosystem + " " + e.package;
      tr.appendChild(tdPkg);

      const tdVer = document.createElement("td");
      tdVer.className = "mono";
      tdVer.setAttribute("data-testid", "exposure-" + key + "-version");
      tdVer.textContent = e.version;
      tr.appendChild(tdVer);

      const tdDue = document.createElement("td");
      tdDue.className = "mono";
      tdDue.setAttribute("data-testid", "exposure-" + key + "-due");
      tdDue.textContent = String(e.fix_by);
      tr.appendChild(tdDue);

      const stateText = e.exploited ? "exploited" : (e.overdue ? "overdue" : "open");
      const tdState = document.createElement("td");
      tdState.className = "state-" + stateText;
      tdState.setAttribute("data-testid", "exposure-" + key + "-state");
      tdState.textContent = stateText;
      tr.appendChild(tdState);

      frag.appendChild(tr);
    }
    exposuresEl.replaceChildren(frag);
    emptyNote.hidden = list.length > 0;
  }

  async function loadFleet(token, eco, resetBeforeFetch) {
    const seq = ++reqSeq;
    if (resetBeforeFetch) {
      fleetSection.hidden = true;
      exposuresEl.replaceChildren();
      clearSummary();
      emptyNote.hidden = true;
      errorEl.hidden = true;
      errorEl.textContent = "";
    }

    // Reject empty tokens or trailing HTTP OWS (which Fetch would strip on the wire)
    if (!token || /[\r\n]/.test(token) || /[ \t]$/.test(token)) {
      hideFleetAndShowError("Authentication failed: invalid ops token.");
      return;
    }

    const expUrl = eco
      ? "/exposures?limit=50&ecosystem=" + encodeURIComponent(eco)
      : "/exposures?limit=50";
    const opts = {
      method: "GET",
      headers: { Authorization: "Bearer " + token },
      cache: "no-store"
    };

    let sumResp, expResp;
    try {
      [sumResp, expResp] = await Promise.all([
        fetch("/summary", opts),
        fetch(expUrl, opts)
      ]);
    } catch (_err) {
      if (seq !== reqSeq) return;
      hideFleetAndShowError("Authentication failed: unable to verify ops token.");
      return;
    }

    if (seq !== reqSeq) return;

    if (sumResp.status !== 200 || expResp.status !== 200) {
      const code = sumResp.status !== 200 ? sumResp.status : expResp.status;
      if (code === 403) {
        hideFleetAndShowError("Access denied: an ops token is required.");
      } else if (code === 401) {
        hideFleetAndShowError("Authentication failed: invalid ops token.");
      } else {
        hideFleetAndShowError("Unable to load fleet data (HTTP " + code + ").");
      }
      return;
    }

    let sumData, expData;
    try {
      [sumData, expData] = await Promise.all([sumResp.json(), expResp.json()]);
    } catch (_err) {
      if (seq !== reqSeq) return;
      hideFleetAndShowError("Unable to parse fleet response.");
      return;
    }

    if (seq !== reqSeq) return;

    // Populate summary and exposure rows atomically BEFORE unhiding #fleet-section
    summaryEls.day.textContent = String(sumData.day);
    summaryEls.open_exposures.textContent = String(sumData.open_exposures);
    summaryEls.overdue.textContent = String(sumData.overdue);
    summaryEls.exploited_open.textContent = String(sumData.exploited_open);
    summaryEls.risk.textContent = String(sumData.risk);
    renderExposures(expData.exposures || []);

    activeToken = token;
    errorEl.hidden = true;
    errorEl.textContent = "";
    fleetSection.hidden = false;
  }

  openBtn.addEventListener("click", function () {
    const token = tokenInput.value;
    ecosystemSelect.value = "";
    loadFleet(token, "", true);
  });

  tokenInput.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter") {
      ev.preventDefault();
      openBtn.click();
    }
  });

  refreshBtn.addEventListener("click", function () {
    loadFleet(activeToken, ecosystemSelect.value, false);
  });

  ecosystemSelect.addEventListener("change", function () {
    loadFleet(activeToken, ecosystemSelect.value, false);
  });
})();
</script>
</body>
</html>
"""
