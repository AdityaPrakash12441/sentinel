(() => {
  "use strict";

  const VALID_ROUTES = ["overview", "alerts", "mitre", "sources"];
  const POLL_INTERVAL_MS = 10_000;

  const state = {
    route: "overview",
    alertsOffset: 0,
    alertsLimit: 25,
    alertsTotal: 0,
    expandedAlertId: null,
    lastAlertsPayload: null,
    refreshInFlight: false,
    filters: {
      technique: "",
      severity: "",
      source_ip: "",
    },
    severityChart: null,
    mitreChart: null,
    eventSource: null,
    pollTimerId: null,
  };

  // --- Safe DOM helpers (never pass API strings to innerHTML) ---
  function el(tag, options = {}, children = []) {
    const node = document.createElement(tag);
    if (options.className) node.className = options.className;
    if (options.text !== undefined) node.textContent = String(options.text);
    if (options.attrs) {
      for (const [k, v] of Object.entries(options.attrs)) {
        node.setAttribute(k, String(v));
      }
    }
    for (const child of children) {
      if (child !== null && child !== undefined) node.appendChild(child);
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showError(message) {
    const banner = document.getElementById("error-banner");
    const msgEl = document.getElementById("error-message");
    msgEl.textContent = message;
    banner.classList.remove("hidden");
  }

  function clearError() {
    document.getElementById("error-banner").classList.add("hidden");
  }

  // --- API client ---
  async function apiFetch(path, options = {}) {
    const response = await fetch(path, options);
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    if (!response.ok) {
      const detail = data && data.detail ? data.detail : `HTTP ${response.status}`;
      throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    }
    return data;
  }

  const api = {
    getStats: () => apiFetch("/stats"),
    getMitre: () => apiFetch("/mitre"),
    getAlert: (id) => apiFetch(`/alerts/${encodeURIComponent(id)}`),
    getAlerts: ({ technique, severity, source_ip, limit, offset }) => {
      const params = new URLSearchParams();
      if (technique) params.set("technique", technique);
      if (severity) params.set("severity", severity);
      if (source_ip) params.set("source_ip", source_ip);
      params.set("limit", String(limit));
      params.set("offset", String(offset));
      return apiFetch(`/alerts?${params.toString()}`);
    },
    runAnalysis: (path, source) => {
      const body = { path };
      if (source) body.source = source;
      return apiFetch("/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
    },
  };

  function severityBadge(severity) {
    const sev = String(severity || "low").toLowerCase();
    return el("span", { className: `badge sev-${sev}`, text: sev });
  }

  function formatUtc(isoString) {
    if (!isoString) return "—";
    const parsed = new Date(isoString);
    if (Number.isNaN(parsed.getTime())) return String(isoString);
    return parsed.toISOString().slice(0, 19).replace("T", " ") + " UTC";
  }

  // --- Charts ---
  function renderSeverityChart(bySeverity, totalAlerts) {
    const emptyEl = document.getElementById("severity-chart-empty");
    const wrapEl = document.getElementById("severity-chart-wrap");

    if (totalAlerts === 0 || typeof window.Chart !== "function") {
      if (state.severityChart) {
        state.severityChart.destroy();
        state.severityChart = null;
      }
      wrapEl.classList.add("hidden");
      emptyEl.classList.remove("hidden");
      return;
    }

    emptyEl.classList.add("hidden");
    wrapEl.classList.remove("hidden");

    const labels = ["Critical", "High", "Medium", "Low"];
    const values = [
      bySeverity.critical || 0,
      bySeverity.high || 0,
      bySeverity.medium || 0,
      bySeverity.low || 0,
    ];
    const colors = ["#f85149", "#fb923c", "#eab308", "#38bdf8"];

    if (state.severityChart) {
      state.severityChart.data.datasets[0].data = values;
      state.severityChart.update();
      return;
    }

    const ctx = document.getElementById("severity-chart").getContext("2d");
    state.severityChart = new window.Chart(ctx, {
      type: "bar",
      data: {
        labels,
        datasets: [
          {
            label: "Alerts",
            data: values,
            backgroundColor: colors,
            borderRadius: 4,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
        },
        scales: {
          x: {
            ticks: { color: "#8b949e" },
            grid: { display: false },
          },
          y: {
            beginAtZero: true,
            ticks: { color: "#8b949e", precision: 0 },
            grid: { color: "#242f3f" },
          },
        },
      },
    });
  }

  function renderMitreChart(items) {
    const emptyEl = document.getElementById("mitre-chart-empty");
    const wrapEl = document.getElementById("mitre-chart-wrap");

    if (!items.length || typeof window.Chart !== "function") {
      if (state.mitreChart) {
        state.mitreChart.destroy();
        state.mitreChart = null;
      }
      wrapEl.classList.add("hidden");
      emptyEl.classList.remove("hidden");
      return;
    }

    emptyEl.classList.add("hidden");
    wrapEl.classList.remove("hidden");

    const labels = items.map((item) => `${item.technique_id} (${item.rule_id})`);
    const counts = items.map((item) => item.alert_count);

    if (state.mitreChart) {
      state.mitreChart.data.labels = labels;
      state.mitreChart.data.datasets[0].data = counts;
      state.mitreChart.update();
      return;
    }

    const ctx = document.getElementById("mitre-chart").getContext("2d");
    state.mitreChart = new window.Chart(ctx, {
      type: "bar",
      data: {
        labels,
        datasets: [
          {
            label: "Alert Count",
            data: counts,
            backgroundColor: "#38bdf8",
            borderRadius: 4,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
        },
        scales: {
          x: {
            ticks: { color: "#8b949e" },
            grid: { display: false },
          },
          y: {
            beginAtZero: true,
            ticks: { color: "#8b949e", precision: 0 },
            grid: { color: "#242f3f" },
          },
        },
      },
    });
  }

  // --- Section Renderers ---
  function renderOverview(stats, recentAlerts) {
    const bySev = stats.by_severity || {};
    const totalEl = document.getElementById("stat-total");
    totalEl.textContent = String(stats.total_alerts);
    totalEl.classList.toggle("sev-clean", stats.total_alerts === 0);

    document.getElementById("stat-critical").textContent = String(bySev.critical || 0);
    document.getElementById("stat-high").textContent = String(bySev.high || 0);
    document.getElementById("stat-medium").textContent = String(bySev.medium || 0);
    document.getElementById("stat-low").textContent = String(bySev.low || 0);

    renderSeverityChart(bySev, stats.total_alerts);

    const pillsWrap = document.getElementById("technique-pills");
    clear(pillsWrap);
    const techEntries = Object.entries(stats.by_technique || {});
    for (const [tech, cnt] of techEntries) {
      const pill = el("button", {
        className: "tech-pill",
        text: `${tech}: ${cnt}`,
        attrs: { type: "button", title: `Filter alerts by ${tech}` },
      });
      pill.addEventListener("click", async () => {
        document.getElementById("filter-technique").value = tech;
        document.getElementById("filter-severity").value = "";
        document.getElementById("filter-ip").value = "";
        state.filters = { technique: tech, severity: "", source_ip: "" };
        state.alertsOffset = 0;
        state.expandedAlertId = null;
        window.location.hash = "#alerts";
        await refreshAll();
      });
      pillsWrap.appendChild(pill);
    }

    const topIpsBody = document.getElementById("top-ips-body");
    const topIpsEmpty = document.getElementById("top-ips-empty");
    const topIpsWrap = document.getElementById("top-ips-wrap");
    clear(topIpsBody);
    const topIps = stats.top_source_ips || [];
    if (!topIps.length) {
      topIpsWrap.classList.add("hidden");
      topIpsEmpty.classList.remove("hidden");
    } else {
      topIpsEmpty.classList.add("hidden");
      topIpsWrap.classList.remove("hidden");
      for (const row of topIps) {
        topIpsBody.appendChild(
          el("tr", {}, [
            el("td", { className: "mono", text: row.source_ip }),
            el("td", { className: "num mono", text: row.count }),
          ])
        );
      }
    }

    const recentBody = document.getElementById("recent-alerts-body");
    const recentEmpty = document.getElementById("recent-alerts-empty");
    const recentWrap = document.getElementById("recent-alerts-wrap");
    clear(recentBody);
    if (!recentAlerts.items.length) {
      recentWrap.classList.add("hidden");
      recentEmpty.classList.remove("hidden");
    } else {
      recentEmpty.classList.add("hidden");
      recentWrap.classList.remove("hidden");
      for (const alert of recentAlerts.items) {
        const tr = el("tr", { className: "clickable-row" }, [
          el("td", { className: "mono", text: `#${alert.id}` }),
          el("td", {
            className: "mono",
            text: formatUtc(alert.timestamp),
            attrs: { title: alert.timestamp },
          }),
          el("td", {}, [severityBadge(alert.severity)]),
          el("td", { className: "mono", text: `${alert.technique_id} (${alert.tactic})` }),
          el("td", { className: "mono", text: alert.source_ip }),
          el("td", { className: "num mono", text: alert.count }),
        ]);
        tr.addEventListener("click", async () => {
          state.filters = { technique: "", severity: "", source_ip: "" };
          document.getElementById("filter-technique").value = "";
          document.getElementById("filter-severity").value = "";
          document.getElementById("filter-ip").value = "";
          state.alertsOffset = 0;
          state.expandedAlertId = alert.id;
          window.location.hash = "#alerts";
          await refreshAll();
        });
        recentBody.appendChild(tr);
      }
    }
  }

  function buildDetailCell(alert) {
    const td = el("td", { attrs: { colspan: "7" } });
    const kvGrid = el("div", { className: "evidence-grid" });

    for (const [key, val] of Object.entries(alert.evidence || {})) {
      const formatted = typeof val === "object" && val !== null ? JSON.stringify(val) : String(val);
      kvGrid.appendChild(
        el("div", {}, [
          el("span", { className: "evidence-kv-key mono", text: `${key}:` }),
          el("span", { className: "mono", text: formatted }),
        ])
      );
    }
    td.appendChild(kvGrid);

    if (alert.raw_evidence && alert.raw_evidence.length) {
      td.appendChild(el("div", { className: "muted", text: "Raw Log Evidence:" }));
      td.appendChild(el("pre", { className: "raw-log", text: alert.raw_evidence.join("\n") }));
    }
    return td;
  }

  function renderAlertsTable(payload) {
    if (!payload) return;
    state.lastAlertsPayload = payload;
    state.alertsTotal = payload.total;
    const body = document.getElementById("alerts-body");
    const emptyEl = document.getElementById("alerts-empty");
    const wrapEl = document.getElementById("alerts-table-wrap");
    const countLabel = document.getElementById("alerts-count-label");
    const pageInfo = document.getElementById("alerts-page-info");
    const prevBtn = document.getElementById("alerts-prev-btn");
    const nextBtn = document.getElementById("alerts-next-btn");

    countLabel.textContent = `${payload.total} total`;
    clear(body);

    if (!payload.items.length) {
      wrapEl.classList.add("hidden");
      emptyEl.classList.remove("hidden");
    } else {
      emptyEl.classList.add("hidden");
      wrapEl.classList.remove("hidden");

      for (const alert of payload.items) {
        const row = el("tr", { className: "clickable-row" }, [
          el("td", { className: "mono", text: `#${alert.id}` }),
          el("td", {
            className: "mono",
            text: formatUtc(alert.timestamp),
            attrs: { title: alert.timestamp },
          }),
          el("td", {}, [severityBadge(alert.severity)]),
          el("td", { className: "mono", text: alert.technique_id }),
          el("td", { className: "mono", text: alert.rule_id }),
          el("td", { className: "mono", text: alert.source_ip }),
          el("td", { className: "num mono", text: alert.count }),
        ]);

        row.addEventListener("click", async () => {
          if (state.expandedAlertId === alert.id) {
            state.expandedAlertId = null;
            renderAlertsTable(payload);
            return;
          }
          try {
            const full = await api.getAlert(alert.id);
            const idx = payload.items.findIndex((item) => item.id === alert.id);
            if (idx !== -1) payload.items[idx] = full;
            state.expandedAlertId = alert.id;
            renderAlertsTable(payload);
          } catch (err) {
            showError(`Failed to load alert #${alert.id}: ${err.message}`);
          }
        });
        body.appendChild(row);

        if (state.expandedAlertId === alert.id) {
          body.appendChild(el("tr", { className: "detail-row" }, [buildDetailCell(alert)]));
        }
      }
    }

    const currentPage = Math.floor(state.alertsOffset / state.alertsLimit) + 1;
    const totalPages = Math.max(1, Math.ceil(payload.total / state.alertsLimit));
    pageInfo.textContent = `Page ${currentPage} of ${totalPages}`;
    prevBtn.disabled = state.alertsOffset <= 0;
    nextBtn.disabled = payload.next_offset === null;
  }

  function renderMitre(mitrePayload) {
    const items = mitrePayload.items || [];
    renderMitreChart(items);

    const body = document.getElementById("mitre-body");
    const emptyEl = document.getElementById("mitre-table-empty");
    const wrapEl = document.getElementById("mitre-table-wrap");
    clear(body);

    if (!items.length) {
      wrapEl.classList.add("hidden");
      emptyEl.classList.remove("hidden");
      return;
    }

    emptyEl.classList.add("hidden");
    wrapEl.classList.remove("hidden");

    for (const item of items) {
      body.appendChild(
        el("tr", {}, [
          el("td", { className: "mono", text: item.technique_id }),
          el("td", { text: item.tactic }),
          el("td", { className: "mono", text: item.rule_id }),
          el("td", { className: "num mono", text: item.alert_count }),
        ])
      );
    }
  }

  function renderRunsHistory(runs) {
    const body = document.getElementById("runs-body");
    const emptyEl = document.getElementById("runs-empty");
    const wrapEl = document.getElementById("runs-table-wrap");
    clear(body);

    if (!runs || !runs.length) {
      wrapEl.classList.add("hidden");
      emptyEl.classList.remove("hidden");
      return;
    }

    emptyEl.classList.add("hidden");
    wrapEl.classList.remove("hidden");

    for (const run of runs) {
      body.appendChild(
        el("tr", {}, [
          el("td", { className: "mono", text: `#${run.id}` }),
          el("td", {
            className: "mono",
            text: formatUtc(run.started_at),
            attrs: { title: run.started_at },
          }),
          el("td", { className: "mono", text: run.source }),
          el("td", { className: "mono", text: run.path }),
          el("td", { className: "num mono", text: run.lines_total }),
          el("td", { className: "num mono", text: run.lines_parsed }),
          el("td", { className: "num mono", text: run.lines_skipped }),
          el("td", { className: "num mono", text: run.alerts_created }),
        ])
      );
    }
  }

  // --- Data Refresh & Router ---
  async function refreshAll() {
    if (state.refreshInFlight) return;
    state.refreshInFlight = true;
    clearError();
    try {
      const [stats, mitre, recentAlerts, pagedAlerts] = await Promise.all([
        api.getStats(),
        api.getMitre(),
        api.getAlerts({ limit: 10, offset: 0 }),
        api.getAlerts({
          technique: state.filters.technique,
          severity: state.filters.severity,
          source_ip: state.filters.source_ip,
          limit: state.alertsLimit,
          offset: state.alertsOffset,
        }),
      ]);

      renderOverview(stats, recentAlerts);
      renderMitre(mitre);
      renderAlertsTable(pagedAlerts);
      renderRunsHistory(stats.runs || []);
    } catch (err) {
      showError(`API request failed: ${err.message}`);
    } finally {
      state.refreshInFlight = false;
    }
  }

  function applyRoute(rawHash) {
    const candidate = String(rawHash || "").replace(/^#/, "").toLowerCase();
    const route = VALID_ROUTES.includes(candidate) ? candidate : "overview";
    state.route = route;

    for (const link of document.querySelectorAll(".nav-link")) {
      link.classList.toggle("active", link.dataset.route === route);
    }
    for (const section of document.querySelectorAll(".view-section")) {
      section.classList.toggle("active", section.dataset.section === route);
    }
    if (route === "alerts" && state.lastAlertsPayload) {
      renderAlertsTable(state.lastAlertsPayload);
    }
  }

  // --- SSE + Polling Fallback ---
  function setStreamStatus(mode, text) {
    const dot = document.getElementById("stream-dot");
    const label = document.getElementById("stream-label");
    dot.className = `status-dot ${mode}`;
    label.textContent = text;
  }

  function startPollingFallback() {
    if (state.pollTimerId !== null) return;
    setStreamStatus("polling", "Polling fallback (10s)");
    state.pollTimerId = window.setInterval(() => {
      refreshAll();
    }, POLL_INTERVAL_MS);
  }

  function initLiveStream() {
    if (typeof window.EventSource !== "function") {
      startPollingFallback();
      return;
    }

    const es = new window.EventSource("/alerts/stream");
    state.eventSource = es;

    es.onopen = () => {
      if (state.pollTimerId !== null) {
        window.clearInterval(state.pollTimerId);
        state.pollTimerId = null;
      }
      setStreamStatus("live", "Live stream (SSE)");
    };

    es.addEventListener("alert", () => {
      refreshAll();
    });

    es.onerror = () => {
      es.close();
      state.eventSource = null;
      startPollingFallback();
    };
  }

  // --- Event Listeners ---
  function bindEvents() {
    window.addEventListener("hashchange", () => {
      applyRoute(window.location.hash);
    });

    document.getElementById("error-dismiss-btn").addEventListener("click", clearError);
    document.getElementById("refresh-all-btn").addEventListener("click", refreshAll);

    document.getElementById("alerts-filter-form").addEventListener("submit", (event) => {
      event.preventDefault();
      state.filters.technique = document.getElementById("filter-technique").value.trim();
      state.filters.severity = document.getElementById("filter-severity").value.trim();
      state.filters.source_ip = document.getElementById("filter-ip").value.trim();
      state.alertsOffset = 0;
      state.expandedAlertId = null;
      refreshAll();
    });

    document.getElementById("filter-clear-btn").addEventListener("click", () => {
      document.getElementById("filter-technique").value = "";
      document.getElementById("filter-severity").value = "";
      document.getElementById("filter-ip").value = "";
      state.filters = { technique: "", severity: "", source_ip: "" };
      state.alertsOffset = 0;
      state.expandedAlertId = null;
      refreshAll();
    });

    document.getElementById("alerts-prev-btn").addEventListener("click", () => {
      state.alertsOffset = Math.max(0, state.alertsOffset - state.alertsLimit);
      refreshAll();
    });

    document.getElementById("alerts-next-btn").addEventListener("click", () => {
      if (state.alertsOffset + state.alertsLimit < state.alertsTotal) {
        state.alertsOffset += state.alertsLimit;
        refreshAll();
      }
    });

    document.getElementById("run-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      clearError();
      const pathInput = document.getElementById("run-path-input");
      const sourceSelect = document.getElementById("run-source-select");
      const submitBtn = document.getElementById("run-submit-btn");
      const resultCard = document.getElementById("run-result-card");

      submitBtn.disabled = true;
      submitBtn.textContent = "Running…";
      resultCard.classList.add("hidden");
      try {
        const res = await api.runAnalysis(pathInput.value.trim(), sourceSelect.value || null);
        clear(resultCard);
        resultCard.appendChild(
          el("div", { className: "evidence-grid" }, [
            el("div", {}, [
              el("span", { className: "evidence-kv-key", text: "Run ID:" }),
              el("span", { className: "mono", text: `#${res.run_id}` }),
            ]),
            el("div", {}, [
              el("span", { className: "evidence-kv-key", text: "Source:" }),
              el("span", { className: "mono", text: res.source }),
            ]),
            el("div", {}, [
              el("span", { className: "evidence-kv-key", text: "Path:" }),
              el("span", { className: "mono", text: res.path }),
            ]),
            el("div", {}, [
              el("span", { className: "evidence-kv-key", text: "Lines (Total / Parsed / Skipped / Malformed):" }),
              el("span", {
                className: "mono",
                text: `${res.lines_total} / ${res.lines_parsed} / ${res.lines_skipped} / ${res.lines_malformed}`,
              }),
            ]),
            el("div", {}, [
              el("span", { className: "evidence-kv-key", text: "Alerts Created:" }),
              el("span", { className: "mono", text: res.alerts_created }),
            ]),
          ])
        );
        if (res.alerts_created > 0) {
          resultCard.appendChild(
            el("a", {
              className: "text-link",
              text: "Inspect generated alerts →",
              attrs: { href: "#alerts" },
            })
          );
        }
        resultCard.classList.remove("hidden");
        await refreshAll();
      } catch (err) {
        showError(`Run failed: ${err.message}`);
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = "Run Analysis";
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    applyRoute(window.location.hash);
    refreshAll();
    initLiveStream();
  });
})();
