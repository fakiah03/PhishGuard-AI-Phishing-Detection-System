/**
 * PhishGuard AI — Frontend Application Logic
 * Handles theme/sidebar state, CSRF-protected API requests, scanners,
 * dashboard charts (Chart.js), scan history filtering, and model metrics views.
 */

(function () {
  "use strict";

  const csrfToken =
    document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || "";

  /** Escape untrusted text before inserting into HTML strings (XSS protection). */
  function escapeHtml(value) {
    const str = String(value ?? "");
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatDate(isoStr) {
    if (!isoStr) return "—";
    try {
      const d = new Date(isoStr);
      if (Number.isNaN(d.getTime())) return isoStr;
      return d.toLocaleString(undefined, {
        year: "numeric",
        month: "short",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return isoStr;
    }
  }

  function riskBadgeClass(level) {
    const l = String(level || "").toLowerCase();
    if (l === "high") return "badge-high";
    if (l === "moderate") return "badge-moderate";
    return "badge-low";
  }

  function riskColor(level) {
    const l = String(level || "").toLowerCase();
    if (l === "high") return "#EF4444";
    if (l === "moderate") return "#F59E0B";
    return "#22C55E";
  }

  async function apiRequest(url, options = {}) {
    const headers = Object.assign(
      { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
      options.headers || {}
    );
    const resp = await fetch(url, Object.assign({}, options, { headers }));
    let data = null;
    try {
      data = await resp.json();
    } catch {
      data = { error: "Invalid response from server." };
    }
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  /* ---------------- Shell: Sidebar, Theme, Icons, Sample Chips ---------------- */

  function initShell() {
    // Theme persistence
    const savedTheme = localStorage.getItem("phishguard-theme") || "dark";
    document.documentElement.setAttribute("data-theme", savedTheme);

    const themeBtn = document.getElementById("themeToggle");
    const updateThemeIcon = () => {
      const current = document.documentElement.getAttribute("data-theme");
      const iconEl = document.getElementById("themeIcon");
      if (iconEl) {
        iconEl.setAttribute("data-lucide", current === "dark" ? "sun" : "moon");
        if (window.lucide) window.lucide.createIcons();
      }
    };

    if (themeBtn) {
      themeBtn.addEventListener("click", () => {
        const next =
          document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        localStorage.setItem("phishguard-theme", next);
        updateThemeIcon();
      });
    }

    // Sidebar collapse / mobile drawer
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebarBackdrop");
    const toggleBtn = document.getElementById("sidebarToggle");

    if (localStorage.getItem("phishguard-sidebar") === "collapsed" && window.innerWidth > 768) {
      sidebar?.classList.add("collapsed");
    }

    if (toggleBtn && sidebar) {
      toggleBtn.addEventListener("click", () => {
        if (window.innerWidth <= 768) {
          sidebar.classList.toggle("mobile-open");
          backdrop?.classList.toggle("show");
        } else {
          sidebar.classList.toggle("collapsed");
          localStorage.setItem(
            "phishguard-sidebar",
            sidebar.classList.contains("collapsed") ? "collapsed" : "expanded"
          );
        }
      });
    }

    backdrop?.addEventListener("click", () => {
      sidebar?.classList.remove("mobile-open");
      backdrop.classList.remove("show");
    });

    // Format static UTC timestamps
    document.querySelectorAll(".format-date").forEach((el) => {
      el.textContent = formatDate(el.textContent.trim());
    });

    // Sample fill chips
    document.querySelectorAll("[data-fill-target]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = document.getElementById(btn.getAttribute("data-fill-target"));
        if (target) {
          target.value = btn.getAttribute("data-fill-value") || "";
          target.focus();
        }
      });
    });

    document.querySelectorAll("[data-email-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const subj = document.getElementById("emailSubject");
        const body = document.getElementById("emailContent");
        if (subj) subj.value = btn.getAttribute("data-fill-subject") || "";
        if (body) body.value = btn.getAttribute("data-fill-body") || "";
        body?.focus();
      });
    });

    updateThemeIcon();
    if (window.lucide) window.lucide.createIcons();
  }

  /* ---------------- Reusable Inline Scan Result Renderer ---------------- */

  function renderScanResult(container, scan) {
    const rl = String(scan.risk_level || "Low").toLowerCase();
    const probPct = (Number(scan.phishing_probability || 0) * 100).toFixed(1);

    const indicatorsHtml =
      scan.indicators && scan.indicators.length
        ? scan.indicators
            .map(
              (ind) => `
          <div class="indicator-item sev-${escapeHtml(ind.severity)}">
            <div class="indicator-title">
              <span>${escapeHtml(ind.title)}</span>
              <span class="badge badge-${
                ind.severity === "high"
                  ? "high"
                  : ind.severity === "moderate"
                  ? "moderate"
                  : ind.severity === "low"
                  ? "low"
                  : "info"
              }">${escapeHtml(String(ind.severity || "info").toUpperCase())}</span>
            </div>
            <p class="indicator-detail">${escapeHtml(ind.detail)}</p>
          </div>`
            )
            .join("")
        : `<div class="empty-state">No heuristic warning indicators detected.</div>`;

    const recsHtml = (scan.recommendations || [])
      .map((rec) => `<li>${escapeHtml(rec)}</li>`)
      .join("");

    const featureEntries = Object.entries(scan.features || {}).slice(0, 12);
    const featuresHtml = featureEntries
      .map(
        ([k, v]) => `
        <div class="feature-box">
          <div class="feature-box-label">${escapeHtml(k.replace(/_/g, " "))}</div>
          <div class="feature-box-value mono">${escapeHtml(v)}</div>
        </div>`
      )
      .join("");

    container.innerHTML = `
      <div class="card" style="margin-bottom: 18px;">
        <div class="result-hero">
          <div style="display:flex; align-items:center; gap:18px; flex-wrap:wrap;">
            <div class="score-circle ${escapeHtml(rl)}">
              <span class="score-number">${escapeHtml(scan.risk_score)}</span>
              <span class="score-caption">/ 100</span>
            </div>
            <div>
              <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:6px;">
                <span class="badge ${riskBadgeClass(scan.risk_level)}">${escapeHtml(scan.risk_level)} Risk</span>
                <span class="badge badge-info">Est. Phishing Probability: ${escapeHtml(probPct)}%</span>
                <span class="badge badge-neutral">${escapeHtml(scan.model_name)}</span>
              </div>
              <h3 style="margin:0 0 4px; font-size:17px;">${escapeHtml(scan.prediction_label)}</h3>
              <div style="font-size:12.5px; color:var(--text-secondary);">
                Scan #${escapeHtml(scan.id)} &bull; ${escapeHtml(formatDate(scan.created_at))}
              </div>
            </div>
          </div>
          <a href="/results/${encodeURIComponent(scan.id)}" class="btn btn-secondary btn-sm">
            <i data-lucide="external-link"></i> Full Report
          </a>
        </div>

        <div class="progress-track" style="margin-bottom:14px;">
          <div class="progress-fill" style="width:${Math.max(4, Number(scan.risk_score))}%; background:${riskColor(scan.risk_level)};"></div>
        </div>

        <div class="alert alert-info" style="margin-bottom:0;">
          <i data-lucide="info"></i>
          <div>
            <strong>Explainable Analysis:</strong> ${escapeHtml(scan.explanation_summary)}
            <em>Remember: model predictions are probabilistic and do not guarantee safety.</em>
          </div>
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-header">
            <h3 class="card-title"><i data-lucide="alert-circle"></i> Detected Warning Indicators</h3>
          </div>
          <div class="indicator-list">${indicatorsHtml}</div>
        </div>

        <div class="card">
          <div class="card-header">
            <h3 class="card-title"><i data-lucide="shield-check"></i> Recommended Security Actions</h3>
          </div>
          <ul class="rec-list">${recsHtml}</ul>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title"><i data-lucide="sliders"></i> Key Extracted Features</h3>
        </div>
        <div class="feature-grid">${featuresHtml}</div>
      </div>
    `;

    container.classList.remove("hidden");
    if (window.lucide) window.lucide.createIcons();
    container.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  /* ---------------- Overview Dashboard ---------------- */

  async function initOverview() {
    try {
      const data = await apiRequest("/api/dashboard", { method: "GET" });
      const stats = data.stats;

      document.getElementById("kpiTotal").textContent = stats.total_scans;
      document.getElementById("kpiThreats").textContent = stats.potential_threats;
      document.getElementById("kpiLow").textContent = stats.low_risk;
      document.getElementById("kpiHigh").textContent = stats.high_risk;

      renderOverviewCharts(data);
      renderRecentScans(data.recent_scans || []);
      renderDashboardModelMetrics(data.model_metrics_summary);
    } catch (err) {
      const container = document.getElementById("recentScansContainer");
      if (container) {
        container.innerHTML = `<div class="alert alert-error">${escapeHtml(err.message)}</div>`;
      }
    }
  }

  function renderOverviewCharts(data) {
    if (!window.Chart) return;
    const textColor = "#94A3B8";
    const gridColor = "rgba(36, 50, 71, 0.55)";

    const trendCtx = document.getElementById("weeklyTrendChart");
    if (trendCtx) {
      new Chart(trendCtx, {
        type: "line",
        data: {
          labels: data.weekly_trends.labels,
          datasets: [
            {
              label: "Total Scans",
              data: data.weekly_trends.total,
              borderColor: "#3B82F6",
              backgroundColor: "rgba(59, 130, 246, 0.14)",
              fill: true,
              tension: 0.35,
              pointRadius: 3,
            },
            {
              label: "Potential Threats",
              data: data.weekly_trends.threats,
              borderColor: "#EF4444",
              backgroundColor: "rgba(239, 68, 68, 0.12)",
              fill: true,
              tension: 0.35,
              pointRadius: 3,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { labels: { color: textColor, boxWidth: 12 } },
          },
          scales: {
            x: { ticks: { color: textColor }, grid: { color: gridColor } },
            y: {
              beginAtZero: true,
              ticks: { color: textColor, precision: 0 },
              grid: { color: gridColor },
            },
          },
        },
      });
    }

    const distCtx = document.getElementById("threatDistChart");
    if (distCtx) {
      const s = data.stats;
      const hasData = s.total_scans > 0;
      new Chart(distCtx, {
        type: "doughnut",
        data: {
          labels: hasData ? ["Low Risk", "Moderate Risk", "High Risk"] : ["No Scans Yet"],
          datasets: [
            {
              data: hasData ? [s.low_risk, s.moderate_risk, s.high_risk] : [1],
              backgroundColor: hasData ? ["#22C55E", "#F59E0B", "#EF4444"] : ["#243247"],
              borderWidth: 0,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: "66%",
          plugins: {
            legend: { position: "bottom", labels: { color: textColor, padding: 14 } },
          },
        },
      });
    }
  }

  function renderRecentScans(scans) {
    const container = document.getElementById("recentScansContainer");
    if (!container) return;

    if (!scans.length) {
      container.innerHTML = `
        <div class="empty-state">
          <h4>No scans recorded yet</h4>
          <p>Run your first URL, Email, or Message scan to populate real-time security analytics.</p>
          <a href="/url-scanner" class="btn btn-primary btn-sm" style="margin-top:8px;">Open URL Scanner</a>
        </div>`;
      return;
    }

    const rows = scans
      .map(
        (s) => `
      <tr>
        <td><span class="badge badge-neutral">${escapeHtml(s.scan_type.toUpperCase())}</span></td>
        <td class="mono" style="max-width:280px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${escapeHtml(s.input_preview)}">${escapeHtml(s.input_preview)}</td>
        <td><strong>${escapeHtml(s.risk_score)}</strong>/100</td>
        <td><span class="badge ${riskBadgeClass(s.risk_level)}">${escapeHtml(s.risk_level)}</span></td>
        <td style="color:var(--text-secondary); white-space:nowrap;">${escapeHtml(formatDate(s.created_at))}</td>
        <td><a href="/results/${encodeURIComponent(s.id)}" class="btn btn-secondary btn-sm">Inspect</a></td>
      </tr>`
      )
      .join("");

    container.innerHTML = `
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Type</th>
              <th>Input Preview</th>
              <th>Score</th>
              <th>Risk</th>
              <th>Time</th>
              <th></th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>`;
  }

  function renderDashboardModelMetrics(summary) {
    const el = document.getElementById("dashboardModelMetrics");
    if (!el) return;
    if (!summary) {
      el.innerHTML = `<p style="color:var(--text-secondary); margin:0;">No trained model metrics found yet. Run the training pipeline first.</p>`;
      return;
    }
    el.innerHTML = `
      <div style="display:flex; flex-direction:column; gap:12px;">
        <div class="feature-box">
          <div class="feature-box-label">URL Classifier (${escapeHtml(summary.url_model.name)})</div>
          <div style="display:flex; gap:14px; margin-top:4px; font-size:13px;">
            <span>Acc: <strong>${(summary.url_model.accuracy * 100).toFixed(1)}%</strong></span>
            <span>F1: <strong>${(summary.url_model.f1_score * 100).toFixed(1)}%</strong></span>
            <span>AUC: <strong>${summary.url_model.roc_auc.toFixed(3)}</strong></span>
          </div>
        </div>
        <div class="feature-box">
          <div class="feature-box-label">Text Classifier (${escapeHtml(summary.text_model.name)})</div>
          <div style="display:flex; gap:14px; margin-top:4px; font-size:13px;">
            <span>Acc: <strong>${(summary.text_model.accuracy * 100).toFixed(1)}%</strong></span>
            <span>F1: <strong>${(summary.text_model.f1_score * 100).toFixed(1)}%</strong></span>
            <span>AUC: <strong>${summary.text_model.roc_auc.toFixed(3)}</strong></span>
          </div>
        </div>
      </div>`;
  }

  /* ---------------- Scanners: URL, Email, Message ---------------- */

  function setButtonLoading(btn, loading, idleHtml) {
    if (!btn) return;
    btn.disabled = loading;
    if (loading) {
      btn.innerHTML = `<span class="spinner"></span><span>Analyzing...</span>`;
    } else {
      btn.innerHTML = idleHtml;
      if (window.lucide) window.lucide.createIcons();
    }
  }

  function initUrlScanner() {
    const form = document.getElementById("urlScanForm");
    const input = document.getElementById("urlInput");
    const btn = document.getElementById("urlScanBtn");
    const errBox = document.getElementById("urlErrorBox");
    const resultBox = document.getElementById("urlResultContainer");
    const idleHtml = btn?.innerHTML || "Analyze URL";

    form?.addEventListener("submit", async (e) => {
      e.preventDefault();
      errBox?.classList.add("hidden");
      const url = (input?.value || "").trim();
      if (!url) {
        errBox.textContent = "Please enter a URL to analyze.";
        errBox.classList.remove("hidden");
        return;
      }

      setButtonLoading(btn, true, idleHtml);
      try {
        const result = await apiRequest("/api/scan/url", {
          method: "POST",
          body: JSON.stringify({ url }),
        });
        renderScanResult(resultBox, result);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      } finally {
        setButtonLoading(btn, false, idleHtml);
      }
    });
  }

  function initEmailScanner() {
    const form = document.getElementById("emailScanForm");
    const subj = document.getElementById("emailSubject");
    const body = document.getElementById("emailContent");
    const btn = document.getElementById("emailScanBtn");
    const clearBtn = document.getElementById("emailClearBtn");
    const errBox = document.getElementById("emailErrorBox");
    const resultBox = document.getElementById("emailResultContainer");
    const idleHtml = btn?.innerHTML || "Analyze Email";

    clearBtn?.addEventListener("click", () => {
      if (subj) subj.value = "";
      if (body) body.value = "";
      errBox?.classList.add("hidden");
      resultBox?.classList.add("hidden");
    });

    form?.addEventListener("submit", async (e) => {
      e.preventDefault();
      errBox?.classList.add("hidden");
      const content = (body?.value || "").trim();
      const subject = (subj?.value || "").trim();
      if (content.length < 10 && subject.length < 10) {
        errBox.textContent = "Please paste at least 10 characters of email text.";
        errBox.classList.remove("hidden");
        return;
      }

      setButtonLoading(btn, true, idleHtml);
      try {
        const result = await apiRequest("/api/scan/email", {
          method: "POST",
          body: JSON.stringify({ subject, content }),
        });
        renderScanResult(resultBox, result);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      } finally {
        setButtonLoading(btn, false, idleHtml);
      }
    });
  }

  function initMessageScanner() {
    const form = document.getElementById("messageScanForm");
    const body = document.getElementById("messageContent");
    const btn = document.getElementById("messageScanBtn");
    const clearBtn = document.getElementById("messageClearBtn");
    const errBox = document.getElementById("messageErrorBox");
    const resultBox = document.getElementById("messageResultContainer");
    const idleHtml = btn?.innerHTML || "Analyze Message";

    clearBtn?.addEventListener("click", () => {
      if (body) body.value = "";
      errBox?.classList.add("hidden");
      resultBox?.classList.add("hidden");
    });

    form?.addEventListener("submit", async (e) => {
      e.preventDefault();
      errBox?.classList.add("hidden");
      const content = (body?.value || "").trim();
      if (content.length < 8) {
        errBox.textContent = "Please paste a message of at least 8 characters.";
        errBox.classList.remove("hidden");
        return;
      }

      setButtonLoading(btn, true, idleHtml);
      try {
        const result = await apiRequest("/api/scan/message", {
          method: "POST",
          body: JSON.stringify({ content }),
        });
        renderScanResult(resultBox, result);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      } finally {
        setButtonLoading(btn, false, idleHtml);
      }
    });
  }

  /* ---------------- Scan History ---------------- */

  function initHistory() {
    const searchEl = document.getElementById("historySearch");
    const typeEl = document.getElementById("historyType");
    const riskEl = document.getElementById("historyRisk");
    const fromEl = document.getElementById("historyDateFrom");
    const toEl = document.getElementById("historyDateTo");
    const resetBtn = document.getElementById("historyResetBtn");
    const exportBtn = document.getElementById("exportCsvBtn");
    const container = document.getElementById("historyTableContainer");

    const buildQueryParams = () => {
      const params = new URLSearchParams();
      if (searchEl?.value.trim()) params.set("q", searchEl.value.trim());
      if (typeEl?.value) params.set("scan_type", typeEl.value);
      if (riskEl?.value) params.set("risk_level", riskEl.value);
      if (fromEl?.value) params.set("date_from", fromEl.value);
      if (toEl?.value) params.set("date_to", toEl.value);
      return params.toString();
    };

    const loadHistory = async () => {
      const qs = buildQueryParams();
      try {
        const data = await apiRequest(`/api/scans${qs ? "?" + qs : ""}`, { method: "GET" });
        const scans = data.scans || [];
        if (!scans.length) {
          container.innerHTML = `
            <div class="empty-state">
              <h4>No matching scan records</h4>
              <p>Try adjusting your filters or run a new security scan.</p>
            </div>`;
          return;
        }

        const rows = scans
          .map(
            (s) => `
          <tr>
            <td style="color:var(--text-muted);">#${escapeHtml(s.id)}</td>
            <td><span class="badge badge-neutral">${escapeHtml(s.scan_type.toUpperCase())}</span></td>
            <td class="mono" style="max-width:300px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${escapeHtml(s.input_preview)}">${escapeHtml(s.input_preview)}</td>
            <td><strong>${escapeHtml(s.risk_score)}</strong>/100</td>
            <td><span class="badge ${riskBadgeClass(s.risk_level)}">${escapeHtml(s.risk_level)}</span></td>
            <td style="color:var(--text-secondary); white-space:nowrap;">${escapeHtml(formatDate(s.created_at))}</td>
            <td style="white-space:nowrap;">
              <a href="/results/${encodeURIComponent(s.id)}" class="btn btn-secondary btn-sm">View</a>
              <button type="button" class="btn btn-danger btn-sm" data-delete-id="${escapeHtml(s.id)}">Delete</button>
            </td>
          </tr>`
          )
          .join("");

        container.innerHTML = `
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Type</th>
                  <th>Input Preview</th>
                  <th>Risk Score</th>
                  <th>Risk Level</th>
                  <th>Timestamp</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>${rows}</tbody>
            </table>
          </div>`;

        container.querySelectorAll("[data-delete-id]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const id = btn.getAttribute("data-delete-id");
            if (!window.confirm(`Delete scan record #${id}?`)) return;
            try {
              await apiRequest(`/api/scans/${encodeURIComponent(id)}`, { method: "DELETE" });
              loadHistory();
            } catch (err) {
              alert(err.message);
            }
          });
        });
      } catch (err) {
        container.innerHTML = `<div class="alert alert-error">${escapeHtml(err.message)}</div>`;
      }
    };

    let debounceTimer = null;
    searchEl?.addEventListener("input", () => {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(loadHistory, 250);
    });
    [typeEl, riskEl, fromEl, toEl].forEach((el) => el?.addEventListener("change", loadHistory));

    resetBtn?.addEventListener("click", () => {
      if (searchEl) searchEl.value = "";
      if (typeEl) typeEl.value = "";
      if (riskEl) riskEl.value = "";
      if (fromEl) fromEl.value = "";
      if (toEl) toEl.value = "";
      loadHistory();
    });

    exportBtn?.addEventListener("click", () => {
      const qs = buildQueryParams();
      window.location.href = `/api/scans/export${qs ? "?" + qs : ""}`;
    });

    loadHistory();
  }

  function initScanResultPage() {
    const delBtn = document.getElementById("deleteSingleScanBtn");
    delBtn?.addEventListener("click", async () => {
      const id = delBtn.getAttribute("data-scan-id");
      if (!window.confirm(`Permanently delete scan record #${id}?`)) return;
      try {
        await apiRequest(`/api/scans/${encodeURIComponent(id)}`, { method: "DELETE" });
        window.location.href = "/history";
      } catch (err) {
        alert(err.message);
      }
    });
  }

  /* ---------------- Model Performance Page ---------------- */

  async function initModelPerformance() {
    const root = document.getElementById("metricsRoot");
    if (!root) return;

    try {
      const data = await apiRequest("/api/metrics", { method: "GET" });
      if (!data.available) {
        root.innerHTML = `
          <div class="card">
            <div class="alert alert-warning" style="margin-bottom:0;">
              <i data-lucide="alert-triangle"></i>
              <div>${escapeHtml(data.message || "Model metrics not available.")}</div>
            </div>
          </div>`;
        if (window.lucide) window.lucide.createIcons();
        return;
      }

      root.innerHTML = [
        renderModelSection("URL Phishing Classifier", data.url_model, "urlDistChart"),
        renderModelSection("Email & Scam Message Classifier", data.text_model, "textDistChart"),
      ].join("");

      if (window.lucide) window.lucide.createIcons();

      renderClassDistChart("urlDistChart", data.url_model.dataset.class_distribution);
      renderClassDistChart("textDistChart", data.text_model.dataset.class_distribution);
    } catch (err) {
      root.innerHTML = `<div class="alert alert-error">${escapeHtml(err.message)}</div>`;
    }
  }

  function renderModelSection(title, m, chartId) {
    const cm = m.metrics.confusion_matrix;
    const compRows = Object.entries(m.model_comparison || {})
      .map(
        ([name, vals]) => `
      <tr>
        <td><strong>${escapeHtml(name)}</strong> ${name === m.base_model ? '<span class="badge badge-info">Selected</span>' : ""}</td>
        <td>${(vals.accuracy * 100).toFixed(2)}%</td>
        <td>${(vals.precision * 100).toFixed(2)}%</td>
        <td>${(vals.recall * 100).toFixed(2)}%</td>
        <td>${(vals.f1_score * 100).toFixed(2)}%</td>
        <td>${vals.roc_auc.toFixed(4)}</td>
      </tr>`
      )
      .join("");

    const limitsHtml = (m.known_limitations || [])
      .map((l) => `<li>${escapeHtml(l)}</li>`)
      .join("");

    return `
      <div class="card" style="margin-bottom: 22px;">
        <div class="card-header">
          <div>
            <h3 class="card-title"><i data-lucide="cpu"></i> ${escapeHtml(title)}</h3>
            <p class="card-subtitle">
              Selected: <strong>${escapeHtml(m.selected_model)}</strong> &bull;
              Version: <strong>v${escapeHtml(m.version)}</strong> &bull;
              Trained: ${escapeHtml(formatDate(m.trained_at))}
            </p>
          </div>
          <span class="badge badge-low">Calibrated Probabilities</span>
        </div>

        <div class="grid-4" style="margin-bottom: 16px;">
          <div class="feature-box">
            <div class="feature-box-label">Accuracy</div>
            <div class="feature-box-value">${(m.metrics.accuracy * 100).toFixed(2)}%</div>
          </div>
          <div class="feature-box">
            <div class="feature-box-label">Precision</div>
            <div class="feature-box-value">${(m.metrics.precision * 100).toFixed(2)}%</div>
          </div>
          <div class="feature-box">
            <div class="feature-box-label">Recall</div>
            <div class="feature-box-value">${(m.metrics.recall * 100).toFixed(2)}%</div>
          </div>
          <div class="feature-box">
            <div class="feature-box-label">F1-Score / ROC-AUC</div>
            <div class="feature-box-value">${(m.metrics.f1_score * 100).toFixed(2)}% / ${m.metrics.roc_auc.toFixed(4)}</div>
          </div>
        </div>

        <div class="grid-2" style="margin-bottom: 16px;">
          <div>
            <h4 style="margin:0 0 10px; font-size:13.5px;">Held-Out Test Confusion Matrix (n = ${escapeHtml(m.dataset.test_size)})</h4>
            <div class="cm-grid">
              <div class="cm-cell">
                <strong style="color:var(--risk-low);">${escapeHtml(cm.tn)}</strong>
                <span>True Negative (Legitimate)</span>
              </div>
              <div class="cm-cell">
                <strong style="color:var(--risk-moderate);">${escapeHtml(cm.fp)}</strong>
                <span>False Positive</span>
              </div>
              <div class="cm-cell">
                <strong style="color:var(--risk-high);">${escapeHtml(cm.fn)}</strong>
                <span>False Negative</span>
              </div>
              <div class="cm-cell">
                <strong style="color:var(--accent-primary);">${escapeHtml(cm.tp)}</strong>
                <span>True Positive (Phishing/Scam)</span>
              </div>
            </div>
          </div>

          <div>
            <h4 style="margin:0 0 10px; font-size:13.5px;">Dataset Distribution (${escapeHtml(m.dataset.used_records)} deduplicated records)</h4>
            <div style="height:170px; position:relative;">
              <canvas id="${escapeHtml(chartId)}"></canvas>
            </div>
            <div style="font-size:12px; color:var(--text-secondary); margin-top:6px;">
              Source: ${escapeHtml(m.dataset.name)}
            </div>
          </div>
        </div>

        <h4 style="margin:0 0 10px; font-size:13.5px;">Model Comparison (Before Calibration)</h4>
        <div class="table-wrap" style="margin-bottom: 16px;">
          <table>
            <thead>
              <tr>
                <th>Algorithm</th>
                <th>Accuracy</th>
                <th>Precision</th>
                <th>Recall</th>
                <th>F1-Score</th>
                <th>ROC-AUC</th>
              </tr>
            </thead>
            <tbody>${compRows}</tbody>
          </table>
        </div>

        <h4 style="margin:0 0 8px; font-size:13.5px;">Known Limitations</h4>
        <ul class="rec-list">${limitsHtml}</ul>
      </div>`;
  }

  function renderClassDistChart(canvasId, dist) {
    if (!window.Chart) return;
    const ctx = document.getElementById(canvasId);
    if (!ctx || !dist) return;
    const labels = Object.keys(dist).map((k) => k.replace(/_/g, " ").toUpperCase());
    const values = Object.values(dist);
    new Chart(ctx, {
      type: "bar",
      data: {
        labels,
        datasets: [
          {
            label: "Records",
            data: values,
            backgroundColor: ["#22C55E", "#EF4444"],
            borderRadius: 6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: "#94A3B8" }, grid: { display: false } },
          y: { ticks: { color: "#94A3B8" }, grid: { color: "rgba(36, 50, 71, 0.5)" } },
        },
      },
    });
  }

  /* ---------------- Settings Page ---------------- */

  async function initSettings() {
    const form = document.getElementById("settingsForm");
    const storeRaw = document.getElementById("storeRawToggle");
    const modInput = document.getElementById("moderateThreshold");
    const highInput = document.getElementById("highThreshold");
    const feedback = document.getElementById("settingsFeedback");

    try {
      const data = await apiRequest("/api/settings", { method: "GET" });
      const s = data.settings || {};
      if (storeRaw) storeRaw.checked = s.store_raw_content === "true";
      if (modInput) modInput.value = s.moderate_risk_threshold || "35";
      if (highInput) highInput.value = s.high_risk_threshold || "70";
    } catch (err) {
      if (feedback) {
        feedback.className = "alert alert-error";
        feedback.textContent = err.message;
      }
    }

    form?.addEventListener("submit", async (e) => {
      e.preventDefault();
      feedback.className = "alert hidden";
      try {
        const res = await apiRequest("/api/settings", {
          method: "PUT",
          body: JSON.stringify({
            store_raw_content: Boolean(storeRaw?.checked),
            moderate_risk_threshold: Number(modInput?.value),
            high_risk_threshold: Number(highInput?.value),
          }),
        });
        feedback.className = "alert alert-success";
        feedback.textContent = res.message || "Settings saved.";
      } catch (err) {
        feedback.className = "alert alert-error";
        feedback.textContent = err.message;
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initShell();

    // Auto-initialize page controller without inline <script> tags (strict CSP compliant)
    const page = document.body?.dataset?.page || "";
    if (page === "overview" && document.getElementById("kpiTotal")) {
      initOverview();
    } else if (page === "url_scanner") {
      initUrlScanner();
    } else if (page === "email_scanner") {
      initEmailScanner();
    } else if (page === "message_scanner") {
      initMessageScanner();
    } else if (page === "history") {
      if (document.getElementById("historyTableContainer")) {
        initHistory();
      }
      if (document.getElementById("deleteSingleScanBtn")) {
        initScanResultPage();
      }
    } else if (page === "model_performance") {
      initModelPerformance();
    } else if (page === "settings") {
      initSettings();
    }
  });

  window.PhishGuard = {
    initOverview,
    initUrlScanner,
    initEmailScanner,
    initMessageScanner,
    initHistory,
    initScanResultPage,
    initModelPerformance,
    initSettings,
  };
})();
