(function () {
  "use strict";

  const $ = id => document.getElementById(id);
  const base = () => String(window.CYVORA_CONFIG?.API_BASE_URL || "").replace(/\/+$/, "");
  const esc = value => String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[char]);

  function readableError(value) {
    if (value == null) return "";
    if (Array.isArray(value)) return value.map(readableError).filter(Boolean).join(" ");
    if (typeof value === "object") {
      return Object.entries(value).map(([key, detail]) =>
        key + ": " + readableError(detail)
      ).join(" ");
    }
    return String(value);
  }

  async function request(path, options = {}) {
    const token = await window.CyvoraAuth?.getBearerToken?.();
    if (!token) throw new Error("Please sign in to submit and view reports.");

    let response;
    try {
      response = await fetch(base() + "/api/v1/reports/" + path, {
        ...options,
        headers: {
          Authorization: "Bearer " + token,
          ...(options.headers || {})
        }
      });
    } catch (_error) {
      throw new Error("CYVORA could not reach the reporting service. Check your connection and try again.");
    }

    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(readableError(data.detail || data.error || data) ||
        "Request failed (" + response.status + "). Please try again.");
    }
    return data;
  }

  function date(value) {
    if (!value) return "Date unavailable";
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? "Date unavailable" : parsed.toLocaleString();
  }

  function render(rows) {
    const box = $("reportsList");
    if (!Array.isArray(rows) || !rows.length) {
      box.innerHTML = '<div class="cv-empty">No reports have been submitted from this account yet. Your reports will appear here.</div>';
      return;
    }

    box.innerHTML = rows.map(report =>
      '<article class="cv-row" style="display:block">' +
        '<div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap">' +
          '<strong>' + esc(report.kind || "Incident report") + '</strong>' +
          '<span class="cv-tag">' + esc(String(report.status || "submitted").replace(/_/g, " ").toUpperCase()) + '</span>' +
        '</div>' +
        '<div class="cv-muted" style="margin-top:5px">' +
          esc(report.module_type || "CYVORA") + " · " + esc(date(report.created_at)) +
        '</div>' +
        '<div style="margin-top:7px;font-size:13px">' + esc(report.target || "Incident details") + '</div>' +
        '<div class="cv-muted" style="margin-top:5px">' + esc(report.summary || "No additional notes") + '</div>' +
        '<div class="cv-muted" style="margin-top:5px">Assessment: ' + esc(report.verdict || "Unverified") + '</div>' +
      '</article>'
    ).join("");
  }

  async function load() {
    const box = $("reportsList");
    box.innerHTML = '<div class="cv-empty">Loading reports…</div>';
    try {
      render(await request("mine/"));
    } catch (error) {
      box.innerHTML = '<div class="cv-empty">' + esc(error.message) + '</div>';
    }
  }

  $("reportForm").addEventListener("submit", async event => {
    event.preventDefault();
    const button = $("submitReport");
    const feedback = $("reportFeedback");
    button.disabled = true;
    feedback.textContent = "Submitting securely…";

    try {
      const result = await request("submit/", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          module_type: $("reportModule").value,
          target_value: $("reportTarget").value.trim(),
          verdict: $("reportVerdict").value,
          risk_level: $("reportRisk").value,
          notes: $("reportNotes").value.trim()
        })
      });
      feedback.textContent = result.message || "Report saved.";
      $("reportForm").reset();
      await load();
    } catch (error) {
      feedback.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });

  $("refreshReports").addEventListener("click", load);
  load();
})();
