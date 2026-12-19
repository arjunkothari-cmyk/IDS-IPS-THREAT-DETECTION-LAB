/* Global helpers: CSRF-aware fetch, toasts, severity/status badges, escapeHtml */
(function () {
  window.IDSIPS = window.IDSIPS || {};

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  window.IDSIPS.apiFetch = async function (url, options = {}) {
    const opts = Object.assign({ headers: {} }, options);
    opts.headers = Object.assign(
      { "X-CSRF-Token": getCsrfToken(), "Accept": "application/json" },
      options.headers || {}
    );
    if (opts.body && typeof opts.body === "object" && !(opts.body instanceof FormData)) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(url, opts);
    if (res.status === 401) {
      window.location.href = "/login";
      throw new Error("Unauthorized");
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  };

  window.IDSIPS.esc = function (str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  };

  window.IDSIPS.toast = function (msg) {
    let box = document.getElementById("toast-container");
    if (!box) {
      box = document.createElement("div");
      box.id = "toast-container";
      box.className = "toast-container";
      document.body.appendChild(box);
    }
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => el.remove(), 3400);
  };

  window.IDSIPS.severityBadge = function (sev) {
    const s = String(sev || "LOW").toUpperCase();
    const cls = s === "CRITICAL" ? "badge-critical" : s === "HIGH" ? "badge-high" : s === "MEDIUM" ? "badge-medium" : "badge-low";
    const icon = s === "CRITICAL" ? "◆" : s === "HIGH" ? "▲" : s === "MEDIUM" ? "●" : "○";
    return `<span class="badge ${cls}">${icon} ${window.IDSIPS.esc(s)}</span>`;
  };

  window.IDSIPS.statusBadge = function (status) {
    const st = String(status || "").toUpperCase();
    if (st === "BLOCKED" || st === "ACL_BLOCKED") return `<span class="badge badge-blocked">🛡 ${window.IDSIPS.esc(st)}</span>`;
    if (st === "UP" || st === "FULL" || st === "ACTIVE") return `<span class="badge badge-up">✓ ${window.IDSIPS.esc(st)}</span>`;
    if (st === "DOWN" || st === "INIT") return `<span class="badge badge-down">✕ ${window.IDSIPS.esc(st)}</span>`;
    if (st === "DEGRADED" || st === "ALERT") return `<span class="badge badge-degraded">! ${window.IDSIPS.esc(st)}</span>`;
    return `<span class="badge badge-neutral">${window.IDSIPS.esc(st || "INFO")}</span>`;
  };

  window.IDSIPS.updateModePill = function (mode) {
    const pill = document.getElementById("global-mode-pill");
    if (!pill) return;
    pill.textContent = `MODE: ${mode}`;
    pill.classList.toggle("is-ips", mode === "IPS");
  };
})();
