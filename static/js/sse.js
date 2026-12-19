/* SSE client with automatic fallback to 2s polling */
(function () {
  window.IDSIPS = window.IDSIPS || {};
  const listeners = {};
  let source = null;
  let pollTimer = null;

  function emit(type, payload) {
    (listeners[type] || []).forEach((fn) => {
      try { fn(payload); } catch (e) { /* swallow handler errors */ }
    });
  }

  function setDot(live) {
    const dot = document.getElementById("sse-status-dot");
    const txt = document.getElementById("sse-status-text");
    if (dot) dot.classList.toggle("polling", !live);
    if (txt) txt.textContent = live ? "LIVE SSE" : "POLL 2S";
  }

  function startPolling() {
    setDot(false);
    if (pollTimer) return;
    pollTimer = setInterval(async () => {
      try {
        const st = await window.IDSIPS.apiFetch("/api/simulate/status");
        if (st && st.status) emit("sim_progress", st);
      } catch (e) { /* ignore transient */ }
    }, 2000);
  }

  window.IDSIPS.onEvent = function (type, fn) {
    listeners[type] = listeners[type] || [];
    listeners[type].push(fn);
  };

  window.IDSIPS.startStream = function () {
    if (!window.EventSource) {
      startPolling();
      return;
    }
    try {
      source = new EventSource("/api/stream");
      source.onopen = () => {
        setDot(true);
        if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      };
      ["hello", "alert", "alert_update", "mode", "sim_progress", "sim_complete", "topology_update"].forEach((ev) => {
        source.addEventListener(ev, (e) => {
          try {
            const data = JSON.parse(e.data);
            if (ev === "mode" && data.mode) window.IDSIPS.updateModePill(data.mode);
            emit(ev, data);
          } catch (_) { /* ignore malformed */ }
        });
      });
      source.onerror = () => {
        startPolling();
      };
    } catch (_) {
      startPolling();
    }
  };

  document.addEventListener("DOMContentLoaded", () => {
    if (document.getElementById("sse-status-dot")) {
      window.IDSIPS.startStream();
    }
  });
})();
