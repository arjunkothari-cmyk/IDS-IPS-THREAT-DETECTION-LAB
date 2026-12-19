/* Demo Mode: 50-attack live simulator, Case-Study Replay Player, Chaos console */
(function () {
  window.IDSIPS = window.IDSIPS || {};
  let simPoll = null;
  let activeCase = null;
  let caseStepIdx = 0;
  let caseTimer = null;
  let topoData = null;

  function renderMiniTopo(path = []) {
    const svg = document.getElementById("demo-mini-topo");
    if (!svg || !topoData) return;
    window.IDSIPS.renderTopologySvg(svg, topoData, { overlay: "security", attackPath: path });
  }

  function updateSimUI(run) {
    const pct = run.total_attacks ? Math.round((run.completed_attacks / run.total_attacks) * 100) : 0;
    const bar = document.getElementById("sim-progress-bar");
    const statusTxt = document.getElementById("sim-status-text");
    if (bar) bar.style.width = `${pct}%`;
    if (statusTxt) statusTxt.textContent = `${run.status} — ${run.completed_attacks}/${run.total_attacks} attacks (${pct}%)`;

    const elDet = document.getElementById("sim-detected");
    const elBlk = document.getElementById("sim-blocked");
    const elMttd = document.getElementById("sim-mttd");
    const elMttb = document.getElementById("sim-mttb");
    if (elDet) elDet.textContent = run.detected_count ?? 0;
    if (elBlk) elBlk.textContent = run.blocked_count ?? 0;
    if (elMttd) elMttd.textContent = run.mttd_ms != null ? `${run.mttd_ms} ms` : "—";
    if (elMttb) elMttb.textContent = run.mttb_ms != null ? `${run.mttb_ms} ms` : "—";

    const bd = document.getElementById("sim-breakdown");
    if (bd && run.breakdown) {
      const entries = Object.entries(run.breakdown);
      bd.innerHTML = entries.map(([k, v]) =>
        `<span class="badge badge-neutral">${window.IDSIPS.esc(k)}: <strong>${v}</strong></span>`
      ).join(" ");
    }

    if (run.status === "COMPLETED" && simPoll) {
      clearInterval(simPoll);
      simPoll = null;
      const btn = document.getElementById("btn-run-sim");
      if (btn) btn.disabled = false;
      window.IDSIPS.toast(`Simulation completed: ${run.completed_attacks} attacks (${run.blocked_count} blocked).`);
    }
  }

  function appendFeedItem(alert) {
    const feed = document.getElementById("sim-live-feed");
    if (!feed) return;
    const div = document.createElement("div");
    div.className = "ticker-item";
    div.innerHTML = `
      <div>
        <strong>${window.IDSIPS.esc(alert.type)}</strong>
        <span class="mono"> ${window.IDSIPS.esc(alert.src_ip)} → ${window.IDSIPS.esc(alert.dst_ip)}</span>
        <div style="font-size:11px;opacity:0.75">${window.IDSIPS.esc(alert.sensor)} · ${window.IDSIPS.esc((alert.mitre_ids || []).join(", "))}</div>
      </div>
      <div>${window.IDSIPS.statusBadge(alert.action)}</div>
    `;
    feed.prepend(div);
    while (feed.children.length > 25) feed.lastChild.remove();
  }

  function renderCaseStep() {
    const box = document.getElementById("case-step-display");
    if (!box || !activeCase) return;
    const steps = activeCase.steps || [];
    const s = steps[caseStepIdx];
    if (!s) return;
    box.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <span class="badge badge-critical">Step ${s.step} / ${steps.length} · ${window.IDSIPS.esc(s.phase)}</span>
        <span class="badge badge-neutral mono">${window.IDSIPS.esc(s.mitre || "")}</span>
      </div>
      <h4 style="margin-bottom:4px;">${window.IDSIPS.esc(s.title)}</h4>
      <p style="margin:0 0 8px;font-size:13px;">${window.IDSIPS.esc(s.detail)}</p>
      <div class="code-block">${window.IDSIPS.esc(s.evidence)}</div>
      <div style="display:flex;justify-content:space-between;margin-top:10px;font-size:12px;">
        <span><strong>Rule:</strong> ${window.IDSIPS.esc(s.rule || "—")}</span>
        <span><strong>Response:</strong> ${window.IDSIPS.esc(s.response)}</span>
      </div>
    `;
    renderMiniTopo(activeCase.attack_path || []);
  }

  window.IDSIPS.initDemoPage = async function () {
    topoData = await window.IDSIPS.apiFetch("/api/topology");
    renderMiniTopo([]);

    // Bind SSE events
    window.IDSIPS.onEvent("alert", appendFeedItem);
    window.IDSIPS.onEvent("sim_progress", updateSimUI);
    window.IDSIPS.onEvent("sim_complete", updateSimUI);

    // Run 50-attack simulation
    const btnRun = document.getElementById("btn-run-sim");
    if (btnRun) {
      btnRun.addEventListener("click", async () => {
        btnRun.disabled = true;
        const modeSel = document.getElementById("sim-mode-select");
        const seedInp = document.getElementById("sim-seed-input");
        const feed = document.getElementById("sim-live-feed");
        if (feed) feed.innerHTML = "";
        renderMiniTopo(["ATTACKER-EXT", "ISP-R", "IPS-1", "CORE-R1", "DIST-SW1", "SRV-SW", "WEB-SRV"]);
        try {
          const run = await window.IDSIPS.apiFetch("/api/simulate/attack", {
            method: "POST",
            body: { mode: modeSel ? modeSel.value : "IPS", seed: seedInp && seedInp.value ? Number(seedInp.value) : null },
          });
          updateSimUI(run);
          if (simPoll) clearInterval(simPoll);
          simPoll = setInterval(async () => {
            try {
              const st = await window.IDSIPS.apiFetch(`/api/simulate/status?run_id=${run.id}`);
              updateSimUI(st);
            } catch (_) { /* ignore */ }
          }, 1200);
        } catch (err) {
          btnRun.disabled = false;
          window.IDSIPS.toast(err.message);
        }
      });
    }

    // Load Case Studies
    const btnCases = document.getElementById("btn-load-cases");
    if (btnCases) {
      btnCases.addEventListener("click", async () => {
        const res = await window.IDSIPS.apiFetch("/api/cases");
        const list = document.getElementById("cases-list");
        list.innerHTML = (res.items || []).map((c) => `
          <div class="card card-sand" style="cursor:pointer;padding:12px;" data-case-id="${window.IDSIPS.esc(c.id)}">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
              <strong>${window.IDSIPS.esc(c.title)}</strong>
              ${window.IDSIPS.severityBadge(c.severity)}
            </div>
            <p style="font-size:12px;margin:6px 0 4px;">${window.IDSIPS.esc(c.summary)}</p>
            <div style="font-size:11px;opacity:0.75;">Lesson: ${window.IDSIPS.esc(c.lesson)}</div>
          </div>
        `).join("");
        list.querySelectorAll("[data-case-id]").forEach((card) => {
          card.addEventListener("click", () => {
            activeCase = res.items.find((x) => x.id === card.getAttribute("data-case-id"));
            caseStepIdx = 0;
            if (caseTimer) { clearInterval(caseTimer); caseTimer = null; }
            document.getElementById("case-player-card").style.display = "block";
            document.getElementById("case-player-title").textContent = activeCase.title;
            renderCaseStep();
          });
        });
        window.IDSIPS.toast("Loaded 3 narrated Case Studies.");
      });
    }

    const btnPrev = document.getElementById("btn-case-prev");
    const btnNext = document.getElementById("btn-case-next");
    const btnPlay = document.getElementById("btn-case-play");
    if (btnPrev) btnPrev.addEventListener("click", () => {
      if (!activeCase) return;
      caseStepIdx = Math.max(0, caseStepIdx - 1);
      renderCaseStep();
    });
    if (btnNext) btnNext.addEventListener("click", () => {
      if (!activeCase) return;
      caseStepIdx = Math.min(activeCase.steps.length - 1, caseStepIdx + 1);
      renderCaseStep();
    });
    if (btnPlay) btnPlay.addEventListener("click", () => {
      if (!activeCase) return;
      if (caseTimer) { clearInterval(caseTimer); caseTimer = null; btnPlay.textContent = "Play"; return; }
      btnPlay.textContent = "Pause";
      caseTimer = setInterval(() => {
        if (caseStepIdx < activeCase.steps.length - 1) {
          caseStepIdx += 1;
          renderCaseStep();
        } else {
          clearInterval(caseTimer);
          caseTimer = null;
          btnPlay.textContent = "Play";
        }
      }, 1800);
    });

    // Chaos Controls
    document.querySelectorAll("[data-chaos-action]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const targetType = btn.getAttribute("data-chaos-type");
        const targetId = btn.getAttribute("data-chaos-id");
        const action = btn.getAttribute("data-chaos-action");
        try {
          const res = await window.IDSIPS.apiFetch("/api/chaos", {
            method: "POST",
            body: { target_type: targetType, target_id: targetId, action },
          });
          topoData = await window.IDSIPS.apiFetch("/api/topology");
          renderMiniTopo([]);
          const out = document.getElementById("chaos-output");
          if (out) {
            out.textContent = `OSPF FULL: ${res.ospf.up}/${res.ospf.total} | EtherChannels UP: ${res.stp.up}/${res.stp.total} | Failed devices: ${res.failed_devices.join(", ") || "none"} | Failed links: ${res.failed_links.join(", ") || "none"}`;
          }
          window.IDSIPS.toast(`Chaos ${action.toUpperCase()}: ${targetId}`);
        } catch (err) {
          window.IDSIPS.toast(err.message);
        }
      });
    });

    // Reset Lab
    const btnReset = document.getElementById("btn-lab-reset");
    if (btnReset) {
      btnReset.addEventListener("click", async () => {
        try {
          await window.IDSIPS.apiFetch("/api/lab/reset", { method: "POST" });
          topoData = await window.IDSIPS.apiFetch("/api/topology");
          renderMiniTopo([]);
          const out = document.getElementById("chaos-output");
          if (out) out.textContent = "Lab reset to baseline healthy state. All devices, links, and HSRP groups UP.";
          window.IDSIPS.toast("Lab reset successfully.");
        } catch (err) {
          window.IDSIPS.toast(err.message);
        }
      });
    }
  };
})();
