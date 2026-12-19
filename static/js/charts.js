/* Dashboard Chart.js rendering using strict 60/30/10 palette only */
(function () {
  window.IDSIPS = window.IDSIPS || {};
  const instances = {};

  const PALETTE = {
    forestDeep: "#082B20",
    forest: "#0B3D2E",
    forestSurface: "#14532D",
    forestLight: "#1B6B45",
    sandBorder: "#D9CBAA",
    sandCard: "#E8DCC3",
    purplePrimary: "#7C3AED",
    purpleBright: "#A855F7",
    purplePressed: "#5B21B6",
    textDark: "#1A1A1A",
  };

  function makeOrUpdate(id, config) {
    const canvas = document.getElementById(id);
    if (!canvas || !window.Chart) return;
    if (instances[id]) {
      instances[id].destroy();
    }
    instances[id] = new Chart(canvas.getContext("2d"), config);
  }

  window.IDSIPS.renderDashboardCharts = function (charts) {
    if (!window.Chart) return;

    Chart.defaults.color = PALETTE.textDark;
    Chart.defaults.font.family = 'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';

    // 1. Timeline line chart (Alerts over last 12h)
    const tl = charts.timeline || [];
    makeOrUpdate("chart-timeline", {
      type: "line",
      data: {
        labels: tl.map((d) => d.label),
        datasets: [{
          label: "Alerts",
          data: tl.map((d) => d.count),
          borderColor: PALETTE.purplePrimary,
          backgroundColor: "rgba(124, 58, 237, 0.16)",
          borderWidth: 2.5,
          tension: 0.35,
          fill: true,
          pointBackgroundColor: PALETTE.purplePrimary,
          pointRadius: 3.5,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          y: { beginAtZero: true, grid: { color: "rgba(26,26,26,0.08)" } },
          x: { grid: { display: false } },
        },
      },
    });

    // 2. Attack Type doughnut
    const bt = charts.by_type || [];
    const donutColors = [
      PALETTE.purplePrimary,
      PALETTE.forestSurface,
      PALETTE.purpleBright,
      PALETTE.forestLight,
      PALETTE.purplePressed,
      PALETTE.forestDeep,
    ];
    makeOrUpdate("chart-types", {
      type: "doughnut",
      data: {
        labels: bt.map((d) => d.label),
        datasets: [{
          data: bt.map((d) => d.value),
          backgroundColor: bt.map((_, i) => donutColors[i % donutColors.length]),
          borderColor: "#F5EFE0",
          borderWidth: 2,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "60%",
        plugins: { legend: { position: "bottom", labels: { boxWidth: 10, font: { size: 11 } } } },
      },
    });

    // 3. Severity bar
    const bs = charts.by_severity || [];
    const sevColor = (label) => {
      const s = String(label).toUpperCase();
      if (s === "CRITICAL") return PALETTE.purplePrimary;
      if (s === "HIGH") return PALETTE.purpleBright;
      if (s === "MEDIUM") return PALETTE.forestSurface;
      return PALETTE.forestLight;
    };
    makeOrUpdate("chart-severity", {
      type: "bar",
      data: {
        labels: bs.map((d) => d.label),
        datasets: [{
          label: "Alerts",
          data: bs.map((d) => d.value),
          backgroundColor: bs.map((d) => sevColor(d.label)),
          borderRadius: 8,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { y: { beginAtZero: true, grid: { color: "rgba(26,26,26,0.08)" } }, x: { grid: { display: false } } },
      },
    });

    // 4. Top Attackers horizontal bar
    const ta = charts.top_attackers || [];
    makeOrUpdate("chart-attackers", {
      type: "bar",
      data: {
        labels: ta.map((d) => d.label),
        datasets: [{
          label: "Events",
          data: ta.map((d) => d.value),
          backgroundColor: ta.map((_, i) => (i === 0 ? PALETTE.purplePrimary : PALETTE.forestSurface)),
          borderRadius: 8,
        }],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { x: { beginAtZero: true, grid: { color: "rgba(26,26,26,0.08)" } }, y: { grid: { display: false } } },
      },
    });

    // 5. Targeted VLANs bar
    const bv = charts.by_vlan || [];
    makeOrUpdate("chart-vlans", {
      type: "bar",
      data: {
        labels: bv.map((d) => d.label),
        datasets: [{
          label: "Alerts",
          data: bv.map((d) => d.value),
          backgroundColor: bv.map((d) => (d.label === "VLAN 50" ? PALETTE.purplePrimary : PALETTE.forestLight)),
          borderRadius: 8,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { y: { beginAtZero: true, grid: { color: "rgba(26,26,26,0.08)" } }, x: { grid: { display: false } } },
      },
    });
  };
})();
