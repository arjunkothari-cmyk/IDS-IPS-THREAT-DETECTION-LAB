/* Interactive Inline SVG Topology Renderer (Layer 2 / Layer 3 / HSRP / Security overlays, device drawer, PNG export) */
(function () {
  window.IDSIPS = window.IDSIPS || {};
  const SVG_NS = "http://www.w3.org/2000/svg";

  function el(tag, attrs = {}, parent = null) {
    const node = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs).forEach(([k, v]) => {
      if (v !== null && v !== undefined) node.setAttribute(k, String(v));
    });
    if (parent) parent.appendChild(node);
    return node;
  }

  const BANDS = [
    { label: "INTERNET / EXTERNAL", y: 18, h: 86 },
    { label: "PERIMETER INLINE IPS", y: 112, h: 74 },
    { label: "CORE LAYER (OSPF AREA 0)", y: 196, h: 98 },
    { label: "DISTRIBUTION LAYER (MLS / HSRP / SPAN)", y: 308, h: 124 },
    { label: "ACCESS LAYER (LACP ETHERCHANNEL)", y: 446, h: 126 },
    { label: "END HOSTS, VOIP, WLAN & SERVER FARM", y: 586, h: 162 },
  ];

  function drawDeviceShape(g, dev) {
    const t = dev.device_type;
    const isDown = dev.status === "DOWN";
    const fill = isDown ? "#E8DCC3" : (t === "ips" || t === "ids" || t === "attacker") ? "#14532D" : "#F5EFE0";
    const stroke = (t === "ips" || t === "ids" || t === "attacker") ? "#A855F7" : "#D9CBAA";

    if (t === "router" || t === "cloud") {
      el("circle", { cx: 0, cy: 0, r: 22, fill, stroke, "stroke-width": 2, class: "node-shape" }, g);
    } else if (t === "mls" || t === "switch") {
      el("rect", { x: -30, y: -17, width: 60, height: 34, rx: 8, fill, stroke, "stroke-width": 2, class: "node-shape" }, g);
    } else if (t === "ips" || t === "ids") {
      el("polygon", { points: "0,-22 24,0 0,22 -24,0", fill, stroke, "stroke-width": 2.2, class: "node-shape" }, g);
    } else if (t === "attacker") {
      el("polygon", { points: "0,-22 22,16 -22,16", fill, stroke: "#A855F7", "stroke-width": 2.2, class: "node-shape" }, g);
    } else {
      el("rect", { x: -24, y: -16, width: 48, height: 32, rx: 7, fill, stroke, "stroke-width": 1.8, class: "node-shape" }, g);
    }

    const shortIcon = {
      router: "RTR", cloud: "ISP", mls: "MLS", switch: "SW",
      ips: "IPS", ids: "IDS", attacker: "ATK", server: "SRV",
      host: "PC", voip: "CME", wlc: "WLC", ap: "AP",
    }[t] || "DEV";

    const txtColor = (t === "ips" || t === "ids" || t === "attacker") && !isDown ? "#FFFFFF" : "#1A1A1A";
    const iconTxt = el("text", {
      x: 0, y: 4, "text-anchor": "middle", "font-size": 10, "font-weight": 800,
      fill: txtColor, "font-family": "ui-monospace, Consolas, monospace",
    }, g);
    iconTxt.textContent = isDown ? "DOWN" : shortIcon;

    const label = el("text", {
      x: 0, y: 34, "text-anchor": "middle", "font-size": 10, "font-weight": 700,
      fill: "#FFFFFF", "font-family": "Inter, sans-serif",
    }, g);
    label.textContent = dev.hostname;
  }

  window.IDSIPS.renderTopologySvg = function (svgEl, topo, opts = {}) {
    if (!svgEl || !topo) return;
    const overlay = opts.overlay || "l2";
    const selectedId = opts.selectedId || null;
    const attackPath = opts.attackPath || [];
    const onSelectDevice = opts.onSelectDevice || (() => {});
    const onSelectLink = opts.onSelectLink || (() => {});

    svgEl.innerHTML = "";
    svgEl.setAttribute("viewBox", "0 0 1200 760");

    // Background
    el("rect", { x: 0, y: 0, width: 1200, height: 760, fill: "#082B20", rx: 14 }, svgEl);

    // Layer bands
    BANDS.forEach((b) => {
      el("rect", {
        x: 16, y: b.y, width: 1168, height: b.h, rx: 12,
        fill: "#0B3D2E", "fill-opacity": 0.72, stroke: "rgba(255,255,255,0.08)",
      }, svgEl);
      const t = el("text", {
        x: 30, y: b.y + 18, "font-size": 10, "font-weight": 700,
        fill: "rgba(255,255,255,0.58)", "letter-spacing": "0.08em",
      }, svgEl);
      t.textContent = b.label;
    });

    const devMap = {};
    topo.devices.forEach((d) => { devMap[d.id] = d; });

    // Links
    const linksLayer = el("g", { class: "links-layer" }, svgEl);
    topo.links.forEach((l) => {
      const s = devMap[l.source];
      const t = devMap[l.target];
      if (!s || !t) return;

      const isDown = l.status === "DOWN";
      const isDegraded = l.status === "DEGRADED";
      const isSpan = l.type === "span";
      const isBundle = Boolean(l.bundle);

      let stroke = "rgba(232, 220, 195, 0.55)";
      let width = 2;
      let dash = null;

      if (overlay === "l3" && l.type === "routed") { stroke = "#A855F7"; width = 3; }
      else if (overlay === "security" && (l.type === "inline" || isSpan)) { stroke = "#A855F7"; width = 2.8; }
      else if (overlay === "hsrp" && l.bundle === "Po1") { stroke = "#A855F7"; width = 3; }
      else if (isSpan) { stroke = "rgba(168, 85, 247, 0.65)"; dash = "5 5"; }

      if (isDown) { stroke = "#E8DCC3"; dash = "6 5"; }
      else if (isDegraded) { stroke = "#A855F7"; dash = "4 3"; }

      const lg = el("g", { style: "cursor:pointer" }, linksLayer);
      lg.addEventListener("click", (ev) => { ev.stopPropagation(); onSelectLink(l); });

      if (isBundle) {
        // Draw parallel lines for EtherChannel LACP bundle
        const dx = t.x - s.x;
        const dy = t.y - s.y;
        const len = Math.hypot(dx, dy) || 1;
        const ox = (-dy / len) * 3;
        const oy = (dx / len) * 3;
        el("line", { x1: s.x + ox, y1: s.y + oy, x2: t.x + ox, y2: t.y + oy, stroke, "stroke-width": 2, "stroke-dasharray": dash }, lg);
        el("line", { x1: s.x - ox, y1: s.y - oy, x2: t.x - ox, y2: t.y - oy, stroke, "stroke-width": 2, "stroke-dasharray": dash }, lg);
        const mx = (s.x + t.x) / 2;
        const my = (s.y + t.y) / 2;
        const tag = el("rect", { x: mx - 18, y: my - 9, width: 36, height: 15, rx: 4, fill: "#14532D", stroke: "#D9CBAA", "stroke-width": 0.8 }, lg);
        tag.setAttribute("aria-label", l.bundle);
        const lbl = el("text", { x: mx, y: my + 2, "text-anchor": "middle", "font-size": 8.5, "font-weight": 700, fill: "#FFFFFF" }, lg);
        lbl.textContent = l.bundle + (isDegraded ? "!" : "");
      } else {
        el("line", { x1: s.x, y1: s.y, x2: t.x, y2: t.y, stroke, "stroke-width": width, "stroke-dasharray": dash }, lg);
        if (overlay === "l3" && l.subnet) {
          const lbl = el("text", { x: (s.x + t.x) / 2, y: (s.y + t.y) / 2 - 5, "text-anchor": "middle", "font-size": 9, fill: "#F5EFE0", "font-family": "ui-monospace, monospace" }, lg);
          lbl.textContent = l.subnet;
        }
      }
    });

    // Animated Attack Path (if provided)
    if (attackPath && attackPath.length >= 2) {
      const pts = attackPath.map((id) => devMap[id]).filter(Boolean);
      if (pts.length >= 2) {
        const dStr = pts.map((p, i) => `${i === 0 ? "M" : "L"} ${p.x} ${p.y}`).join(" ");
        el("path", { d: dStr, class: "attack-path-line" }, svgEl);
        const last = pts[pts.length - 1];
        const bg = el("rect", { x: last.x - 36, y: last.y - 44, width: 72, height: 18, rx: 9, fill: "#7C3AED" }, svgEl);
        bg.setAttribute("aria-label", "Blocked Marker");
        const bt = el("text", { x: last.x, y: last.y - 31, "text-anchor": "middle", "font-size": 9, "font-weight": 800, fill: "#FFFFFF" }, svgEl);
        bt.textContent = "BLOCKED";
      }
    }

    // Nodes
    const nodesLayer = el("g", { class: "nodes-layer" }, svgEl);
    topo.devices.forEach((dev) => {
      const g = el("g", {
        transform: `translate(${dev.x}, ${dev.y})`,
        class: `topo-node ${dev.id === selectedId ? "selected" : ""} ${dev.status === "DOWN" ? "down" : ""}`,
        role: "button",
        tabindex: "0",
        "aria-label": `${dev.hostname} (${dev.role})`,
      }, nodesLayer);
      drawDeviceShape(g, dev);

      // HSRP overlay badge on distribution switches
      if (overlay === "hsrp" && (dev.id === "DIST-SW1" || dev.id === "DIST-SW2")) {
        const actCount = (topo.hsrp_status || []).filter((h) => h.active === dev.id).length;
        el("rect", { x: -34, y: -38, width: 68, height: 16, rx: 8, fill: "#7C3AED" }, g);
        const ht = el("text", { x: 0, y: -27, "text-anchor": "middle", "font-size": 8.5, "font-weight": 700, fill: "#FFFFFF" }, g);
        ht.textContent = `ACTIVE: ${actCount}`;
      }

      // Layer 2 VLAN chip on hosts/servers
      if (overlay === "l2" && dev.vlan) {
        const vt = el("text", { x: 0, y: -23, "text-anchor": "middle", "font-size": 8.5, fill: "#E8DCC3", "font-weight": 700 }, g);
        vt.textContent = `V${dev.vlan}`;
      }

      g.addEventListener("click", () => onSelectDevice(dev));
      g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") onSelectDevice(dev); });
    });
  };

  window.IDSIPS.exportSvgAsPng = function (svgEl, filename = "enterprise_topology.png") {
    if (!svgEl) return;
    const serializer = new XMLSerializer();
    const source = serializer.serializeToString(svgEl);
    const svgBlob = new Blob([source], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(svgBlob);
    const img = new Image();
    img.onload = () => {
      try {
        const canvas = document.createElement("canvas");
        canvas.width = 1200;
        canvas.height = 760;
        const ctx = canvas.getContext("2d");
        ctx.fillStyle = "#082B20";
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        const pngUrl = canvas.toDataURL("image/png");
        const a = document.createElement("a");
        a.href = pngUrl;
        a.download = filename;
        a.click();
        window.IDSIPS.toast("Topology exported as PNG.");
      } catch (_) {
        // Fallback SVG download
        const a = document.createElement("a");
        a.href = url;
        a.download = filename.replace(".png", ".svg");
        a.click();
        window.IDSIPS.toast("PNG fallback: downloaded as SVG.");
      }
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    };
    img.onerror = () => {
      const a = document.createElement("a");
      a.href = url;
      a.download = filename.replace(".png", ".svg");
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    };
    img.src = url;
  };
})();
