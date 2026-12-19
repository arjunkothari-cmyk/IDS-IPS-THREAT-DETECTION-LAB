# Portfolio Pitch — IDS-IPS Threat Detection Lab

## 60-Second Pitch
I built **IDS-IPS Threat Detection Lab — Enterprise Secure Network**, a full-stack SOC/NOC simulator paired with Cisco Packet Tracer 8.x configs for a redundant three-tier enterprise campus. It models VLAN segmentation, OSPF Area 0, HSRP load sharing, LACP EtherChannels, named extended ACLs, and SSH-only hardening from a single Python source of truth. On top sits a stateful 6-rule detection engine mapped to MITRE ATT&CK with an IPS responder, SSE live streaming, chaos failure injection, an ACL packet tracer tool, and a graph-based SPOF analyzer proving zero single points of failure.

## 6 Resume Bullet Points
- Architected a redundant three-tier enterprise campus simulator (Core, Distribution, Access) with OSPF Area 0, HSRP load sharing, LACP EtherChannels, Rapid-PVST, and named extended ACLs driven by a single source of truth (`network_topology.py`).
- Engineered a stateful 6-rule IDS/IPS detection engine (Port Scan, Brute Force, SQLi evasion, DDoS, DNS Tunneling with Shannon entropy, VLAN Hopping) mapped to MITRE ATT&CK with deterministic sliding-window unit tests.
- Built an IPS responder featuring IDS/IPS mode switching, infrastructure whitelisting, TTL auto-unblocking, dropped-packet counting, and full analyst audit logging.
- Implemented a graph-based Resilience / SPOF Analyzer proving 0 single points of failure across the redundant core and distribution layers, paired with a live Chaos failure-injection console.
- Delivered a responsive offline-first SOC dashboard (Flask 3, SQLite, SSE + polling fallback, inline SVG topology, vendored Chart.js) with CSRF protection, security headers, CSV/JSON exports, and automated palette/safety tests.
- Produced complete Cisco Packet Tracer 8.x documentation and 10 paste-ready CLI device configs aligned 1:1 with the web simulator.

## Interview Talking Points
- **Why one gunicorn worker?** In-memory SSE pub/sub queues and active simulation/chaos state live in process memory; multi-worker deployments would require Redis pub/sub.
- **Why map VLAN Hopping to T1599?** MITRE ATT&CK Enterprise lacks a dedicated double-tagging ID; T1599 (Network Boundary Bridging) best captures crossing segmented Layer 2 trust boundaries.
- **Why is simulation honesty important?** Security tools must never overstate capability; explicitly separating simulated blocklists from real firewall enforcement keeps the architecture trustworthy and safe.
