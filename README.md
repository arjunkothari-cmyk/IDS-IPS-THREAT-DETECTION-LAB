# IDS-IPS Threat Detection Lab — Enterprise Secure Network

> **Lab Simulation Only - No Real Network Blocking.** This project is a self-contained, offline SOC/NOC web simulator paired with Cisco Packet Tracer 8.x build documentation. It performs **no** real packet capture, **no** raw socket operations, and **no** real firewall blocking.

## Overview
A portfolio-ready, commercial-style **Enterprise Network + IDS/IPS Threat Detection Lab** modeling a three-tier redundant campus (Core, Distribution, Access) with inline perimeter IPS (`IPS-1`, `IPS-2`), passive east-west IDS (`IDS-1`), 7 routable VLANs + blackhole VLAN 999, OSPF Area 0, HSRP load sharing, LACP EtherChannels, Rapid-PVST, named extended ACLs, and a 6-rule MITRE ATT&CK detection engine.

## Signature Features
1. **Chaos / Failure Injection Console** — fail routers, switches, links, or EtherChannel members and watch OSPF, HSRP, and STP reconverge live.
2. **ACL Packet Tracer Tool** — trace any packet against ordered named extended ACLs with first-match line explanations and hit counters.
3. **MITRE ATT&CK Coverage Strip** — visualizes which techniques the 6 rules cover and which fired.
4. **Resilience / SPOF Analyzer** — graph-based analysis proving **0 single points of failure** inside the redundant enterprise core/distribution boundary (100% Resilience Score).
5. **Case-Study Replay Player** — 3 narrated, step-by-step incident timelines with highlighted attack paths on the topology.

## Architecture
```mermaid
flowchart LR
    SIM[simulator.py<br/>Traffic & 50-Attack Gen] --> ENG[detection_engine.py<br/>6 MITRE Rules + IPS Responder]
    TOPO[network_topology.py<br/>Single Source of Truth] --> NET[netlogic.py<br/>ACL / HSRP / OSPF / STP / SPOF]
    NET --> ENG
    ENG --> DB[(SQLite via SQLAlchemy)]
    ENG --> SSE[/api/stream SSE + 2s Poll/]
    DB --> APP[app.py Flask Factory]
    SSE --> UI[SOC Console<br/>Strict 60/30/10 Palette]
```

## Detection Rules & MITRE ATT&CK Mapping
| Rule ID | Name | Severity | MITRE ATT&CK | Summary |
|---|---|---|---|---|
| `IPS-1001` | Port Scan | HIGH | `T1595`, `T1046` | SYN-only sweep across ≥8 ports or ≥5 hosts in 30s |
| `IPS-1002` | Brute Force | HIGH | `T1110`, `T1110.001` | ≥5 failed logins or ACL-DENY events to tcp/22 VLAN 99 in 60s |
| `IPS-1003` | SQL Injection | CRITICAL | `T1190` | URL-decoded, comment-stripped HTTP payload signature match |
| `IPS-1004` | DDoS | CRITICAL | `T1498`, `T1499` | ≥200 pkts from ≥3 sources (or single-source flood) in 15s |
| `IPS-1005` | DNS Tunneling | HIGH | `T1071.004`, `T1572`, `T1048` | High-entropy long DNS labels, TXT/NULL spikes, unique subdomains |
| `IPS-1006` | VLAN Hopping | CRITICAL | `T1599` | 802.1Q double-tagging or DTP on hardened access port |

## Quick Start (Local)
```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
Open `http://127.0.0.1:5000` and sign in with **`demo` / `demo1234`** (role: `analyst`).

## Running Tests
```powershell
pytest -v
```

## Docker & Render Deployment
- **Docker:** `docker build -t idsips-lab . && docker run -p 5000:5000 idsips-lab`
- **Render:** Uses `Procfile` (`gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120`). **One worker** is intentional because SSE pub/sub queues and active simulation/chaos state live in memory. Render's free filesystem is ephemeral, so the SQLite database auto-creates and re-seeds on boot.

## Design Decisions
- **Single source of truth:** `network_topology.py` drives the UI, `netlogic.py`, tests, and Packet Tracer CLI configs.
- **ATT&CK VLAN Hopping mapping:** ATT&CK Enterprise has no dedicated Layer 2 double-tagging technique ID, so `T1599` (Network Boundary Bridging) is used.
- **Strict 60/30/10 palette:** Forest green (`#0B3D2E`, `#14532D`), Sand beige (`#E8DCC3`, `#F5EFE0`), Electric purple (`#7C3AED`, `#A855F7`) — enforced automatically by `tests/test_palette.py`.
- **Offline-first:** Chart.js is vendored locally in `static/vendor/chart.umd.min.js`.

## Limitations (Honest Simulation Disclosure)
- No live packet sniffing, raw sockets, `scapy`, `subprocess`, `os.system`, or `iptables` calls exist anywhere in the codebase (verified by `tests/test_safety.py`).
- Blocking an IP updates the SQLite `blocked_ips` table and in-memory responder state only.
- Cisco Packet Tracer does not include a Snort-class sensor; see `PACKET_TRACER_GUIDE.md` for what Packet Tracer demonstrates natively.

## Security Note
Do not expose the default `demo / demo1234` credentials or default development `SECRET_KEY` on a public production network. Override `SECRET_KEY`, `DEMO_USERNAME`, and `DEMO_PASSWORD` via environment variables.
