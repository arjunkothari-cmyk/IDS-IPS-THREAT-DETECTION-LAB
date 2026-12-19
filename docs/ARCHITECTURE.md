# Architecture Overview — IDS-IPS Threat Detection Lab

## Layered Design
1. **Data / Single Source of Truth (`network_topology.py`)**: Defines devices, links, VLANs, IPs, OSPF settings, HSRP groups, and named extended ACLs.
2. **Pure Network Logic (`netlogic.py`)**: Implements `AclEvaluator`, `HsrpStateMachine`, `OspfModel`, `StpEtherChannelModel`, and `ResilienceAnalyzer`.
3. **Detection & Prevention (`detection_engine.py`)**: Normalized event model, 6 stateful MITRE-mapped rules, sliding windows, cooldown dedup, injectable clock, whitelist protection, TTL blocklist.
4. **Simulation & Orchestration (`simulator.py`)**: Historical 200-alert seed generator, deterministic 50-attack generator, 3 narrated case studies, benign traffic generator.
5. **Web & Streaming Layer (`app.py`, `exports.py`)**: Flask factory, Flask-Login auth, CSRF protection, login rate limiting, security headers, SSE broadcaster with 2s polling fallback, CSV/JSON exports.
6. **Presentation Layer (`templates/`, `static/`)**: Strict 60/30/10 design system, inline SVG topology with 4 overlays, vendored Chart.js visualizations.

## Detection Pipeline
```
Synthetic Event -> Blocklist Check (drop & count if blocked)
                -> 6 Stateful Rules (sliding windows + entropy + SQL normalization)
                -> Cooldown/Dedup per (rule_id, src_ip)
                -> Whitelist Check (WHITELISTED if infra IP)
                -> IPS Responder (BLOCKED + 15m TTL in IPS mode / DETECTED in IDS mode)
                -> SQLite Alert + BlockedIP + AuditLog
                -> SSE Publish to connected SOC browsers
```
