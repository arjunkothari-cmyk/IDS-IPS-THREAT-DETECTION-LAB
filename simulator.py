"""Synthetic traffic generator, 50-attack live simulator, and 3 narrated case studies."""

from __future__ import annotations

import json
import random
import time
from datetime import datetime, timedelta, timezone

from detection_engine import DetectionEngine, NormalizedEvent


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ---------------------------------------------------------------------------
# 1. CASE STUDIES (3 narrated timelines for Case-Study Replay Player)
# ---------------------------------------------------------------------------
CASE_STUDIES: list[dict] = [
    {
        "id": "case-1-port-scan",
        "title": "Case 1: Port Scan Blocked by IPS",
        "summary": "ATTACKER-EXT (198.51.100.23) conducts a rapid SYN reconnaissance scan against WEB-SRV (10.10.50.20). Inline IPS-1 detects the pattern, fires IPS-1001, and auto-blocks the source IP.",
        "severity": "HIGH",
        "mitre_ids": "T1595,T1046",
        "attacker_ip": "198.51.100.23",
        "target_ip": "10.10.50.20",
        "attack_path": ["ATTACKER-EXT", "ISP-R", "IPS-1", "CORE-R1", "DIST-SW1", "SRV-SW", "WEB-SRV"],
        "lesson": "Inline IPS positioned at the perimeter stops reconnaissance before packets consume internal server farm resources.",
        "steps": [
            {
                "step": 1,
                "phase": "Attacker Action",
                "title": "External SYN sweep initiated",
                "detail": "198.51.100.23 sends TCP SYN probes to WEB-SRV ports 21, 22, 23, 25, 53, 80, 110, 443, 445, 3306, 8080.",
                "evidence": "TCP SYN 198.51.100.23:51422 -> 10.10.50.20:[21..8080] (no ACK)",
                "rule": None,
                "mitre": "T1595",
                "response": "Monitoring on IPS-1",
                "active_node": "ATTACKER-EXT",
            },
            {
                "step": 2,
                "phase": "Detection",
                "title": "Sliding window threshold breached",
                "detail": "IPS-1 observes 8+ distinct destination ports within 30 seconds from a single external IP.",
                "evidence": "IPS-1001 matched: 11 distinct ports, flags=S, window=30s",
                "rule": "IPS-1001 (Port Scan)",
                "mitre": "T1046",
                "response": "Alert raised (HIGH, confidence 91%)",
                "active_node": "IPS-1",
            },
            {
                "step": 3,
                "phase": "IPS Response",
                "title": "Source IP auto-blocked",
                "detail": "In IPS mode, the responder adds 198.51.100.23 to the simulated blocklist with a 15-minute TTL.",
                "evidence": "BLOCKED 198.51.100.23 (TTL 900s, reason=IPS-1001)",
                "rule": "IPS-1001",
                "mitre": "T1595",
                "response": "BLOCKED",
                "active_node": "IPS-1",
            },
            {
                "step": 4,
                "phase": "Verification",
                "title": "Subsequent probes dropped silently",
                "detail": "Follow-up SYN probes from 198.51.100.23 hit the blocklist and increment dropped_count without flooding the SOC with duplicate alerts.",
                "evidence": "dropped_count += 42 packets; 0 new alerts generated",
                "rule": None,
                "mitre": "T1595",
                "response": "Dropped at IPS-1",
                "active_node": "IPS-1",
            },
        ],
    },
    {
        "id": "case-2-brute-force",
        "title": "Case 2: Brute Force Blocked by ACL",
        "summary": "Compromised Guest host ATTACKER-INT (10.10.40.77) attempts repeated SSH logins against DIST-SW1 (10.10.99.2). GUEST-IN ACL line 40 denies the traffic and logs hits; IDS-1 correlates them into IPS-1002.",
        "severity": "HIGH",
        "mitre_ids": "T1110,T1110.001",
        "attacker_ip": "10.10.40.77",
        "target_ip": "10.10.99.2",
        "attack_path": ["ATTACKER-INT", "ACC-SW2", "DIST-SW1", "IDS-1"],
        "lesson": "Defense-in-depth pairs strict inter-VLAN ACLs with passive IDS correlation so unauthorized lateral SSH never reaches the management plane.",
        "steps": [
            {
                "step": 1,
                "phase": "Attacker Action",
                "title": "Insider SSH brute-force attempts",
                "detail": "ATTACKER-INT (VLAN 40 Guest) hammers TCP port 22 on DIST-SW1 (10.10.99.2) trying common admin passwords.",
                "evidence": "TCP 10.10.40.77 -> 10.10.99.2:22 (6 rapid attempts)",
                "rule": None,
                "mitre": "T1110.001",
                "response": "Evaluated against GUEST-IN ACL",
                "active_node": "ATTACKER-INT",
            },
            {
                "step": 2,
                "phase": "ACL Enforcement",
                "title": "GUEST-IN line 40 denies traffic",
                "detail": "Named extended ACL GUEST-IN line 40 ('deny ip any 10.0.0.0/8 log') blocks the packet at the distribution SVI and emits syslog events.",
                "evidence": "GUEST-IN seq 40 DENY 10.10.40.77 -> 10.10.99.2:22 [hits: 6]",
                "rule": "ACL GUEST-IN #40",
                "mitre": "T1110",
                "response": "ACL_BLOCKED",
                "active_node": "DIST-SW1",
            },
            {
                "step": 3,
                "phase": "Correlation",
                "title": "IDS-1 correlates ACL-deny logs",
                "detail": "Passive sensor IDS-1 ingests the syslog stream via SPAN/MGMT and fires Brute Force rule IPS-1002 after 5 denies inside 60s.",
                "evidence": "IPS-1002 matched: 5 ACL-DENY events to VLAN 99 port 22",
                "rule": "IPS-1002 (Brute Force)",
                "mitre": "T1110.001",
                "response": "Source shunned + Alert raised",
                "active_node": "IDS-1",
            },
            {
                "step": 4,
                "phase": "Verification",
                "title": "Management plane stays untouched",
                "detail": "Zero SSH handshakes reached VTY lines on DIST-SW1. Only VLAN 30 (IT) and SOC-CONSOLE (10.10.99.100) remain permitted.",
                "evidence": "show access-lists GUEST-IN -> seq 40 hit counter climbing",
                "rule": None,
                "mitre": "T1110",
                "response": "Verified Blocked",
                "active_node": "DIST-SW1",
            },
        ],
    },
    {
        "id": "case-3-vlan-hopping",
        "title": "Case 3: VLAN Hopping Attempt Blocked",
        "summary": "A rogue Guest-port host transmits double-tagged 802.1Q frames (outer native VLAN 999, inner VLAN 50) and DTP negotiation packets. Hardened access ports block the attack and IDS-1 raises IPS-1006.",
        "severity": "CRITICAL",
        "mitre_ids": "T1599",
        "attacker_ip": "10.10.40.77",
        "target_ip": "10.10.50.20",
        "attack_path": ["ATTACKER-INT", "ACC-SW2", "IDS-1"],
        "lesson": "Setting an unused native VLAN (999), forcing switchport mode access, and disabling DTP with switchport nonegotiate neutralize Layer 2 hopping attacks.",
        "steps": [
            {
                "step": 1,
                "phase": "Attacker Action",
                "title": "Double-tagged 802.1Q + DTP injection",
                "detail": "ATTACKER-INT sends crafted frames with VLAN tags [999, 50] and DTP Dynamic Desirable negotiation frames on access port Fa0/14.",
                "evidence": "802.1Q tags=[999, 50], DTP=True, port_mode=access",
                "rule": None,
                "mitre": "T1599",
                "response": "Inspected on ACC-SW2",
                "active_node": "ATTACKER-INT",
            },
            {
                "step": 2,
                "phase": "Layer 2 Hardening",
                "title": "Blocked by switchport hardening",
                "detail": "ACC-SW2 ignores DTP because 'switchport nonegotiate' is set and drops double-tagged frames using native VLAN 999 isolation.",
                "evidence": "Port Fa0/14 remains access VLAN 40; DTP rejected",
                "rule": "L2 Hardening Policy",
                "mitre": "T1599",
                "response": "Dropped at access port",
                "active_node": "ACC-SW2",
            },
            {
                "step": 3,
                "phase": "IDS Alerting",
                "title": "VLAN Hopping rule IPS-1006 fired",
                "detail": "IDS-1 detects the double-tagged frame and DTP negotiation, raising a CRITICAL alert mapped to MITRE T1599 (Network Boundary Bridging).",
                "evidence": "IPS-1006 matched: outer=999, inner=50, is_dtp=true",
                "rule": "IPS-1006 (VLAN Hopping)",
                "mitre": "T1599",
                "response": "BLOCKED & port err-disabled (simulated)",
                "active_node": "IDS-1",
            },
            {
                "step": 4,
                "phase": "Verification",
                "title": "Server farm VLAN 50 unreached",
                "detail": "Zero crafted frames crossed into VLAN 50. Analyst reviews the simulated err-disable event and audits port security logs.",
                "evidence": "SRV-SW MAC table clean; 10.10.40.77 quarantined",
                "rule": None,
                "mitre": "T1599",
                "response": "Verified Contained",
                "active_node": "ACC-SW2",
            },
        ],
    },
]


# ---------------------------------------------------------------------------
# 2. DETERMINISTIC 50-ATTACK PLAN BUILDER
# ---------------------------------------------------------------------------
ATTACK_TYPES = ["Port Scan", "Brute Force", "SQL Injection", "DDoS", "DNS Tunneling"]

SQLI_SAMPLES = [
    "GET /search?q=' OR 1=1-- HTTP/1.1",
    "GET /items?id=1 UNION SELECT username,password FROM users HTTP/1.1",
    "GET /login?u=admin'; DROP TABLE sessions;-- HTTP/1.1",
    "GET /api?id=1 UN/**/ION SE/**/LECT 1,2,3 HTTP/1.1",
    "GET /page?x=1%27%20OR%201%3D1-- HTTP/1.1",
    "GET /check?id=1 AND SLEEP(5) HTTP/1.1",
    "GET /meta?t=information_schema.tables HTTP/1.1",
]


def build_50_attack_plan(seed: int = 42) -> list[dict]:
    """Generate EXACTLY 50 shuffled attack specs (10 of each core attack type)."""
    rng = random.Random(seed)
    plan: list[dict] = []
    ext_pool = [f"198.51.100.{i}" for i in range(10, 90)] + [f"192.0.2.{i}" for i in range(10, 90)]
    rng.shuffle(ext_pool)
    guest_pool = ["10.10.40.77", "10.10.40.78", "10.10.40.79", "10.10.40.80"]
    ext_idx = 0
    guest_idx = 0

    for atype in ATTACK_TYPES:
        for idx in range(10):
            # Mix a few guest-VLAN insider attacks for Brute Force / Port Scan
            if atype in ("Brute Force", "Port Scan") and idx >= 8:
                src_ip = guest_pool[guest_idx % len(guest_pool)]
                guest_idx += 1
                sensor = "IDS-1"
                src_vlan = 40
            else:
                src_ip = ext_pool[ext_idx % len(ext_pool)]
                ext_idx += 1
                sensor = "IPS-1" if idx % 2 == 0 else "IPS-2"
                src_vlan = None

            if atype == "Port Scan":
                dst_ip = rng.choice(["10.10.50.20", "10.10.50.30", "10.10.50.40"])
                dst_vlan = 50
            elif atype == "Brute Force":
                dst_ip = "10.10.99.2" if src_vlan == 40 else rng.choice(["10.10.50.20", "10.10.50.30", "10.10.50.40"])
                dst_vlan = 99 if src_vlan == 40 else 50
            elif atype == "SQL Injection":
                dst_ip = "10.10.50.20"
                dst_vlan = 50
            elif atype == "DDoS":
                dst_ip = rng.choice(["10.10.50.20", "10.10.50.10"])
                dst_vlan = 50
            else:  # DNS Tunneling
                dst_ip = "10.10.50.10"
                dst_vlan = 50

            plan.append({
                "attack_type": atype,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_vlan": src_vlan,
                "dst_vlan": dst_vlan,
                "sensor_id": sensor,
                "payload": rng.choice(SQLI_SAMPLES) if atype == "SQL Injection" else "",
                "seq_tag": f"{atype[:2].upper()}-{idx + 1}",
            })

    rng.shuffle(plan)
    return plan


def fire_attack_spec(engine: DetectionEngine, spec: dict, base_ts: float | None = None) -> list[dict]:
    """Emit the normalized event burst for one attack spec and return generated alerts."""
    ts = base_ts if base_ts is not None else time.time()
    atype = spec["attack_type"]
    src = spec["src_ip"]
    dst = spec["dst_ip"]
    sensor = spec["sensor_id"]
    alerts: list[dict] = []

    if atype == "Port Scan":
        for p_offset, port in enumerate([21, 22, 23, 25, 53, 80, 110, 443, 445, 3306]):
            ev = NormalizedEvent(
                timestamp=ts + p_offset * 0.05,
                sensor_id=sensor,
                src_ip=src,
                dst_ip=dst,
                src_vlan=spec["src_vlan"],
                dst_vlan=spec["dst_vlan"],
                protocol="TCP",
                src_port=40000 + p_offset,
                dst_port=port,
                tcp_flags="S",
                source_tag="sim",
            )
            alerts.extend(engine.ingest(ev, bypass_cooldown=True))
    elif atype == "Brute Force":
        is_acl = spec["dst_vlan"] == 99
        for i in range(6):
            ev = NormalizedEvent(
                timestamp=ts + i * 0.1,
                sensor_id=sensor,
                src_ip=src,
                dst_ip=dst,
                src_vlan=spec["src_vlan"],
                dst_vlan=spec["dst_vlan"],
                protocol="TCP",
                src_port=51000 + i,
                dst_port=22 if is_acl else 21,
                auth_service="" if is_acl else "FTP",
                auth_result="" if is_acl else "FAIL",
                acl_action="DENY" if is_acl else "",
                acl_name="GUEST-IN" if is_acl else "",
                source_tag="sim",
            )
            alerts.extend(engine.ingest(ev, bypass_cooldown=True))
    elif atype == "SQL Injection":
        ev = NormalizedEvent(
            timestamp=ts,
            sensor_id=sensor,
            src_ip=src,
            dst_ip=dst,
            src_vlan=spec["src_vlan"],
            dst_vlan=spec["dst_vlan"],
            protocol="TCP",
            src_port=52000,
            dst_port=80,
            payload_sample=spec["payload"] or SQLI_SAMPLES[0],
            source_tag="sim",
        )
        alerts.extend(engine.ingest(ev, bypass_cooldown=True))
    elif atype == "DDoS":
        ev = NormalizedEvent(
            timestamp=ts,
            sensor_id=sensor,
            src_ip=src,
            dst_ip=dst,
            src_vlan=spec["src_vlan"],
            dst_vlan=spec["dst_vlan"],
            protocol="UDP",
            src_port=12345,
            dst_port=53 if dst == "10.10.50.10" else 80,
            packets=220,
            bytes=220 * 128,
            source_tag="sim",
        )
        alerts.extend(engine.ingest(ev, bypass_cooldown=True))
    elif atype == "DNS Tunneling":
        label = "a9x7k2m8p4q1z6w3v5n0b8c4d2f9g7h1j5k3"
        ev = NormalizedEvent(
            timestamp=ts,
            sensor_id=sensor,
            src_ip=src,
            dst_ip=dst,
            src_vlan=spec["src_vlan"],
            dst_vlan=spec["dst_vlan"],
            protocol="UDP",
            src_port=53000,
            dst_port=53,
            dns_query=f"{label}.exfil-tunnel.example",
            dns_qtype="TXT",
            source_tag="sim",
        )
        alerts.extend(engine.ingest(ev, bypass_cooldown=True))
    return alerts


# ---------------------------------------------------------------------------
# 3. HISTORICAL SEED GENERATOR (~200 alerts over last 24h)
# ---------------------------------------------------------------------------
def generate_seed_alerts(count: int = 200, seed: int = 2025) -> list[dict]:
    """Generate ~200 realistic historical alerts across the last 24 hours labelled source='seed'."""
    rng = random.Random(seed)
    now = _utcnow()
    templates = [
        ("IPS-1001", "Port Scan", "HIGH", 91, "T1595,T1046", "IPS-1", "10.10.50.20", 50,
         "SYN-only scan detected across 12 destination ports inside 30s."),
        ("IPS-1002", "Brute Force", "HIGH", 93, "T1110,T1110.001", "IDS-1", "10.10.99.2", 99,
         "Repeated failed SSH attempts / ACL GUEST-IN denies against management VLAN 99."),
        ("IPS-1003", "SQL Injection", "CRITICAL", 96, "T1190", "IPS-1", "10.10.50.20", 50,
         "HTTP payload matched UNION SELECT / tautology signature after URL normalization."),
        ("IPS-1004", "DDoS", "CRITICAL", 94, "T1498,T1499", "IPS-2", "10.10.50.20", 50,
         "Volumetric SYN/UDP flood exceeded 200 packets inside 15s window."),
        ("IPS-1005", "DNS Tunneling", "HIGH", 90, "T1071.004,T1572,T1048", "IDS-1", "10.10.50.10", 50,
         "High-entropy DNS TXT label (38 chars, H=4.12) under suspicious parent domain."),
        ("IPS-1006", "VLAN Hopping", "CRITICAL", 97, "T1599", "IDS-1", "10.10.50.20", 50,
         "Double-tagged 802.1Q frame (outer=999, inner=50) blocked on access port."),
    ]
    ext_ips = [f"198.51.100.{i}" for i in (14, 23, 37, 48, 55, 62, 79, 88)] + [f"192.0.2.{i}" for i in (12, 29, 44, 67, 91)]
    int_ips = ["10.10.40.77", "10.10.40.78", "10.10.10.22"]
    weights = [0.24, 0.22, 0.18, 0.14, 0.14, 0.08]
    rows: list[dict] = []

    for i in range(count):
        tpl = rng.choices(templates, weights=weights, k=1)[0]
        rule_id, atype, sev, conf, mitre, sensor, dst_ip, vlan, expl = tpl
        src_ip = rng.choice(int_ips) if atype in ("VLAN Hopping", "Brute Force") and rng.random() < 0.55 else rng.choice(ext_ips)
        minutes_ago = rng.randint(2, 24 * 60 - 1)
        created_at = now - timedelta(minutes=minutes_ago, seconds=rng.randint(0, 59))
        blocked = rng.random() < 0.72
        action = "BLOCKED" if blocked else "DETECTED"
        status = rng.choices(
            ["BLOCKED" if blocked else "DETECTED", "ACKNOWLEDGED", "RESOLVED"],
            weights=[0.55, 0.25, 0.20],
            k=1,
        )[0]
        rows.append({
            "rule_id": rule_id,
            "type": atype,
            "title": f"{atype} from {src_ip}",
            "severity": sev,
            "confidence": conf,
            "status": status,
            "action": action,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "vlan": vlan,
            "sensor": sensor,
            "mitre_ids": mitre,
            "explanation": expl,
            "evidence_json": json.dumps({"source_tag": "seed", "packet_count": rng.randint(6, 260), "sensor": sensor}),
            "source": "seed",
            "mttd_ms": rng.randint(35, 130),
            "mttb_ms": rng.randint(60, 180) if blocked else None,
            "created_at": created_at,
            "updated_at": created_at,
        })
    return rows


def generate_benign_samples(hours: int = 24, seed: int = 99) -> list[dict]:
    """Generate modest benign traffic samples per VLAN so dashboard charts are lively."""
    rng = random.Random(seed)
    now = _utcnow()
    samples = []
    for h in range(hours):
        ts = now - timedelta(hours=h)
        for vlan in (10, 20, 30, 40, 50, 60):
            proto = rng.choice(["HTTP", "HTTPS", "DNS", "SMTP", "FTP", "VOIP"])
            pkts = rng.randint(40, 190)
            samples.append({
                "timestamp": ts,
                "vlan": vlan,
                "protocol": proto,
                "packets": pkts,
                "bytes": pkts * rng.randint(120, 900),
                "is_attack": False,
            })
    return samples
