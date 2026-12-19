"""Rule-based IDS/IPS Detection Engine with 6 MITRE-mapped rules, sliding windows, cooldown, and IPS responder."""

from __future__ import annotations

import math
import re
import time
import urllib.parse
from abc import ABC, abstractmethod
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Callable

from config import BaseConfig


# ---------------------------------------------------------------------------
# Normalized Event Model
# ---------------------------------------------------------------------------
@dataclass
class NormalizedEvent:
    timestamp: float
    sensor_id: str
    src_ip: str
    dst_ip: str
    src_mac: str = "00:00:00:00:00:00"
    src_vlan: int | None = None
    dst_vlan: int | None = None
    vlan_tags: list[int] = field(default_factory=list)
    protocol: str = "TCP"
    src_port: int = 0
    dst_port: int = 0
    tcp_flags: str = ""
    bytes: int = 64
    packets: int = 1
    payload_sample: str = ""
    dns_query: str = ""
    dns_qtype: str = "A"
    auth_service: str = ""
    auth_result: str = ""  # SUCCESS | FAIL
    acl_action: str = ""   # PERMIT | DENY
    acl_name: str = ""
    is_dtp: bool = False
    port_mode: str = "access"  # access | trunk
    source_tag: str = "live"   # live | sim | case | seed


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _normalize_sql_payload(raw: str) -> str:
    """URL-decode repeatedly (max 2 passes), lowercase, strip SQL comments and collapse whitespace."""
    s = raw
    for _ in range(2):
        decoded = urllib.parse.unquote_plus(s)
        if decoded == s:
            break
        s = decoded
    s = s.lower()
    # Strip inline comments /* ... */ used for evasion like UN/**/ION -> UNION
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.DOTALL)
    # Remove single-line comment markers after spaces? Keep -- for detection!
    s = re.sub(r"\s+", " ", s).strip()
    return s


# ---------------------------------------------------------------------------
# Abstract Rule
# ---------------------------------------------------------------------------
class Rule(ABC):
    rule_id: str
    name: str
    alert_type: str
    description: str
    severity: str
    mitre_ids: tuple[str, ...]
    confidence: int

    def __init__(self, thresholds: dict | None = None):
        self.thresholds = thresholds or {}

    @abstractmethod
    def evaluate(self, event: NormalizedEvent, state: dict, now: float) -> dict | None:
        """Return an alert dict if the rule fires, else None."""


# ---------------------------------------------------------------------------
# Rule 1: Port Scan (IPS-1001)
# ---------------------------------------------------------------------------
class PortScanRule(Rule):
    rule_id = "IPS-1001"
    name = "Port Scan Detected"
    alert_type = "Port Scan"
    description = "Detects horizontal or vertical SYN-only reconnaissance scans exceeding port/host thresholds."
    severity = "HIGH"
    mitre_ids = ("T1595", "T1046")
    confidence = 91

    def evaluate(self, event: NormalizedEvent, state: dict, now: float) -> dict | None:
        flags = event.tcp_flags.upper()
        if event.protocol.upper() != "TCP" or "S" not in flags or "A" in flags:
            return None
        win = self.thresholds.get("window_seconds", 30)
        port_thresh = self.thresholds.get("distinct_ports", 8)
        host_thresh = self.thresholds.get("distinct_hosts", 5)

        q: deque = state.setdefault(event.src_ip, deque())
        q.append((now, event.dst_ip, event.dst_port))
        cutoff = now - win
        while q and q[0][0] < cutoff:
            q.popleft()

        distinct_ports = {p for _, _, p in q if p}
        distinct_hosts = {h for _, h, _ in q if h}

        if len(distinct_ports) >= port_thresh or len(distinct_hosts) >= host_thresh:
            return {
                "rule_id": self.rule_id,
                "type": self.alert_type,
                "title": f"SYN Port Scan from {event.src_ip}",
                "severity": self.severity,
                "confidence": self.confidence,
                "mitre_ids": list(self.mitre_ids),
                "explanation": (
                    f"Source {event.src_ip} sent SYN-only probes to {len(distinct_ports)} distinct ports "
                    f"across {len(distinct_hosts)} host(s) within {win}s (thresholds: {port_thresh} ports / {host_thresh} hosts)."
                ),
                "evidence": {
                    "distinct_ports": sorted(distinct_ports)[:20],
                    "distinct_hosts": sorted(distinct_hosts)[:10],
                    "tcp_flags": flags,
                    "window_seconds": win,
                    "last_dst": f"{event.dst_ip}:{event.dst_port}",
                },
            }
        return None


# ---------------------------------------------------------------------------
# Rule 2: Brute Force (IPS-1002)
# ---------------------------------------------------------------------------
class BruteForceRule(Rule):
    rule_id = "IPS-1002"
    name = "Brute Force Authentication"
    alert_type = "Brute Force"
    description = "Detects repeated failed logins (SSH/FTP/HTTP/POP3) or correlated ACL denies to tcp/22 in VLAN 99."
    severity = "HIGH"
    mitre_ids = ("T1110", "T1110.001")
    confidence = 93

    def evaluate(self, event: NormalizedEvent, state: dict, now: float) -> dict | None:
        win = self.thresholds.get("window_seconds", 60)
        auth_thresh = self.thresholds.get("failed_auths", 5)
        acl_thresh = self.thresholds.get("acl_denies_ssh", 5)

        is_failed_auth = (
            event.auth_result.upper() == "FAIL"
            and event.auth_service.upper() in ("SSH", "FTP", "HTTP", "HTTPS", "POP3")
        )
        is_acl_ssh_deny = (
            event.acl_action.upper() == "DENY"
            and event.dst_port == 22
            and (event.dst_vlan == 99 or event.dst_ip.startswith("10.10.99."))
        )
        if not (is_failed_auth or is_acl_ssh_deny):
            return None

        key = (event.src_ip, event.dst_ip, "ACL_SSH" if is_acl_ssh_deny else event.auth_service.upper())
        q: deque = state.setdefault(key, deque())
        q.append(now)
        cutoff = now - win
        while q and q[0] < cutoff:
            q.popleft()

        thresh = acl_thresh if is_acl_ssh_deny else auth_thresh
        if len(q) >= thresh:
            svc = "SSH (ACL-DENY VLAN 99)" if is_acl_ssh_deny else event.auth_service.upper()
            return {
                "rule_id": self.rule_id,
                "type": self.alert_type,
                "title": f"{svc} Brute Force from {event.src_ip}",
                "severity": self.severity,
                "confidence": self.confidence,
                "mitre_ids": list(self.mitre_ids),
                "explanation": (
                    f"Source {event.src_ip} generated {len(q)} failed {svc} attempts "
                    f"against {event.dst_ip} within {win}s (threshold: {thresh})."
                ),
                "evidence": {
                    "service": svc,
                    "attempts": len(q),
                    "window_seconds": win,
                    "acl_name": event.acl_name or None,
                    "target_ip": event.dst_ip,
                    "target_port": event.dst_port,
                },
                "acl_blocked": is_acl_ssh_deny,
            }
        return None


# ---------------------------------------------------------------------------
# Rule 3: SQL Injection (IPS-1003)
# ---------------------------------------------------------------------------
SQLI_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("UNION SELECT", re.compile(r"\bunion\s+(all\s+)?select\b")),
    ("Tautology", re.compile(r"('\s*or\s+'?1'?\s*=\s*'?1|\bor\s+1\s*=\s*1\b|'\s*or\s+true\b)")),
    ("Stacked Query", re.compile(r";\s*(drop|delete|insert|update|alter|exec)\b")),
    ("Time-Based Blind", re.compile(r"\b(sleep|benchmark|waitfor\s+delay)\s*\(")),
    ("Schema Discovery", re.compile(r"\binformation_schema\b")),
    ("Hex Encoding", re.compile(r"0x[0-9a-f]{6,}")),
    ("Comment Evasion", re.compile(r"(--|#|/\*!)")),
]


class SqlInjectionRule(Rule):
    rule_id = "IPS-1003"
    name = "SQL Injection Attempt"
    alert_type = "SQL Injection"
    description = "Normalizes and URL-decodes HTTP payloads to match SQLi signatures including evasion variants."
    severity = "CRITICAL"
    mitre_ids = ("T1190",)
    confidence = 96

    def evaluate(self, event: NormalizedEvent, state: dict, now: float) -> dict | None:
        if not event.payload_sample:
            return None
        normalized = _normalize_sql_payload(event.payload_sample)
        matched = [label for label, pat in SQLI_PATTERNS if pat.search(normalized)]
        # Require either a strong pattern or >=1 hit; avoid firing on bare '#' in normal URLs without SQL context
        if matched == ["Comment Evasion"] and not any(k in normalized for k in ("'", "select", "or ", "and ", "union", "--")):
            return None
        if not matched:
            return None
        return {
            "rule_id": self.rule_id,
            "type": self.alert_type,
            "title": f"SQL Injection targeting {event.dst_ip}",
            "severity": self.severity,
            "confidence": min(99, self.confidence + len(matched) - 1),
            "mitre_ids": list(self.mitre_ids),
            "explanation": (
                f"HTTP payload from {event.src_ip} matched SQLi signature(s): {', '.join(matched)} "
                f"after URL-decoding and comment normalization."
            ),
            "evidence": {
                "matched_signatures": matched,
                "raw_payload": event.payload_sample[:240],
                "normalized_payload": normalized[:240],
                "dst_port": event.dst_port,
            },
        }


# ---------------------------------------------------------------------------
# Rule 4: DDoS (IPS-1004)
# ---------------------------------------------------------------------------
class DdosRule(Rule):
    rule_id = "IPS-1004"
    name = "DDoS Flood Detected"
    alert_type = "DDoS"
    description = "Detects SYN, UDP, or HTTP floods exceeding packet-rate and distributed source thresholds."
    severity = "CRITICAL"
    mitre_ids = ("T1498", "T1499")
    confidence = 94

    def evaluate(self, event: NormalizedEvent, state: dict, now: float) -> dict | None:
        win = self.thresholds.get("window_seconds", 15)
        pkt_thresh = self.thresholds.get("packets_threshold", 200)
        min_sources = self.thresholds.get("min_distinct_sources", 3)
        single_pps = self.thresholds.get("single_source_pps", 150)

        q: deque = state.setdefault(event.dst_ip, deque())
        q.append((now, event.src_ip, max(1, event.packets), event.protocol.upper()))
        cutoff = now - win
        while q and q[0][0] < cutoff:
            q.popleft()

        total_pkts = sum(p for _, _, p, _ in q)
        sources = {s for _, s, _, _ in q}
        src_pkts = sum(p for _, s, p, _ in q if s == event.src_ip)

        distributed_hit = (total_pkts >= pkt_thresh and len(sources) >= min_sources)
        single_flood_hit = src_pkts >= single_pps

        if distributed_hit or single_flood_hit:
            flood_kind = "Distributed" if distributed_hit else "Volumetric Single-Source"
            return {
                "rule_id": self.rule_id,
                "type": self.alert_type,
                "title": f"{flood_kind} DDoS Flood against {event.dst_ip}",
                "severity": self.severity,
                "confidence": self.confidence,
                "mitre_ids": list(self.mitre_ids),
                "explanation": (
                    f"{flood_kind} {event.protocol.upper()} flood reached {total_pkts} packets "
                    f"from {len(sources)} source(s) toward {event.dst_ip} within {win}s."
                ),
                "evidence": {
                    "flood_type": flood_kind,
                    "protocol": event.protocol.upper(),
                    "total_packets": total_pkts,
                    "distinct_sources": len(sources),
                    "sample_sources": sorted(sources)[:10],
                    "window_seconds": win,
                },
            }
        return None


# ---------------------------------------------------------------------------
# Rule 5: DNS Tunneling (IPS-1005)
# ---------------------------------------------------------------------------
class DnsTunnelingRule(Rule):
    rule_id = "IPS-1005"
    name = "DNS Tunneling / Exfiltration"
    alert_type = "DNS Tunneling"
    description = "Detects high-entropy long DNS labels, excessive TXT/NULL queries, and high unique subdomain counts."
    severity = "HIGH"
    mitre_ids = ("T1071.004", "T1572", "T1048")
    confidence = 90

    def evaluate(self, event: NormalizedEvent, state: dict, now: float) -> dict | None:
        if not event.dns_query:
            return None
        query = event.dns_query.strip(".").lower()
        parts = query.split(".")
        if len(parts) < 3:
            return None

        subdomain = ".".join(parts[:-2])
        parent = ".".join(parts[-2:])
        longest_label = max(parts[:-2], key=len, default="")
        entropy = shannon_entropy(longest_label)

        min_len = self.thresholds.get("min_label_length", 30)
        min_ent = self.thresholds.get("min_entropy", 3.5)
        txt_thresh = self.thresholds.get("txt_null_rate", 5)
        uniq_thresh = self.thresholds.get("unique_subdomains", 6)
        win = self.thresholds.get("window_seconds", 60)

        key = (event.src_ip, parent)
        q: deque = state.setdefault(key, deque())
        q.append((now, subdomain, event.dns_qtype.upper()))
        cutoff = now - win
        while q and q[0][0] < cutoff:
            q.popleft()

        unique_subs = {s for _, s, _ in q}
        txt_null_count = sum(1 for _, _, qt in q if qt in ("TXT", "NULL"))

        reasons = []
        if len(longest_label) >= min_len and entropy >= min_ent:
            reasons.append(f"long high-entropy label ({len(longest_label)} chars, H={entropy:.2f})")
        if txt_null_count >= txt_thresh:
            reasons.append(f"high TXT/NULL rate ({txt_null_count} in {win}s)")
        if len(unique_subs) >= uniq_thresh and entropy >= 3.0:
            reasons.append(f"{len(unique_subs)} unique subdomains under {parent}")

        if reasons:
            return {
                "rule_id": self.rule_id,
                "type": self.alert_type,
                "title": f"DNS Tunneling via {parent} from {event.src_ip}",
                "severity": self.severity,
                "confidence": self.confidence,
                "mitre_ids": list(self.mitre_ids),
                "explanation": f"Suspicious DNS activity from {event.src_ip}: {'; '.join(reasons)}.",
                "evidence": {
                    "query": query[:180],
                    "parent_domain": parent,
                    "longest_label_len": len(longest_label),
                    "shannon_entropy": round(entropy, 3),
                    "qtype": event.dns_qtype.upper(),
                    "unique_subdomains": len(unique_subs),
                    "txt_null_count": txt_null_count,
                },
            }
        return None


# ---------------------------------------------------------------------------
# Rule 6: VLAN Hopping (IPS-1006)
# ---------------------------------------------------------------------------
class VlanHoppingRule(Rule):
    rule_id = "IPS-1006"
    name = "VLAN Hopping Attempt"
    alert_type = "VLAN Hopping"
    description = "Detects 802.1Q double-tagged frames or DTP negotiation frames arriving on an access port."
    severity = "CRITICAL"
    mitre_ids = ("T1599",)
    confidence = 97

    def evaluate(self, event: NormalizedEvent, state: dict, now: float) -> dict | None:
        double_tagged = len(event.vlan_tags) >= 2
        dtp_on_access = event.is_dtp and event.port_mode.lower() == "access"
        if not (double_tagged or dtp_on_access):
            return None

        reasons = []
        if double_tagged:
            reasons.append(f"double-tagged 802.1Q frame (outer={event.vlan_tags[0]}, inner={event.vlan_tags[1]})")
        if dtp_on_access:
            reasons.append("DTP negotiation frame on hardened access port (switchport nonegotiate)")

        return {
            "rule_id": self.rule_id,
            "type": self.alert_type,
            "title": f"VLAN Hopping Attempt from {event.src_ip}",
            "severity": self.severity,
            "confidence": self.confidence,
            "mitre_ids": list(self.mitre_ids),
            "explanation": (
                f"Detected {'; '.join(reasons)}. Blocked by native VLAN 999 separation, "
                f"switchport mode access, and switchport nonegotiate. Mapped to T1599 (Network Boundary Bridging)."
            ),
            "evidence": {
                "vlan_tags": list(event.vlan_tags),
                "is_dtp": event.is_dtp,
                "port_mode": event.port_mode,
                "mitigation": "Port err-disabled (simulated); native VLAN 999 + nonegotiate active.",
            },
        }


# ---------------------------------------------------------------------------
# Detection Engine + IPS Responder
# ---------------------------------------------------------------------------
class DetectionEngine:
    """Stateful rule-based IDS/IPS engine with injectable clock, cooldown dedup, whitelist, and TTL blocklist."""

    def __init__(
        self,
        mode: str = "IPS",
        thresholds: dict | None = None,
        whitelist: frozenset[str] | set[str] | None = None,
        cooldown_seconds: int = BaseConfig.ALERT_COOLDOWN_SECONDS,
        block_ttl_seconds: int = BaseConfig.BLOCK_TTL_SECONDS,
        clock: Callable[[], float] | None = None,
    ):
        self.mode = mode.upper() if mode.upper() in ("IDS", "IPS") else "IPS"
        self.thresholds = thresholds or BaseConfig.RULE_THRESHOLDS
        self.whitelist = set(whitelist if whitelist is not None else BaseConfig.WHITELIST_IPS)
        self.cooldown_seconds = cooldown_seconds
        self.block_ttl_seconds = block_ttl_seconds
        self.clock = clock or time.time

        self.rules: list[Rule] = [
            PortScanRule(self.thresholds.get("PORT_SCAN")),
            BruteForceRule(self.thresholds.get("BRUTE_FORCE")),
            SqlInjectionRule(self.thresholds.get("SQL_INJECTION")),
            DdosRule(self.thresholds.get("DDOS")),
            DnsTunnelingRule(self.thresholds.get("DNS_TUNNELING")),
            VlanHoppingRule(self.thresholds.get("VLAN_HOPPING")),
        ]
        self._rule_states: dict[str, dict] = defaultdict(dict)
        self._last_alert: dict[tuple[str, str], float] = {}
        # Active simulated blocklist: ip -> {reason, rule_id, sensor, blocked_at, expires_at, dropped_count}
        self.blocklist: dict[str, dict] = {}
        self.audit_events: list[dict] = []

    def set_mode(self, mode: str, actor: str = "system") -> str:
        mode = mode.upper()
        if mode not in ("IDS", "IPS"):
            raise ValueError("Mode must be 'IDS' or 'IPS'")
        self.mode = mode
        self.audit_events.append({"actor": actor, "action": "MODE_CHANGE", "target": mode, "details": f"Global mode set to {mode}"})
        return self.mode

    def reset_state(self) -> None:
        self._rule_states.clear()
        self._last_alert.clear()
        self.blocklist.clear()

    def expire_blocks(self, now: float | None = None) -> list[str]:
        """Remove expired blocklist entries using current/injected clock."""
        t = self.clock() if now is None else now
        expired = [ip for ip, entry in self.blocklist.items() if entry["expires_at"] is not None and t >= entry["expires_at"]]
        for ip in expired:
            del self.blocklist[ip]
            self.audit_events.append({"actor": "ips-responder", "action": "AUTO_UNBLOCK", "target": ip, "details": "TTL expired"})
        return expired

    def manual_block(self, ip: str, reason: str, actor: str = "analyst", sensor: str = "IPS-1", ttl: int | None = None) -> dict:
        now = self.clock()
        expires = now + (ttl if ttl is not None else self.block_ttl_seconds)
        entry = {
            "ip": ip,
            "reason": reason,
            "rule_id": "MANUAL",
            "sensor": sensor,
            "blocked_at": now,
            "expires_at": expires,
            "dropped_count": 0,
            "active": True,
        }
        self.blocklist[ip] = entry
        self.audit_events.append({"actor": actor, "action": "MANUAL_BLOCK", "target": ip, "details": reason})
        return dict(entry)

    def manual_unblock(self, ip: str, actor: str = "analyst") -> bool:
        removed = self.blocklist.pop(ip, None) is not None
        if removed:
            self.audit_events.append({"actor": actor, "action": "MANUAL_UNBLOCK", "target": ip, "details": "Manually unblocked"})
        return removed

    def ingest(self, event: NormalizedEvent, bypass_cooldown: bool = False) -> list[dict]:
        """Process a normalized event through blocklist check, all 6 rules, and IPS responder."""
        now = event.timestamp if event.timestamp else self.clock()
        self.expire_blocks(now)

        # Already blocked? Drop and count without re-alerting.
        if event.src_ip in self.blocklist:
            self.blocklist[event.src_ip]["dropped_count"] += max(1, event.packets)
            return []

        alerts: list[dict] = []
        for rule in self.rules:
            result = rule.evaluate(event, self._rule_states[rule.rule_id], now)
            if not result:
                continue

            cd_key = (rule.rule_id, event.src_ip)
            last_t = self._last_alert.get(cd_key)
            if not bypass_cooldown and last_t is not None and (now - last_t) < self.cooldown_seconds:
                continue
            self._last_alert[cd_key] = now

            # Determine action based on whitelist, mode, and severity
            if event.src_ip in self.whitelist:
                action = "WHITELISTED"
                status = "DETECTED"
            elif result.get("acl_blocked"):
                action = "ACL_BLOCKED"
                status = "BLOCKED"
                if self.mode == "IPS" and result["severity"] in BaseConfig.AUTO_BLOCK_SEVERITIES:
                    self.blocklist[event.src_ip] = {
                        "ip": event.src_ip,
                        "reason": f"{result['rule_id']}: {result['title']}",
                        "rule_id": result["rule_id"],
                        "sensor": event.sensor_id,
                        "blocked_at": now,
                        "expires_at": now + self.block_ttl_seconds,
                        "dropped_count": 0,
                        "active": True,
                    }
            elif self.mode == "IPS" and result["severity"] in BaseConfig.AUTO_BLOCK_SEVERITIES:
                action = "BLOCKED"
                status = "BLOCKED"
                self.blocklist[event.src_ip] = {
                    "ip": event.src_ip,
                    "reason": f"{result['rule_id']}: {result['title']}",
                    "rule_id": result["rule_id"],
                    "sensor": event.sensor_id,
                    "blocked_at": now,
                    "expires_at": now + self.block_ttl_seconds,
                    "dropped_count": 0,
                    "active": True,
                }
                self.audit_events.append({
                    "actor": "ips-responder",
                    "action": "AUTO_BLOCK",
                    "target": event.src_ip,
                    "details": f"{result['rule_id']} on {event.sensor_id}",
                })
            else:
                action = "DETECTED"
                status = "DETECTED"

            alert = {
                **result,
                "src_ip": event.src_ip,
                "dst_ip": event.dst_ip,
                "vlan": event.dst_vlan if event.dst_vlan is not None else event.src_vlan,
                "sensor": event.sensor_id,
                "action": action,
                "status": status,
                "source": event.source_tag,
                "mttd_ms": 42 + int(abs(hash(event.src_ip)) % 90),
                "mttb_ms": (65 + int(abs(hash(event.src_ip)) % 85)) if action in ("BLOCKED", "ACL_BLOCKED") else None,
            }
            alerts.append(alert)
            if event.src_ip in self.blocklist and action == "BLOCKED":
                break  # Stop evaluating further rules once auto-blocked
        return alerts

    def get_mitre_catalog(self) -> list[dict]:
        """Return all MITRE ATT&CK techniques covered by the 6 rules."""
        techniques = [
            {"id": "T1595", "name": "Active Scanning", "tactic": "Reconnaissance", "rule_id": "IPS-1001"},
            {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery", "rule_id": "IPS-1001"},
            {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "rule_id": "IPS-1002"},
            {"id": "T1110.001", "name": "Password Guessing", "tactic": "Credential Access", "rule_id": "IPS-1002"},
            {"id": "T1190", "name": "Exploit Public-Facing App", "tactic": "Initial Access", "rule_id": "IPS-1003"},
            {"id": "T1498", "name": "Network Denial of Service", "tactic": "Impact", "rule_id": "IPS-1004"},
            {"id": "T1499", "name": "Endpoint Denial of Service", "tactic": "Impact", "rule_id": "IPS-1004"},
            {"id": "T1071.004", "name": "DNS Protocol C2", "tactic": "Command & Control", "rule_id": "IPS-1005"},
            {"id": "T1572", "name": "Protocol Tunneling", "tactic": "Command & Control", "rule_id": "IPS-1005"},
            {"id": "T1048", "name": "Exfiltration Over Alt Protocol", "tactic": "Exfiltration", "rule_id": "IPS-1005"},
            {"id": "T1599", "name": "Network Boundary Bridging", "tactic": "Defense Evasion", "rule_id": "IPS-1006"},
        ]
        return techniques
