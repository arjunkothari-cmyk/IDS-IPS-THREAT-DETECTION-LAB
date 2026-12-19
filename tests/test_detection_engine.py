"""Unit tests for all 6 detection rules using a deterministic injectable clock."""

import pytest
from detection_engine import DetectionEngine, NormalizedEvent, shannon_entropy


class FakeClock:
    def __init__(self, start: float = 1000.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def test_port_scan_positive_boundary_and_window_expiry():
    clk = FakeClock()
    eng = DetectionEngine(mode="IDS", clock=clk)

    # 7 distinct ports should NOT fire (boundary threshold is 8)
    alerts = []
    for p in range(100, 107):
        alerts.extend(eng.ingest(NormalizedEvent(clk(), "IPS-1", "198.51.100.10", "10.10.50.20", protocol="TCP", dst_port=p, tcp_flags="S")))
    assert alerts == []

    # 8th distinct port MUST fire
    alerts = eng.ingest(NormalizedEvent(clk(), "IPS-1", "198.51.100.10", "10.10.50.20", protocol="TCP", dst_port=107, tcp_flags="S"))
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "IPS-1001"
    assert alerts[0]["severity"] == "HIGH"
    assert "T1595" in alerts[0]["mitre_ids"]
    assert "T1046" in alerts[0]["mitre_ids"]

    # Dedup/cooldown inside 30s suppresses immediate repeat
    dup = eng.ingest(NormalizedEvent(clk(), "IPS-1", "198.51.100.10", "10.10.50.20", protocol="TCP", dst_port=108, tcp_flags="S"))
    assert dup == []

    # Window expiry resets state
    clk.advance(45)
    after = eng.ingest(NormalizedEvent(clk(), "IPS-1", "198.51.100.10", "10.10.50.20", protocol="TCP", dst_port=109, tcp_flags="S"))
    assert after == []


def test_port_scan_negative_syn_ack():
    clk = FakeClock()
    eng = DetectionEngine(mode="IDS", clock=clk)
    alerts = []
    for p in range(200, 215):
        alerts.extend(eng.ingest(NormalizedEvent(clk(), "IPS-1", "198.51.100.11", "10.10.50.20", protocol="TCP", dst_port=p, tcp_flags="SA")))
    assert alerts == []


def test_brute_force_auth_and_acl_ssh_deny():
    clk = FakeClock()
    eng = DetectionEngine(mode="IDS", clock=clk)

    # 4 failed logins should not trigger (threshold 5)
    for _ in range(4):
        assert eng.ingest(NormalizedEvent(clk(), "IPS-1", "198.51.100.20", "10.10.50.30", protocol="TCP", dst_port=21, auth_service="FTP", auth_result="FAIL")) == []
    hit = eng.ingest(NormalizedEvent(clk(), "IPS-1", "198.51.100.20", "10.10.50.30", protocol="TCP", dst_port=21, auth_service="FTP", auth_result="FAIL"))
    assert len(hit) == 1
    assert hit[0]["rule_id"] == "IPS-1002"
    assert "T1110" in hit[0]["mitre_ids"]

    # ACL-DENY correlation for tcp/22 to VLAN 99
    for _ in range(4):
        assert eng.ingest(NormalizedEvent(clk(), "IDS-1", "10.10.40.77", "10.10.99.2", dst_vlan=99, protocol="TCP", dst_port=22, acl_action="DENY", acl_name="GUEST-IN")) == []
    acl_hit = eng.ingest(NormalizedEvent(clk(), "IDS-1", "10.10.40.77", "10.10.99.2", dst_vlan=99, protocol="TCP", dst_port=22, acl_action="DENY", acl_name="GUEST-IN"))
    assert len(acl_hit) == 1
    assert acl_hit[0]["action"] == "ACL_BLOCKED"


@pytest.mark.parametrize("payload", [
    "GET /search?q=' OR 1=1-- HTTP/1.1",
    "GET /items?id=1 UNION SELECT user,pass FROM users",
    "GET /api?id=1%20UN/**/ION%20SE/**/LECT%201,2",
    "GET /login?x=1%27%20OR%201%3D1--",
    "GET /item?id=1; DROP TABLE audit;",
    "GET /check?id=1 AND SLEEP(5)",
])
def test_sqli_evasion_variants(payload):
    clk = FakeClock()
    eng = DetectionEngine(mode="IDS", clock=clk)
    alerts = eng.ingest(NormalizedEvent(clk(), "IPS-1", "198.51.100.30", "10.10.50.20", protocol="TCP", dst_port=80, payload_sample=payload))
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "IPS-1003"
    assert alerts[0]["severity"] == "CRITICAL"
    assert "T1190" in alerts[0]["mitre_ids"]


def test_sqli_negative_benign_payload():
    clk = FakeClock()
    eng = DetectionEngine(mode="IDS", clock=clk)
    benign = [
        "GET /index.html HTTP/1.1",
        "GET /search?q=quarterly+union+report HTTP/1.1",
        "GET /api/employees?dept=hr&page=2 HTTP/1.1",
    ]
    for p in benign:
        assert eng.ingest(NormalizedEvent(clk(), "IPS-1", "10.10.10.10", "10.10.50.20", protocol="TCP", dst_port=80, payload_sample=p)) == []


def test_ddos_distributed_and_negative():
    clk = FakeClock()
    eng = DetectionEngine(mode="IDS", clock=clk)

    # Normal modest traffic
    assert eng.ingest(NormalizedEvent(clk(), "IPS-1", "198.51.100.41", "10.10.50.20", protocol="UDP", packets=20)) == []

    # 3 distinct sources totaling >= 200 packets
    eng.ingest(NormalizedEvent(clk(), "IPS-1", "198.51.100.41", "10.10.50.20", protocol="UDP", packets=70))
    eng.ingest(NormalizedEvent(clk(), "IPS-1", "198.51.100.42", "10.10.50.20", protocol="UDP", packets=70))
    hit = eng.ingest(NormalizedEvent(clk(), "IPS-1", "198.51.100.43", "10.10.50.20", protocol="UDP", packets=70))
    assert len(hit) == 1
    assert hit[0]["rule_id"] == "IPS-1004"
    assert "T1498" in hit[0]["mitre_ids"]


def test_dns_tunneling_entropy_positive_and_negative():
    assert shannon_entropy("www") < 1.0
    assert shannon_entropy("a9x7k2m8p4q1z6w3v5n0b8c4d2f9g7h1j5k3") > 3.8

    clk = FakeClock()
    eng = DetectionEngine(mode="IDS", clock=clk)

    # Benign DNS query
    assert eng.ingest(NormalizedEvent(clk(), "IDS-1", "10.10.10.10", "10.10.50.10", protocol="UDP", dst_port=53, dns_query="www.company.com", dns_qtype="A")) == []

    # Tunneling DNS query (long high-entropy label)
    hit = eng.ingest(NormalizedEvent(
        clk(), "IDS-1", "198.51.100.55", "10.10.50.10", protocol="UDP", dst_port=53,
        dns_query="a9x7k2m8p4q1z6w3v5n0b8c4d2f9g7h1j5k3.exfil.example", dns_qtype="TXT"
    ))
    assert len(hit) == 1
    assert hit[0]["rule_id"] == "IPS-1005"
    assert "T1071.004" in hit[0]["mitre_ids"]


def test_vlan_hopping_double_tag_and_dtp():
    clk = FakeClock()
    eng = DetectionEngine(mode="IDS", clock=clk)

    # Single-tagged normal frame -> no alert
    assert eng.ingest(NormalizedEvent(clk(), "IDS-1", "10.10.40.10", "10.10.50.20", vlan_tags=[40])) == []

    # Double-tagged frame -> CRITICAL T1599
    hit = eng.ingest(NormalizedEvent(clk(), "IDS-1", "10.10.40.77", "10.10.50.20", vlan_tags=[999, 50]))
    assert len(hit) == 1
    assert hit[0]["rule_id"] == "IPS-1006"
    assert hit[0]["severity"] == "CRITICAL"
    assert "T1599" in hit[0]["mitre_ids"]

    # DTP on access port
    clk.advance(40)
    dtp = eng.ingest(NormalizedEvent(clk(), "IDS-1", "10.10.40.77", "10.10.50.20", is_dtp=True, port_mode="access"))
    assert len(dtp) == 1
    assert dtp[0]["rule_id"] == "IPS-1006"
