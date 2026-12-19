"""Unit tests for the IPS responder: IPS vs IDS mode, whitelist, TTL expiry, dropped counts, manual ops, audit."""

from detection_engine import DetectionEngine, NormalizedEvent


class FakeClock:
    def __init__(self, start: float = 5000.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def _sqli_event(ts: float, src_ip: str = "198.51.100.77", packets: int = 1) -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=ts, sensor_id="IPS-1", src_ip=src_ip, dst_ip="10.10.50.20",
        protocol="TCP", dst_port=80, packets=packets,
        payload_sample="GET /?id=1 UNION SELECT password FROM users",
    )


def test_ips_blocks_and_counts_drops():
    clk = FakeClock()
    eng = DetectionEngine(mode="IPS", clock=clk, block_ttl_seconds=900)
    alerts = eng.ingest(_sqli_event(clk(), "198.51.100.77"))
    assert len(alerts) == 1
    assert alerts[0]["action"] == "BLOCKED"
    assert "198.51.100.77" in eng.blocklist

    # Subsequent event from blocked IP is dropped and counted, not re-alerted
    clk.advance(5)
    dropped = eng.ingest(_sqli_event(clk(), "198.51.100.77", packets=7))
    assert dropped == []
    assert eng.blocklist["198.51.100.77"]["dropped_count"] == 7


def test_ids_mode_detects_only():
    clk = FakeClock()
    eng = DetectionEngine(mode="IDS", clock=clk)
    alerts = eng.ingest(_sqli_event(clk(), "198.51.100.88"))
    assert len(alerts) == 1
    assert alerts[0]["action"] == "DETECTED"
    assert "198.51.100.88" not in eng.blocklist


def test_whitelist_never_auto_blocked():
    clk = FakeClock()
    eng = DetectionEngine(mode="IPS", clock=clk)
    alerts = eng.ingest(_sqli_event(clk(), "10.10.50.20"))  # WEB-SRV is whitelisted
    assert len(alerts) == 1
    assert alerts[0]["action"] == "WHITELISTED"
    assert "10.10.50.20" not in eng.blocklist


def test_ttl_expiry_auto_unblocks_and_audits():
    clk = FakeClock()
    eng = DetectionEngine(mode="IPS", clock=clk, block_ttl_seconds=60)
    eng.ingest(_sqli_event(clk(), "198.51.100.99"))
    assert "198.51.100.99" in eng.blocklist

    clk.advance(61)
    expired = eng.expire_blocks(clk())
    assert "198.51.100.99" in expired
    assert "198.51.100.99" not in eng.blocklist
    assert any(a["action"] == "AUTO_UNBLOCK" for a in eng.audit_events)


def test_manual_block_and_unblock():
    clk = FakeClock()
    eng = DetectionEngine(mode="IPS", clock=clk)
    eng.manual_block("203.0.113.55", "Manual investigation", actor="analyst")
    assert "203.0.113.55" in eng.blocklist
    assert eng.manual_unblock("203.0.113.55", actor="analyst") is True
    assert "203.0.113.55" not in eng.blocklist
    actions = [a["action"] for a in eng.audit_events]
    assert "MANUAL_BLOCK" in actions
    assert "MANUAL_UNBLOCK" in actions
