"""Parametrized tests for ACL evaluator covering Section 4.7 VLAN policy."""

import pytest
from netlogic import AclEvaluator


@pytest.mark.parametrize("acl,src,dst,proto,port,expected", [
    # DHCP & DNS allowed from every VLAN
    ("HR-IN", "10.10.10.10", "10.10.50.11", "udp", 67, "permit"),
    ("GUEST-IN", "10.10.40.10", "10.10.50.10", "udp", 53, "permit"),
    ("VOIP-IN", "10.10.60.10", "10.10.50.10", "udp", 53, "permit"),
    # HR permitted services vs denied VLANs
    ("HR-IN", "10.10.10.10", "10.10.50.20", "tcp", 443, "permit"),
    ("HR-IN", "10.10.10.10", "10.10.20.10", "tcp", 445, "deny"),
    ("HR-IN", "10.10.10.10", "10.10.99.2", "tcp", 22, "deny"),
    ("HR-IN", "10.10.10.10", "8.8.8.8", "tcp", 443, "permit"),
    # Finance isolation & Internet web only
    ("FINANCE-IN", "10.10.20.10", "10.10.50.50", "tcp", 445, "permit"),
    ("FINANCE-IN", "10.10.20.10", "10.10.10.10", "tcp", 80, "deny"),
    ("FINANCE-IN", "10.10.20.10", "8.8.8.8", "tcp", 443, "permit"),
    ("FINANCE-IN", "10.10.20.10", "8.8.8.8", "tcp", 22, "deny"),
    # IT can reach everything including MGMT SSH
    ("IT-IN", "10.10.30.10", "10.10.99.2", "tcp", 22, "permit"),
    ("IT-IN", "10.10.30.10", "10.10.20.10", "tcp", 445, "permit"),
    # Guest isolation
    ("GUEST-IN", "10.10.40.77", "10.10.99.2", "tcp", 22, "deny"),
    ("GUEST-IN", "10.10.40.77", "10.10.50.20", "tcp", 443, "deny"),
    ("GUEST-IN", "10.10.40.77", "172.16.1.5", "tcp", 80, "deny"),
    ("GUEST-IN", "10.10.40.77", "192.168.1.1", "tcp", 80, "deny"),
    ("GUEST-IN", "10.10.40.77", "8.8.8.8", "tcp", 443, "permit"),
    ("GUEST-IN", "10.10.40.77", "8.8.8.8", "tcp", 22, "deny"),
    # Servers cannot initiate to users
    ("SERVERS-IN", "10.10.50.20", "10.10.10.10", "tcp", 445, "deny"),
    ("SERVERS-IN", "10.10.50.40", "203.0.113.99", "tcp", 25, "permit"),
    # VoIP restricted to VOIP-GW
    ("VOIP-IN", "10.10.60.10", "10.10.60.5", "tcp", 2000, "permit"),
    ("VOIP-IN", "10.10.60.10", "10.10.60.5", "udp", 20000, "permit"),
    ("VOIP-IN", "10.10.60.10", "10.10.20.10", "tcp", 80, "deny"),
    # MGMT SSH only from IT or SOC Console
    ("MGMT-IN", "10.10.30.10", "10.10.99.2", "tcp", 22, "permit"),
    ("MGMT-IN", "10.10.99.100", "10.10.99.2", "tcp", 22, "permit"),
    ("MGMT-IN", "10.10.10.10", "10.10.99.2", "tcp", 22, "deny"),
])
def test_acl_policy_matrix(acl, src, dst, proto, port, expected):
    ev = AclEvaluator()
    res = ev.evaluate(acl, src, dst, proto, port)
    assert res["action"] == expected
    assert len(res["trace"]) >= 2


def test_acl_established_and_hit_counters():
    ev = AclEvaluator()
    r1 = ev.evaluate("SERVERS-IN", "10.10.50.20", "10.10.10.10", "tcp", 51234, established=True)
    assert r1["action"] == "permit"
    assert r1["matched_seq"] == 40
    assert r1["hit_count"] == 1

    r2 = ev.evaluate("SERVERS-IN", "10.10.50.20", "10.10.10.10", "tcp", 51234, established=True)
    assert r2["hit_count"] == 2
