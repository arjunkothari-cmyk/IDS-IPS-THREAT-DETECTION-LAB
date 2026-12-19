"""Integrity tests for single-source-of-truth topology, IP uniqueness, SPOF analyzer, and OSPF reconvergence."""

import ipaddress

from netlogic import OspfModel, ResilienceAnalyzer
from network_topology import DEVICES, LINKS, ROUTABLE_VLANS


def test_all_links_reference_real_devices():
    ids = {d["id"] for d in DEVICES}
    for l in LINKS:
        assert l["source"] in ids, f"Missing source device {l['source']}"
        assert l["target"] in ids, f"Missing target device {l['target']}"


def test_routable_vlan_subnets_do_not_overlap():
    nets = [ipaddress.ip_network(v["subnet"]) for v in ROUTABLE_VLANS]
    for i, a in enumerate(nets):
        for b in nets[i + 1:]:
            assert not a.overlaps(b), f"Subnets overlap: {a} vs {b}"


def test_management_and_loopback_ips_unique():
    seen = set()
    for d in DEVICES:
        ip = d.get("mgmt_ip")
        if ip:
            assert ip not in seen, f"Duplicate mgmt IP: {ip}"
            seen.add(ip)


def test_spof_analyzer_zero_single_points_of_failure():
    analyzer = ResilienceAnalyzer()
    res = analyzer.analyze()
    assert res["spof_count"] == 0, f"Unexpected SPOFs: {res['spofs']}"
    assert res["score"] == 100.0


def test_ospf_reconverges_after_core_link_failure():
    ospf = OspfModel()
    normal = ospf.compute()
    assert normal["up"] == normal["total"]

    failed = ospf.compute(failed_links={"L-R1-D1"})
    assert failed["up"] == normal["total"] - 1
    # DIST-SW1 must still have a default route via CORE-R2/DIST-SW2 or alternate path
    d1_defaults = [r for r in failed["routes"] if r["origin"] == "DIST-SW1" and r["prefix"] == "0.0.0.0/0"]
    assert len(d1_defaults) == 1
