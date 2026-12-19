"""Unit tests for HSRP state machine failover, preempt, uplink tracking, and load sharing."""

from netlogic import HsrpStateMachine


def test_hsrp_normal_load_sharing():
    hsrp = HsrpStateMachine()
    st = {g["vlan"]: g for g in hsrp.get_status()}
    # DIST-SW1 Active for 10, 20, 30, 99; DIST-SW2 Active for 40, 50, 60
    for vid in (10, 20, 30, 99):
        assert st[vid]["active"] == "DIST-SW1"
        assert st[vid]["standby"] == "DIST-SW2"
    for vid in (40, 50, 60):
        assert st[vid]["active"] == "DIST-SW2"
        assert st[vid]["standby"] == "DIST-SW1"


def test_hsrp_failover_and_preempt_recovery():
    hsrp = HsrpStateMachine()
    changes = hsrp.fail_device("DIST-SW1")
    assert len(changes) > 0
    for g in hsrp.get_status():
        assert g["active"] == "DIST-SW2"

    # Recover DIST-SW1 -> preempt restores load sharing
    rec = hsrp.recover_device("DIST-SW1")
    assert len(rec) > 0
    st = {g["vlan"]: g for g in hsrp.get_status()}
    assert st[10]["active"] == "DIST-SW1"
    assert st[50]["active"] == "DIST-SW2"


def test_hsrp_tracked_uplink_decrement_and_both_down():
    hsrp = HsrpStateMachine(track_decrement=20)
    # DIST-SW1 priority 110 - 20 = 90 < 100 -> DIST-SW2 takes over VLAN 10
    hsrp.set_uplink_status("DIST-SW1", False)
    st = {g["vlan"]: g for g in hsrp.get_status()}
    assert st[10]["active"] == "DIST-SW2"
    assert st[10]["members"]["DIST-SW1"]["priority"] == 90

    # Both down -> Init / NONE
    hsrp.fail_device("DIST-SW1")
    hsrp.fail_device("DIST-SW2")
    st2 = {g["vlan"]: g for g in hsrp.get_status()}
    assert st2[10]["active"] == "NONE"
    assert st2[10]["members"]["DIST-SW1"]["state"] == "Init"
    assert st2[10]["members"]["DIST-SW2"]["state"] == "Init"
