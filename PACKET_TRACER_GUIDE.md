# Cisco Packet Tracer 8.x Build Guide
**Project:** IDS-IPS Threat Detection Lab — Enterprise Secure Network

> **Honest Note on `.pkt` files:** A binary `.pkt` file cannot be generated reliably by scripts. Instead, this guide provides the exact cabling table, addressing plan, server GUI steps, verification commands, and **10 paste-ready CLI configuration files** under `packet_tracer/configs/`.

---

## 1. Prerequisites & Device Models

- Cisco Packet Tracer **8.2.x** (or newer)
- Recommended device models:
  - `ISP-R`, `CORE-R1`, `CORE-R2`: **Cisco 2911** (or ISR4331)
  - `DIST-SW1`, `DIST-SW2`: **Cisco 3650-24PS** (Multilayer Switch — add AC power supply in PT!)
  - `ACC-SW1`, `ACC-SW2`, `ACC-SW3`, `SRV-SW`: **Cisco 2960-24TT**
  - `VOIP-GW`: **Cisco 2811** (CME voice support in PT)
  - Servers (`DNS-SRV`, `DHCP-SRV`, `WEB-SRV`, `FTP-SRV`, `MAIL-SRV`, `NAS-1`): **Server-PT**
  - Wireless: **WLC-PT** (`WLC1`), **LAP-PT** (`AP1`, `AP2`)
  - Endpoints: **PC-PT**, **Laptop-PT**, **7960 IP Phone**

### Build-Order Checklist
1. Place devices in layered bands (Internet → Core → Distribution → Access → Services/Hosts).
2. Cable links per Section 2 (keep native VLAN 999 in mind before bringing trunks up).
3. Paste CLI configs from `packet_tracer/configs/*.txt` into each router/switch.
4. Configure Server-PT GUIs (Section 5), WLC/APs, and IP phones.
5. Run verification commands (Section 6) and ACL/failover tests (Section 7).

---

## 2. Cabling Table

| Source Device | Source Port | Target Device | Target Port | Cable Type | Purpose |
|---|---|---|---|---|---|
| ISP-R | Gi0/0 | CORE-R1 | Gi0/0 | Crossover/Auto | WAN `203.0.113.0/30` |
| ISP-R | Gi0/1 | CORE-R2 | Gi0/0 | Crossover/Auto | WAN `203.0.113.4/30` |
| CORE-R1 | Gi0/3 | CORE-R2 | Gi0/3 | Crossover/Auto | Core P2P `10.0.1.16/30` |
| CORE-R1 | Gi0/1 | DIST-SW1 | Gi1/0/1 | Straight | Routed `10.0.1.0/30` |
| CORE-R1 | Gi0/2 | DIST-SW2 | Gi1/0/1 | Straight | Routed `10.0.1.4/30` |
| CORE-R2 | Gi0/1 | DIST-SW1 | Gi1/0/2 | Straight | Routed `10.0.1.8/30` |
| CORE-R2 | Gi0/2 | DIST-SW2 | Gi1/0/2 | Straight | Routed `10.0.1.12/30` |
| DIST-SW1 | Gi1/0/3-4 | DIST-SW2 | Gi1/0/3-4 | Crossover/Auto | LACP `Po1` Trunk |
| ACC-SW1 | Gi0/1-2 | DIST-SW1 | Gi1/0/5-6 | Straight | LACP `Po11` Trunk |
| ACC-SW1 | Fa0/23-24 | DIST-SW2 | Gi1/0/5-6 | Straight | LACP `Po21` Trunk |
| ACC-SW2 | Gi0/1-2 | DIST-SW1 | Gi1/0/7-8 | Straight | LACP `Po12` Trunk |
| ACC-SW2 | Fa0/23-24 | DIST-SW2 | Gi1/0/7-8 | Straight | LACP `Po22` Trunk |
| ACC-SW3 | Gi0/1-2 | DIST-SW1 | Gi1/0/9-10 | Straight | LACP `Po13` Trunk |
| ACC-SW3 | Fa0/23-24 | DIST-SW2 | Gi1/0/9-10 | Straight | LACP `Po23` Trunk |
| SRV-SW | Gi0/1-2 | DIST-SW1 | Gi1/0/11-12 | Straight | LACP `Po14` Trunk |
| SRV-SW | Fa0/23-24 | DIST-SW2 | Gi1/0/11-12 | Straight | LACP `Po24` Trunk |

---

## 3. Addressing Plan (Single Source of Truth)

| VLAN | Name | Subnet | HSRP VIP | DIST-SW1 | DIST-SW2 | HSRP Active |
|---:|---|---|---|---|---|---|
| 10 | HR | `10.10.10.0/24` | `10.10.10.1` | `.2` | `.3` | DIST-SW1 (p110) |
| 20 | FINANCE | `10.10.20.0/24` | `10.10.20.1` | `.2` | `.3` | DIST-SW1 (p110) |
| 30 | IT | `10.10.30.0/24` | `10.10.30.1` | `.2` | `.3` | DIST-SW1 (p110) |
| 40 | GUEST | `10.10.40.0/24` | `10.10.40.1` | `.2` | `.3` | DIST-SW2 (p110) |
| 50 | SERVERS | `10.10.50.0/24` | `10.10.50.1` | `.2` | `.3` | DIST-SW2 (p110) |
| 60 | VOIP | `10.10.60.0/24` | `10.10.60.1` | `.2` | `.3` | DIST-SW2 (p110) |
| 99 | MGMT | `10.10.99.0/24` | `10.10.99.1` | `.2` | `.3` | DIST-SW1 (p110) |
| 999 | BLACKHOLE | No SVI | — | — | — | Native / Parking VLAN |

Servers (VLAN 50): `DNS-SRV 10.10.50.10`, `DHCP-SRV 10.10.50.11`, `WEB-SRV 10.10.50.20`, `FTP-SRV 10.10.50.30`, `MAIL-SRV 10.10.50.40`, `NAS-1 10.10.50.50`.
VoIP Gateway (VLAN 60): `VOIP-GW 10.10.60.5`.
Management (VLAN 99): `ACC-SW1 .11`, `ACC-SW2 .12`, `ACC-SW3 .13`, `SRV-SW .14`, `WLC1 .20`, `IDS-1 .50`, `IPS-1 .51`, `IPS-2 .52`, `SOC-CONSOLE .100`.
Loopbacks: `CORE-R1 10.255.0.1/32`, `CORE-R2 10.255.0.2/32`, `DIST-SW1 10.255.0.11/32`, `DIST-SW2 10.255.0.12/32`.

---

## 4. Paste-Ready Device CLI Configurations

Every device config is saved as an individual text file in `packet_tracer/configs/`:
- `ISP-R.txt`
- `CORE-R1.txt`
- `CORE-R2.txt`
- `DIST-SW1.txt`
- `DIST-SW2.txt`
- `ACC-SW1.txt`
- `ACC-SW2.txt`
- `ACC-SW3.txt`
- `SRV-SW.txt`
- `VOIP-GW.txt`

> **Packet Tracer Compatibility Flags:**
> - Some PT versions use `standby version 1` (default) and reject `version 2`; we use HSRPv1 (groups 10–99 ≤ 255). **Production recommendation:** HSRPv2.
> - `login block-for`, `ip ospf message-digest-key`, and `ip dhcp snooping` syntax support varies across Packet Tracer 8.x builds; omit or verify on your build if PT prints `% Invalid input`.
> - `switchport nonegotiate` works on 2960/3650 in PT 8.x.

---

## 5. Server GUI Configuration

1. **DHCP-SRV (`10.10.50.11`)**: Services → DHCP → create pools for VLAN 10/20/30/40/60 (set default gateway to each `.1` HSRP VIP, DNS `10.10.50.10`, and **TFTP/Option 150** `10.10.60.5` for VoIP pool).
2. **DNS-SRV (`10.10.50.10`)**: Services → DNS → add A records for `web.enterprise.lab`, `ftp.enterprise.lab`, `mail.enterprise.lab`, `nas.enterprise.lab`.
3. **WEB-SRV (`10.10.50.20`)**: Services → HTTP & HTTPS → enable both.
4. **FTP-SRV (`10.10.50.30`)**: Services → FTP → add user `corpuser` (note cleartext risk in docs).
5. **MAIL-SRV (`10.10.50.40`)**: Services → EMAIL → set domain `enterprise.lab`, enable SMTP & POP3.
6. **NAS-1 (`10.10.50.50`)**: Model as Server-PT with FTP/file service enabled for HR/Finance shares.
7. **WLC1 (`10.10.99.20`)**: WLANs → `ENT-CORP` mapped to VLAN 10, `ENT-GUEST` mapped to VLAN 40. Connect `AP1` & `AP2` via CAPWAP.

---

## 6. Verification Commands

- `show vlan brief` — confirms VLANs 10, 20, 30, 40, 50, 60, 99, 999 exist.
- `show etherchannel summary` — confirms `Po1`, `Po11-14`, `Po21-24` show `(SU)` / `(P)`.
- `show standby brief` — confirms `DIST-SW1` Active on 10/20/30/99, `DIST-SW2` Active on 40/50/60.
- `show ip ospf neighbor` — confirms `FULL` adjacencies across Area 0 links.
- `show ip route` — confirms `O*E2 0.0.0.0/0` via CORE-R1 (primary) / CORE-R2 (backup).
- `show ip access-lists` — confirms ACL hit counters increment on deny/permit tests.
- `show spanning-tree` — confirms Rapid-PVST root alignment with HSRP Active switches.
- `show ip ssh` — confirms SSH version 2 enabled and Telnet disabled on VTY lines.

---

## 7. ACL & Failure Test Matrix

| Test | Source | Destination | Expected Result |
|---|---|---|---|
| HR → Web | `10.10.10.10` | `10.10.50.20:443` | PERMIT (`HR-IN seq 40`) |
| HR → Finance | `10.10.10.10` | `10.10.20.10:445` | DENY (`HR-IN seq 80`) |
| Guest → MGMT SSH | `10.10.40.77` | `10.10.99.2:22` | DENY (`GUEST-IN seq 40`, logged) |
| Guest → Internet HTTPS | `10.10.40.10` | `8.8.8.8:443` | PERMIT (`GUEST-IN seq 70`) |
| IT → MGMT SSH | `10.10.30.10` | `10.10.99.2:22` | PERMIT (`MGMT-IN seq 30`) |

Failure tests:
1. Shut `CORE-R1 Gi0/1` → OSPF reconverges over `CORE-R1 ↔ CORE-R2 ↔ DIST-SW1` or `CORE-R2 ↔ DIST-SW1`.
2. Shut `DIST-SW1` → `DIST-SW2` becomes HSRP Active for all 7 VLANs within 3s hold timer.
3. Shut one member of `Po11` → `Po11` stays UP (degraded to 1 member), zero packet loss.

---

## 8. Honest IDS/IPS Section

Packet Tracer **does not include a Snort/Suricata-class IDS/IPS sensor**. Natively, Packet Tracer demonstrates:
- Named Extended ACLs (`GUEST-IN`, `HR-IN`, `FINANCE-IN`, `MGMT-IN`, etc.) with hit counters
- Port Security, BPDU Guard, DHCP Snooping, Native VLAN 999, `switchport nonegotiate`
- SSH v2 hardening & VTY `access-class`

The **full stateful 6-rule detection engine, MITRE ATT&CK mapping, auto-blocking IPS responder, and live SSE SOC console** live in the companion Flask simulator (`app.py`, `detection_engine.py`).

---

## 9. Troubleshooting Table & Portfolio Screenshot Checklist

| Symptom | Likely Cause | Fix |
|---|---|---|
| OSPF stuck in INIT/DOWN | Mismatched MD5 key or passive interface | Check `ip ospf message-digest-key` and `no passive-interface` |
| HSRP both Active | Trunk native VLAN mismatch | Verify `switchport trunk native vlan 999` on both ends |
| Guest can ping internal IP | ACL not applied inbound on SVI | Apply `ip access-group GUEST-IN in` on both `DIST-SW1` and `DIST-SW2` |
| SSH refused | Missing domain name or RSA key | Run `ip domain-name enterprise.lab` and `crypto key generate rsa` |

Portfolio screenshots to capture in Packet Tracer:
1. Full campus topology diagram
2. `show standby brief` showing load-shared Active/Standby
3. `show ip ospf neighbor` showing `FULL`
4. `show etherchannel summary` showing LACP `(P)`
5. `show ip access-lists GUEST-IN` after denied ping/SSH
