# 5-Minute Demo Script — IDS-IPS Threat Detection Lab

1. **Login & Banner (0:00–0:30)**: Open `http://127.0.0.1:5000`, point out the honest `"Lab Simulation Only - No Real Network Blocking"` banner, sign in with `demo / demo1234`.
2. **SOC Dashboard (0:30–1:15)**: Highlight the 10 KPI cards (Resilience Score `100% / 0 SPOF`, HSRP split `4 / 3`, OSPF FULL), strict 60/30/10 palette, MITRE ATT&CK strip, and SSH-only compliance widget.
3. **Interactive Topology (1:15–2:15)**: Switch between Layer 2, Layer 3 (OSPF), HSRP, and Security overlays. Click `DIST-SW1` to show the running-config drawer and HSRP groups. Click **Export PNG**.
4. **ACL Packet Tracer & HSRP Failover (2:15–3:15)**: Go to **VLAN & Routing**. Trace `10.10.40.77 -> 10.10.99.2:22` on `GUEST-IN` (shows DENY seq 40). Click **Fail DIST-SW1** and show `DIST-SW2` taking over all 7 HSRP groups.
5. **50-Attack Live Simulation & Case Studies (3:15–5:00)**: Go to **Demo Mode**, click **Run Live Attack Simulation** in IPS mode and watch SSE alerts + BLOCKED counts rise. Then click **Load Demo Case Studies** and step through Case 2 (Brute Force Blocked by ACL).
