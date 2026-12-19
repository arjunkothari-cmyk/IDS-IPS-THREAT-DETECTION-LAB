# Recruiter Interview Q&A — Hinglish Cheat Sheet (20 Questions)

> Simple college-student friendly Hinglish. Har question ke liye 3 cheezein hain:
> 1. **Recruiter ka sawal** (English me)
> 2. **Tera jawab** (simple Hinglish, 4–5 lines)
> 3. **Aur deep puche to kya bolna hai**

---

### 1. What is the difference between IDS and IPS?
**Tera jawab:**
Sir, IDS matlab Intrusion Detection System — ye CCTV camera jaisa hai, sirf traffic dekh ke alert raise karta hai, block nahi karta. IPS matlab Intrusion Prevention System — ye gate ke security guard jaisa inline baitha hota hai. Mere project me `IDS-1` passive sensor hai jo SPAN port se copy dekhta hai, aur `IPS-1`/`IPS-2` inline hain. IPS mode me critical/high alert aate hi attacker IP simulated blocklist me chali jaati hai.

**Deep follow-up:**
Agar puche mode kaise change hota hai to bolo: *"Alerts page me `Switch to IDS Mode` / `Switch to IPS Mode` button hai aur Demo Mode me dropdown hai. IPS mode me `action = BLOCKED`, IDS mode me `action = DETECTED`."*

---

### 2. Why did you use VLANs in this network?
**Tera jawab:**
Sir, VLAN network ko logically chhote rooms me baant deta hai. Agar sab users ek hi network me honge to ek Guest laptop HR ya Finance ka data access kar sakta hai aur broadcast traffic bhi bahut badh jaayega. Maine 7 routable VLANs banaye hain — HR (10), Finance (20), IT (30), Guest (40), Servers (50), VoIP (60), MGMT (99) — aur ek unused VLAN 999 BLACKHOLE security ke liye.

**Deep follow-up:**
Bolo: *"VLAN 999 ko native VLAN rakha hai sabhi trunks pe taaki VLAN hopping (double tagging) se bacha ja sake."*

---

### 3. Why OSPF instead of static routing?
**Tera jawab:**
Sir, static routing me agar ek link ya router fail ho jaye to rasta khud nahi badalta — admin ko manually route change karna padta hai. OSPF Google Maps jaisa dynamic protocol hai. Mere Core aur Distribution layer pe OSPF Area 0 chal raha hai. Agar `CORE-R1` aur `DIST-SW1` ka link down ho jaye to OSPF turant alternate path calculate karke traffic chala deta hai.

**Deep follow-up:**
Bolo: *"Maine `passive-interface default` lagaya hai, sirf routed P2P links pe OSPF enable hai, aur MD5 authentication bhi configured hai."*

---

### 4. How does HSRP work in your design?
**Tera jawab:**
Sir, HSRP ek gateway backup protocol hai — jaise inverter backup. Mere paas `DIST-SW1` aur `DIST-SW2` hain aur har VLAN ka virtual gateway `.1` hai. Load sharing ke liye `DIST-SW1` VLAN 10, 20, 30, 99 ka Active hai aur `DIST-SW2` VLAN 40, 50, 60 ka Active hai. Agar ek switch fail ho jaye to 3 second hold timer ke baad dusra switch automatic Active ban jaata hai.

**Deep follow-up:**
Bolo: *"Maine priority 110 vs 100 rakhi hai, `preempt` enable kiya hai, aur core uplink tracking (decrement 20) add kiya hai taaki uplink girne par bhi failover ho sake."*

---

### 5. Why did you block the Guest VLAN from internal networks using ACL?
**Tera jawab:**
Sir, Guest VLAN sabse zyada untrusted zone hai kyunki wahan koi bhi visitor apna device connect kar sakta hai. Isliye `GUEST-IN` ACL me sirf DHCP aur DNS server allow kiye hain, phir poora private IP space (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) block aur log kiya hai. Guest sirf Internet pe HTTP/HTTPS (80/443) use kar sakta hai.

**Deep follow-up:**
Bolo: *"ACL first-match-wins pe kaam karti hai aur app ke VLAN & Routing page pe ACL Packet Tracer tool se `10.10.40.77 -> 10.10.99.2:22` trace karne pe direct line 40 DENY dikhta hai."*

---

### 6. How do you detect a Port Scan?
**Tera jawab:**
Sir, rule `IPS-1001` TCP SYN-only packets ko track karta hai (jisme ACK bit na ho). Maine `collections.deque` se sliding window banaya hai — agar ek hi source IP 30 seconds ke andar 8 alag destination ports ya 5 alag hosts ko SYN bheje, to Port Scan alert raise hota hai. Ye MITRE ATT&CK `T1595` aur `T1046` pe mapped hai.

**Deep follow-up:**
Bolo: *"Agar packet me SYN-ACK (`SA`) flags hon to rule trigger nahi hota, taaki normal return traffic false positive na bane."*

---

### 7. How do you detect Brute Force attacks?
**Tera jawab:**
Sir, rule `IPS-1002` do tarike se brute force pakadta hai. Pehla: agar ek source IP se SSH, FTP, HTTP ya POP3 pe 60 seconds me 5 failed logins aayein. Dusra: agar VLAN 99 (MGMT) ke port 22 pe 5 baar ACL DENY logs aayein — jaise Case Study 2 me Guest host `10.10.40.77` karta hai.

**Deep follow-up:**
Bolo: *"ACL-deny se aane wale brute force ka action `ACL_BLOCKED` hota hai aur MITRE mapping `T1110` / `T1110.001` hai."*

---

### 8. How do you detect SQL Injection?
**Tera jawab:**
Sir, rule `IPS-1003` HTTP payload ko check karta hai, lekin seedha regex nahi lagata. Pehle payload ko URL-decode karta hai (max 2 pass), lowercase karta hai, aur inline SQL comments (`/**/`) hataata hai. Isse agar attacker `UN/**/ION SE/**/LECT` ya `%27%20OR%201%3D1--` jaise evasion try kare tab bhi pakda jaata hai.

**Deep follow-up:**
Bolo: *"Normal queries jaise `quarterly+union+report` pe rule fire nahi hota — iska positive, evasion, aur benign false-positive test `test_detection_engine.py` me hai."*

---

### 9. How does the 50-attack live simulation work?
**Tera jawab:**
Sir, Demo Mode me `Run Live Attack Simulation` dabane par backend `simulator.py` ek seeded plan banata hai jisme exactly 50 attacks hote hain — 10 Port Scan, 10 Brute Force, 10 SQLi, 10 DDoS, aur 10 DNS Tunneling. Har attack ek background thread me detection engine se guzarta hai, database me save hota hai, aur Server-Sent Events (SSE) ke through live browser pe stream hota hai.

**Deep follow-up:**
Bolo: *"Har attack ko distinct IP milti hai taaki blocklist drop hone se pehle count accurate rahe, aur optional `Seed` field se same run repeat bhi kar sakte hain."*

---

### 10. Why isn't there a real IDS inside Cisco Packet Tracer?
**Tera jawab:**
Sir, Cisco Packet Tracer ek educational simulator hai — usme Snort ya Suricata jaisa deep-packet IDS/IPS sensor nahi hota. Packet Tracer me maine natively ACLs, port-security, DHCP snooping, native VLAN 999 aur SSH v2 hardening dikhayi hai. Stateful 6-rule detection, entropy check aur auto-blocking wala part maine apne Flask simulator me build kiya hai aur ye limitation honestly README me likhi hai.

**Deep follow-up:**
Bolo: *"Packet Tracer ke liye 10 paste-ready CLI config files `packet_tracer/configs/` me hain aur poora build guide `PACKET_TRACER_GUIDE.md` me."*

---

### 11. What was the hardest part of this project?
**Tera jawab:**
Sir, sabse mushkil tha `network_topology.py` ko single source of truth rakhna aur saari cheezein — UI topology, OSPF/HSRP/STP failover logic, ACL evaluator, tests aur Packet Tracer configs — ek dusre ke saath 100% match karwana. Dusri tricky cheez thi SQLi normalization aur 50-attack simulation me cooldown/blocklist interaction ko handle karna.

**Deep follow-up:**
Bolo: *"Mujhe ek bug tests ne hi pakda tha: `/**/` ko space se replace karne par `UN/**/ION` ban gaya tha `un ion`. Phir empty string se replace karke fix kiya."*

---

### 12. How is this different from a normal SOC dashboard project?
**Tera jawab:**
Sir, zyada tar student SOC projects me sirf random fake alerts ka table aur ek chart hota hai. Mere project me neeche poora 3-layer enterprise network model chal raha hai — live ACL Packet Tracer, HSRP failover state machine, OSPF reconvergence, Chaos failure injection, graph-based SPOF analyzer (0 SPOF proof), aur Packet Tracer build docs. Alerts asli rule-based detection engine se aate hain.

**Deep follow-up:**
Bolo: *"Har alert ke saath exact rule ID, confidence score, MITRE ATT&CK ID, human-readable explanation, aur raw JSON evidence milta hai."*

---

### 13. How do you detect DNS Tunneling?
**Tera jawab:**
Sir, rule `IPS-1005` DNS queries pe teen checks lagata hai: lamba high-entropy subdomain label (Shannon entropy ≥ 3.5 aur length ≥ 30), zyada TXT/NULL queries, aur ek hi parent domain ke neeche bahut saare unique subdomains. Normal query jaise `www.company.com` ki entropy bahut kam hoti hai, par encoded exfil data ki entropy high hoti hai.

**Deep follow-up:**
Bolo: *"Ye rule `T1071.004`, `T1572`, aur `T1048` techniques pe mapped hai."*

---

### 14. How do you detect VLAN Hopping and why MITRE T1599?
**Tera jawab:**
Sir, rule `IPS-1006` do cheezein pakadta hai — 802.1Q double-tagged frame (jaise outer tag 999, inner tag 50) aur access port pe aane wale DTP negotiation frames. Defense ke liye `switchport mode access`, `switchport nonegotiate` aur native VLAN 999 use hota hai. ATT&CK me exact double-tagging technique ID nahi hai, isliye sabse closest `T1599` (Network Boundary Bridging) use kiya hai.

**Deep follow-up:**
Bolo: *"Ye scenario Demo Mode ke Case Study 3 me step-by-step replay ke saath dikhaya ja sakta hai."*

---

### 15. How do you prevent blocking your own servers or gateways by mistake?
**Tera jawab:**
Sir, `config.py` me ek `WHITELIST_IPS` list hai jisme saare HSRP gateways, SVIs, servers, sensors, loopbacks aur SOC console (`10.10.99.100`) shamil hain. Agar kabhi rule kisi whitelisted IP pe fire ho jaye to alert zaroor raise hota hai par action `WHITELISTED` rehta hai — auto-block kabhi nahi hota.

**Deep follow-up:**
Bolo: *"Manual block API bhi whitelisted IPs ko reject kar deti hai aur `test_ips_responder.py` isko test karta hai."*

---

### 16. What is the Resilience / SPOF Analyzer?
**Tera jawab:**
Sir, ye ek graph search (BFS) algorithm hai jo `netlogic.py` me likha hai. Ye enterprise boundary ke andar har transit router, IPS, distribution switch aur link ko ek-ek karke remove karke check karta hai ki kya HR/Finance/IT/Guest access switches phir bhi server farm (`SRV-SW`) aur Internet (`ISP-R`) tak pahunch paate hain ya nahi. Result aaya: **100% Resilience Score, 0 Single Points of Failure**.

**Deep follow-up:**
Bolo: *"`ISP-R` enterprise boundary ke bahar hai isliye honestly usko SPOF analysis se exclude kiya hai."*

---

### 17. Why did you use SSE with polling fallback?
**Tera jawab:**
Sir, live alerts aur 50-attack simulation progress browser pe bina page refresh kiye dikhane ke liye Server-Sent Events (SSE) lightweight aur one-way perfect hai. Agar kisi network/proxy ki wajah se SSE connect na ho paaye, to `static/js/sse.js` automatic har 2 second me polling fallback pe switch ho jaata hai.

**Deep follow-up:**
Bolo: *"Isliye Render/Procfile me gunicorn `--workers 1 --threads 4` rakha hai kyunki SSE queues in-memory hain."*

---

### 18. What is EtherChannel and why LACP?
**Tera jawab:**
Sir, EtherChannel 2 physical cables ko jod kar ek logical high-bandwidth link bana deta hai. Maine LACP (IEEE 802.3ad open standard, `mode active`) use kiya hai: `Po1` distribution switches ke beech, aur `Po11–14` / `Po21–24` har access switch se dono distribution switches tak. Agar ek cable fail bhi ho jaye to bundle `DEGRADED` hota hai par connection chalta rehta hai.

**Deep follow-up:**
Bolo: *"Demo Mode ke Chaos console me `Degrade Po11 Member` button se ye live dikha sakte hain."*

---

### 19. How did you secure the Flask web app itself?
**Tera jawab:**
Sir, Flask-Login session auth, werkzeug password hashing, CSRF tokens saare state-changing APIs pe, login rate limiting, security headers (CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), aur parameterized SQLAlchemy queries lagaye hain. Iske alawa `test_safety.py` scan karta hai ki app code me `scapy`, `socket`, `subprocess`, ya `os.system` bilkul na ho.

**Deep follow-up:**
Bolo: *"Code me analyst aur read-only viewer dono roles supported hain, aur production me env vars se `SECRET_KEY` override karne ka note README me hai."*

---

### 20. If you had to take this to real production, what would you change?
**Tera jawab:**
Sir, sabse pehle SQLite ki jagah PostgreSQL aur in-memory SSE ki jagah Redis pub/sub lagata taaki multiple gunicorn workers chal sakein. Real traffic ke liye Suricata ya Zeek sensor ko mirror/SPAN port pe jodta, SIEM ke liye Elastic/OpenSearch integration add karta, aur secrets ke liye Vault/env management use karta.

**Deep follow-up:**
Bolo: *"HSRPv1 ki jagah HSRPv2, FTP ki jagah SFTP/FTPS, aur RBAC me SSO/OIDC add karta."*
