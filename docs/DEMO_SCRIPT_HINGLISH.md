# 5-Minute Demo Script — Hinglish (Word-to-Word)

> Seedha screen share karke recruiter ke saamne bolne ke liye. Exact app button names use kiye hain.

---

### Minute 0–1: Intro & Login (`/login` → `/`)
*(Screen pe `/login` open rakho)*

"Sir, maine **IDS-IPS Threat Detection Lab — Enterprise Secure Network** banaya hai. Ye ek simulated Enterprise SOC console hai jo 3-layer redundant campus network ke upar chalta hai. Upar jo sand colour ka banner dikh raha hai — *Lab Simulation Only - No Real Network Blocking* — ye honestly clear karta hai ki ye safe lab simulation hai, koi asli packet sniff ya firewall block nahi karta.

Chaliye `demo / demo1234` se sign in karta hoon."

*(Sign In to SOC Console dabao → Dashboard `/` khulega)*

"Ye mera main **SOC Dashboard** hai. Yahan 10 live KPI cards hain — Active Alerts, Blocked IPs, Attacks (24h), Mean Time To Detect, Mean Time To Block, OSPF adjacencies, HSRP active split `4 / 3`, EtherChannels, aur ye dekhiye **Resilience Score 100% — 0 Single Points of Failure**. Neeche Chart.js charts hain, ye **MITRE ATT&CK Coverage Strip** hai, SSH v2 compliance 100% hai, aur saari 8 enterprise services ki health dikh rahi hai."

---

### Minute 1–2: Topology & ACL Packet Tracer (`/topology` → `/vlan-routing`)
*(Left sidebar me `Network Topology` click karo)*

"Ye dekhiye sir — poora **Core, Distribution, Access layer** aur neeche **Server Farm, VoIP, WLAN**. Upar Internet side se inline **IPS-1 / IPS-2** hain aur right side me passive **IDS-1** SPAN port se East-West traffic dekh raha hai.

Yahan overlay toggles hain: abhi Layer 2 hai — ab main **Layer 3 (OSPF Area 0)** dikhata hoon, aur ab **HSRP (Active/Standby)**. Dekhiye `DIST-SW1` pe `ACTIVE: 4` aur `DIST-SW2` pe `ACTIVE: 3` load-sharing ho rahi hai.

Ab `DIST-SW1` pe click karta hoon — right side drawer khul gaya jisme iske interfaces, HSRP groups, OSPF neighbors, SSH compliance, aur generated running-config excerpt hai. Upar **Export PNG** se topology download bhi ho jaati hai."

*(Left sidebar me `VLAN & Routing` click karo)*

"Yahan **ACL Packet Tracer Tool** hai. Guest host `10.10.40.77` se Management switch `10.10.99.2` port `22` pe SSH check karte hain — **Trace Packet** dabata hoon — ye dekhiye direct `RESULT: DENY (seq: 40)` aa gaya kyunki `GUEST-IN` me private `10.0.0.0/8` blocked hai."

---

### Minute 2–3: Demo Mode me 50 Attack Chalao (`/demo`)
*(Left sidebar me `Demo Mode` click karo)*

"Ab main aapko live demo dikhata hoon. Dropdown me **IPS Mode (Auto-Block)** selected hai. Ab main **Run Live Attack Simulation** dabata hoon — ye 50 attacks bhejega: 10 Port Scan, 10 Brute Force, 10 SQL Injection, 10 DDoS, aur 10 DNS Tunneling.

Dekhiye progress bar chal rahi hai, right side me **Live Alert Feed** me SSE se real-time alerts aa rahe hain, aur neeche `Detected`, `Blocked`, `Mean TTD` aur `Mean TTB` live badh rahe hain. Mini topology pe animated attack path aur `BLOCKED` marker bhi dikh raha hai.

Iske neeche **Load Demo Case Studies** button hai — ispe click karte hi 3 narrated incident stories load ho jaati hain (Port Scan by IPS, Brute Force by ACL, VLAN Hopping). **Play** ya **Next Step** se step-by-step packet evidence dikh jata hai."

---

### Minute 3–4: Alerts & Blocklist Dikhao (`/alerts`)
*(Left sidebar me `IDS/IPS Alerts` click karo)*

"Ab **IDS/IPS Alerts** page pe dekhiye — saare alerts filterable table me aa gaye. Main severity, type ya sensor se filter kar sakta hoon. Kisi bhi alert row pe click karne se detail drawer khulta hai jisme rule ID, MITRE technique, plain-English explanation, aur JSON evidence hai. Yahin se analyst **Block IP**, **Unblock**, **Acknowledge**, ya **Resolve** kar sakta hai.

Aur ye **Simulated Blocklist** tab hai — dekhiye IPS ne kaunsi IPs auto-block ki hain aur kitne packets drop kiye hain. Upar se **Export CSV** aur **Export JSON** bhi kaam karte hain, jo current filters ko respect karte hain."

---

### Minute 4–5: Closing
"Sir, is project se maine sirf Flask web app nahi banaya, balki poora enterprise networking concept practically implement aur test kiya — VLAN segmentation, OSPF Area 0, HSRP failover, LACP EtherChannel, named ACLs, aur MITRE-mapped IDS/IPS detection.

Saath me maine `PACKET_TRACER_GUIDE.md` aur 10 paste-ready Cisco Packet Tracer CLI config files bhi banayi hain, aur **61 automated pytest tests** pass hain — including safety scan aur palette check. Isse mujhe clear understanding hui ki real enterprise networks aur SOC detection pipeline ek saath kaise kaam karte hain.

Thank you sir! Aapke koi questions hain to main explain karne ke liye ready hoon."
