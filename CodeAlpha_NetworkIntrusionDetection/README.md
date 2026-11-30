# CodeAlpha Cyber Security Internship — Task 4
## Network Intrusion Detection System (NIDS)

**Author:** Qasim Saeed  
**Student ID:** CA/DF1/325852  
**Domain:** Cyber Security  
**Repository:** `CodeAlpha_NetworkIntrusionDetection`

---

## Overview
A real-time Python-based Network Intrusion Detection System (NIDS) that captures live network traffic, applies 10 detection rules across multiple attack categories, fires colour-coded alerts, auto-blocks attacker IPs, and visualises everything on a live web dashboard.

## Features at a Glance

| Category | Detail |
|---|---|
| Packet Capture | Scapy-based promiscuous mode capture with BPF filtering |
| Detection Rules | 10 rules covering 7 attack categories |
| Alert Severity | CRITICAL / HIGH / MEDIUM / LOW / INFO |
| Auto-Response | Attackers auto-added to block list (iptables hook ready) |
| Output | Coloured terminal + `nids_alerts.log` + live web dashboard |
| Dashboard | Flask server on `http://localhost:5050` — live-updating every 2s |
| Dashboard | Protocol charts, top talkers, alert feed, blocked IPs |

## Detection Rules

| ID | Rule | Severity | Technique |
|---|---|---|---|
| R-01 | Port Scan Detection | HIGH | 15+ unique ports from one IP in 10s window |
| R-02 | SYN Flood | CRITICAL | 100+ SYN (no ACK) from one IP in 5s |
| R-03 | Null / FIN / Xmas Scan | HIGH | Stealth TCP flag combinations |
| R-04 | ICMP Flood | CRITICAL | 50+ ICMP packets from one IP in 5s |
| R-05 | ARP Spoofing / MITM | CRITICAL | IP seen with different MAC address |
| R-06 | DNS Query Flood | HIGH | 100+ DNS queries from one IP in 10s |
| R-07 | SSH Brute Force | HIGH | 10+ SYN to port 22 in 30s |
| R-08 | FTP Brute Force | HIGH | 10+ SYN to port 21 in 30s |
| R-09 | Large Payload Anomaly | MEDIUM | IP payload > 65000 bytes |
| R-10 | Malicious User-Agent | HIGH | Known attack tool UAs (sqlmap, nikto, nmap, Metasploit…) |

## Requirements
```
Python 3.8+
Root / Administrator privileges (raw socket access)
Linux recommended (iptables auto-block hook available)
```

## Installation
```bash
pip install -r requirements.txt
```

## Usage
```bash
# Standard — capture all traffic, dashboard on :5050
sudo python nids.py

# Specific interface
sudo python nids.py -i eth0

# Terminal-only (no dashboard)
sudo python nids.py --no-dashboard

# Custom BPF filter, 60s capture
sudo python nids.py -f "tcp or udp" --timeout 60

# List available interfaces
sudo python nids.py --list-interfaces
```

## Dashboard
Open **http://localhost:5050** in your browser once NIDS is running.

Dashboard panels:
- **Stats Row** — Total packets, alert counts by severity, blocked IPs
- **Live Alert Feed** — Real-time scrollable alert table with timestamps, rule names, source IPs
- **Protocol Distribution** — Animated bars for TCP / UDP / ICMP / ARP / OTHER
- **Top Talkers** — Top 10 source IPs by packet count
- **Auto-Blocked IPs** — List of IPs the NIDS has flagged for blocking
- **Alert Counts by Rule** — How many times each rule has fired

## Alert Log
All alerts are written to `nids_alerts.log` in the working directory, appended each session.

## Architecture
```
nids.py
 ├── process_packet()      — Scapy packet handler, dispatches to rules
 ├── rule_port_scan()      — Sliding window tracker per source IP
 ├── rule_syn_flood()      — SYN counter with time window
 ├── rule_null_fin_scan()  — TCP flag pattern matching
 ├── rule_icmp_flood()     — ICMP packet counter with time window
 ├── rule_arp_spoofing()   — ARP table with MAC-change detection
 ├── rule_dns_anomaly()    — DNS query rate limiter
 ├── rule_ssh_brute()      — SSH SYN counter with time window
 ├── rule_ftp_brute()      — FTP SYN counter with time window
 ├── rule_large_payload()  — Payload size threshold check
 ├── rule_bad_user_agent() — HTTP payload pattern scan
 ├── fire_alert()          — Logs alert, adds to ring buffer, auto-blocks
 ├── Flask Dashboard       — REST API + live HTML UI (embedded)
 └── main()                — Arg parsing, threading, sniff() loop
```

## Security & Ethics Notice
> Use only on networks you own or have **explicit written permission** to monitor.  
> Unauthorised network monitoring is illegal under computer misuse laws worldwide.

## References
- [Scapy Documentation](https://scapy.readthedocs.io/)
- [MITRE ATT&CK — Network Detection](https://attack.mitre.org/)
- [Snort Rule Writing Guide](https://docs.snort.org/rules/)
- [Suricata Documentation](https://suricata.readthedocs.io/)
