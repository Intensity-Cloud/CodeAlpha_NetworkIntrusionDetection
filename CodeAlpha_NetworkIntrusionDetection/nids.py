#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║  CodeAlpha Cyber Security Internship  —  Task 4              ║
║  NETWORK INTRUSION DETECTION SYSTEM (NIDS)                   ║
║  Author     : Qasim Saeed                                    ║
║  Student ID : CA/DF1/325852                                  ║
║  Domain     : Cyber Security                                 ║
╚══════════════════════════════════════════════════════════════╝

A Python-based real-time Network Intrusion Detection System that:
  • Captures live packets with Scapy
  • Applies 10 detection rules (port scan, SYN flood, ARP spoof,
    ICMP flood, DNS anomaly, HTTP brute-force, Null/FIN scans,
    large ICMP, SSH/FTP brute force, known bad UAs)
  • Logs alerts with timestamp, severity, source, and description
  • Implements automatic response (IP blocking list)
  • Serves a live web dashboard on http://localhost:5050

Usage (requires root):
  sudo python nids.py
  sudo python nids.py -i eth0
  sudo python nids.py --no-dashboard        # terminal only
  sudo python nids.py --list-interfaces
"""

import os
import sys
import time
import json
import signal
import logging
import argparse
import threading
from datetime import datetime, timedelta
from collections import defaultdict, deque

# ── Dependency checks ──────────────────────────────────────────
try:
    from scapy.all import (
        sniff, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR,
        Raw, Ether, get_if_list
    )
    SCAPY_OK = True
except ImportError:
    print("[!] scapy not installed. Run: pip install scapy")
    sys.exit(1)

try:
    from flask import Flask, jsonify, render_template_string, request as flask_req
    FLASK_OK = True
except ImportError:
    FLASK_OK = False
    print("[!] Flask not found. Dashboard disabled. Install: pip install flask")

try:
    from colorama import Fore, Style, init; init(autoreset=True)
except ImportError:
    class _C:
        def __getattr__(self, _): return ""
    Fore = Style = _C()

# ══════════════════ CONFIGURATION ══════════════════════════════
VERSION    = "2.0.0"
AUTHOR     = "Qasim Saeed"
STUDENT_ID = "CA/DF1/325852"

# Detection thresholds
PORT_SCAN_THRESHOLD    = 15    # unique dst ports from one IP within window
PORT_SCAN_WINDOW       = 10    # seconds
SYN_FLOOD_THRESHOLD    = 100   # SYN packets from one IP within window
SYN_FLOOD_WINDOW       = 5     # seconds
ICMP_FLOOD_THRESHOLD   = 50    # ICMP packets from one IP within window
ICMP_FLOOD_WINDOW      = 5
SSH_BRUTE_THRESHOLD    = 10    # connection attempts on port 22 within window
SSH_BRUTE_WINDOW       = 30
FTP_BRUTE_THRESHOLD    = 10    # connection attempts on port 21 within window
FTP_BRUTE_WINDOW       = 30
DNS_QUERY_THRESHOLD    = 100   # DNS queries from one IP within window
DNS_QUERY_WINDOW       = 10
LARGE_PAYLOAD_BYTES    = 65000 # bytes — anomalously large IP payload
MAX_ALERTS_HISTORY     = 500   # ring buffer size for dashboard

RISKY_PORTS   = {21, 22, 23, 25, 53, 80, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080, 27017}
KNOWN_BAD_UAS = [
    "sqlmap", "nikto", "nmap scripting", "metasploit",
    "masscan", "zgrab", "nuclei", "dirbuster", "gobuster"
]

SEVERITY = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEV_COLOR = {
    "CRITICAL": Fore.RED,
    "HIGH":     Fore.MAGENTA,
    "MEDIUM":   Fore.YELLOW,
    "LOW":      Fore.CYAN,
    "INFO":     Fore.WHITE,
}

# ══════════════════ SHARED STATE ═══════════════════════════════
# Thread-safe structures
_lock = threading.Lock()

alerts        = deque(maxlen=MAX_ALERTS_HISTORY)   # alert ring buffer
blocked_ips   = set()                               # auto-blocked IPs
alert_counts  = defaultdict(int)                    # count per rule
proto_stats   = defaultdict(int)                    # packet count per protocol
top_talkers   = defaultdict(int)                    # pkt count per src IP
total_packets = [0]                                 # mutable container

# Per-IP tracking windows (ip → deque of timestamps)
port_scan_tracker  = defaultdict(lambda: defaultdict(list))  # ip → {port: [times]}
syn_tracker        = defaultdict(list)
icmp_tracker       = defaultdict(list)
ssh_tracker        = defaultdict(list)
ftp_tracker        = defaultdict(list)
dns_tracker        = defaultdict(list)
arp_table          = {}   # ip → mac
start_time         = None
args_global        = None

# ══════════════════ LOGGING ════════════════════════════════════
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("nids_alerts.log"),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger("NIDS")


# ══════════════════ ALERT ENGINE ═══════════════════════════════

def fire_alert(rule: str, severity: str, src_ip: str,
               dst_ip: str = "-", description: str = "", extra: dict = None):
    """Create an alert record and optionally auto-block the source."""
    ts = datetime.now()
    alert = {
        "id":          len(alerts) + 1,
        "timestamp":   ts.strftime("%Y-%m-%d %H:%M:%S"),
        "rule":        rule,
        "severity":    severity,
        "src_ip":      src_ip,
        "dst_ip":      dst_ip,
        "description": description,
        "extra":       extra or {},
    }
    with _lock:
        alerts.append(alert)
        alert_counts[rule] += 1

    # ── Terminal output ────────────────────────────────────────
    color = SEV_COLOR.get(severity, Fore.WHITE)
    sev_w = f"[{severity}]"
    print(
        f"{Fore.WHITE}[{ts.strftime('%H:%M:%S')}] "
        f"{color}{sev_w:<10}{Style.RESET_ALL} "
        f"{Fore.CYAN}{rule:<30}{Style.RESET_ALL} "
        f"{src_ip} → {dst_ip} | {description}"
    )

    # ── Log to file ────────────────────────────────────────────
    logger.warning(f"{sev_w} {rule} | {src_ip} → {dst_ip} | {description}")

    # ── Auto-block CRITICAL / HIGH IPs ────────────────────────
    if severity in ("CRITICAL", "HIGH") and src_ip not in blocked_ips:
        with _lock:
            blocked_ips.add(src_ip)
        # On Linux with iptables available, optionally block:
        # os.system(f"iptables -A INPUT -s {src_ip} -j DROP 2>/dev/null")
        print(f"{Fore.RED}  [!] AUTO-BLOCK: {src_ip} added to block list{Style.RESET_ALL}")


# ══════════════════ DETECTION RULES ════════════════════════════

def _prune(lst, window_seconds):
    """Remove timestamps older than window_seconds from list in-place."""
    cutoff = time.time() - window_seconds
    while lst and lst[0] < cutoff:
        lst.pop(0)


def rule_port_scan(src_ip, dst_port):
    """R-01: Detect horizontal/vertical port scanning."""
    now = time.time()
    cutoff = now - PORT_SCAN_WINDOW
    with _lock:
        entry = port_scan_tracker[src_ip]
        # remove stale ports
        stale = [p for p, times in entry.items()
                 if not any(t > cutoff for t in times)]
        for p in stale:
            del entry[p]
        entry[dst_port].append(now)
        unique_ports = len(entry)

    if unique_ports >= PORT_SCAN_THRESHOLD:
        fire_alert(
            rule="PORT_SCAN_DETECTED",
            severity="HIGH",
            src_ip=src_ip,
            description=f"{unique_ports} unique ports probed within {PORT_SCAN_WINDOW}s"
        )
        with _lock:
            port_scan_tracker[src_ip].clear()


def rule_syn_flood(src_ip, dst_ip, flags):
    """R-02: Detect SYN flood (DoS attack)."""
    if not (flags & 0x02 and not flags & 0x10):  # SYN set, ACK not set
        return
    now = time.time()
    with _lock:
        lst = syn_tracker[src_ip]
        lst.append(now)
        _prune(lst, SYN_FLOOD_WINDOW)
        count = len(lst)

    if count >= SYN_FLOOD_THRESHOLD:
        fire_alert(
            rule="SYN_FLOOD",
            severity="CRITICAL",
            src_ip=src_ip,
            dst_ip=dst_ip,
            description=f"{count} SYN packets in {SYN_FLOOD_WINDOW}s — possible DoS"
        )
        with _lock:
            syn_tracker[src_ip].clear()


def rule_null_fin_scan(src_ip, dst_ip, flags):
    """R-03: Detect Null and FIN scans (stealth scanning techniques)."""
    if flags == 0:   # Null scan — no flags set
        fire_alert("NULL_SCAN", "HIGH", src_ip, dst_ip,
                   "TCP Null scan packet (no flags) — stealth reconnaissance")
    elif flags == 0x01 and not (flags & 0x10):  # FIN without ACK
        fire_alert("FIN_SCAN", "HIGH", src_ip, dst_ip,
                   "TCP FIN scan — stealth port scanning technique")
    elif (flags & 0x01) and (flags & 0x02) and (flags & 0x20):  # FIN+SYN+URG = Xmas
        fire_alert("XMAS_SCAN", "HIGH", src_ip, dst_ip,
                   "TCP Xmas scan (FIN+SYN+URG) — stealth port scanning")


def rule_icmp_flood(src_ip, dst_ip):
    """R-04: Detect ICMP flood."""
    now = time.time()
    with _lock:
        lst = icmp_tracker[src_ip]
        lst.append(now)
        _prune(lst, ICMP_FLOOD_WINDOW)
        count = len(lst)

    if count >= ICMP_FLOOD_THRESHOLD:
        fire_alert(
            rule="ICMP_FLOOD",
            severity="CRITICAL",
            src_ip=src_ip,
            dst_ip=dst_ip,
            description=f"{count} ICMP packets in {ICMP_FLOOD_WINDOW}s — possible Ping flood"
        )
        with _lock:
            icmp_tracker[src_ip].clear()


def rule_arp_spoofing(src_ip, src_mac):
    """R-05: Detect ARP spoofing — same IP, different MAC."""
    with _lock:
        known_mac = arp_table.get(src_ip)
        if known_mac is None:
            arp_table[src_ip] = src_mac
        elif known_mac != src_mac:
            fire_alert(
                rule="ARP_SPOOFING",
                severity="CRITICAL",
                src_ip=src_ip,
                description=(f"IP {src_ip} MAC changed: "
                              f"{known_mac} → {src_mac} — possible ARP spoofing/MITM")
            )
            arp_table[src_ip] = src_mac  # update table


def rule_dns_anomaly(src_ip):
    """R-06: Detect DNS query flood (potential DNS amplification or tunnelling)."""
    now = time.time()
    with _lock:
        lst = dns_tracker[src_ip]
        lst.append(now)
        _prune(lst, DNS_QUERY_WINDOW)
        count = len(lst)

    if count >= DNS_QUERY_THRESHOLD:
        fire_alert(
            rule="DNS_QUERY_FLOOD",
            severity="HIGH",
            src_ip=src_ip,
            dst_ip="DNS-Server",
            description=f"{count} DNS queries in {DNS_QUERY_WINDOW}s — possible amplification or tunnelling"
        )
        with _lock:
            dns_tracker[src_ip].clear()


def rule_ssh_brute(src_ip, dst_ip):
    """R-07: Detect SSH brute-force (many connection attempts to port 22)."""
    now = time.time()
    with _lock:
        lst = ssh_tracker[src_ip]
        lst.append(now)
        _prune(lst, SSH_BRUTE_WINDOW)
        count = len(lst)

    if count >= SSH_BRUTE_THRESHOLD:
        fire_alert(
            rule="SSH_BRUTE_FORCE",
            severity="HIGH",
            src_ip=src_ip,
            dst_ip=dst_ip,
            description=f"{count} SSH connection attempts in {SSH_BRUTE_WINDOW}s"
        )
        with _lock:
            ssh_tracker[src_ip].clear()


def rule_ftp_brute(src_ip, dst_ip):
    """R-08: Detect FTP brute-force."""
    now = time.time()
    with _lock:
        lst = ftp_tracker[src_ip]
        lst.append(now)
        _prune(lst, FTP_BRUTE_WINDOW)
        count = len(lst)

    if count >= FTP_BRUTE_THRESHOLD:
        fire_alert(
            rule="FTP_BRUTE_FORCE",
            severity="HIGH",
            src_ip=src_ip,
            dst_ip=dst_ip,
            description=f"{count} FTP connection attempts in {FTP_BRUTE_WINDOW}s"
        )
        with _lock:
            ftp_tracker[src_ip].clear()


def rule_large_payload(src_ip, dst_ip, length):
    """R-09: Flag anomalously large IP payloads."""
    if length > LARGE_PAYLOAD_BYTES:
        fire_alert(
            rule="LARGE_PAYLOAD",
            severity="MEDIUM",
            src_ip=src_ip,
            dst_ip=dst_ip,
            description=f"Oversized packet: {length} bytes — possible buffer-overflow or covert channel"
        )


def rule_bad_user_agent(src_ip, dst_ip, ua: str):
    """R-10: Detect known scanning / attack tool user agents."""
    ua_lower = ua.lower()
    for bad_ua in KNOWN_BAD_UAS:
        if bad_ua in ua_lower:
            fire_alert(
                rule="MALICIOUS_USER_AGENT",
                severity="HIGH",
                src_ip=src_ip,
                dst_ip=dst_ip,
                description=f"Known attack tool UA detected: '{ua[:80]}'"
            )
            break


# ══════════════════ PACKET DISPATCHER ══════════════════════════

def process_packet(packet):
    """Main packet handler — routes each packet through detection rules."""
    with _lock:
        total_packets[0] += 1

    # ── ARP Layer ──────────────────────────────────────────────
    if ARP in packet:
        with _lock:
            proto_stats["ARP"] += 1
        if packet[ARP].op == 2:   # is-at (ARP reply)
            src_ip  = packet[ARP].psrc
            src_mac = packet[ARP].hwsrc
            rule_arp_spoofing(src_ip, src_mac)
        return

    if IP not in packet:
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    length = packet[IP].len

    with _lock:
        top_talkers[src_ip] += 1

    # Skip blocked IPs (would normally also drop at firewall level)
    if src_ip in blocked_ips:
        return

    # ── R-09: Large payload ───────────────────────────────────
    rule_large_payload(src_ip, dst_ip, length)

    # ── TCP ───────────────────────────────────────────────────
    if TCP in packet:
        with _lock:
            proto_stats["TCP"] += 1
        sp    = packet[TCP].sport
        dp    = packet[TCP].dport
        flags = int(packet[TCP].flags)

        # R-01: Port scan
        rule_port_scan(src_ip, dp)

        # R-02: SYN flood
        rule_syn_flood(src_ip, dst_ip, flags)

        # R-03: Null/FIN/Xmas scan
        rule_null_fin_scan(src_ip, dst_ip, flags)

        # R-07: SSH brute force
        if dp == 22 and flags & 0x02:
            rule_ssh_brute(src_ip, dst_ip)

        # R-08: FTP brute force
        if dp == 21 and flags & 0x02:
            rule_ftp_brute(src_ip, dst_ip)

        # R-10: Bad User-Agent (HTTP)
        if dp in (80, 8080) and Raw in packet:
            raw = bytes(packet[Raw].load)
            try:
                decoded = raw.decode("utf-8", errors="ignore")
                for line in decoded.split("\r\n"):
                    if line.lower().startswith("user-agent:"):
                        ua = line.split(":", 1)[1].strip()
                        rule_bad_user_agent(src_ip, dst_ip, ua)
            except Exception:
                pass

    # ── UDP ───────────────────────────────────────────────────
    elif UDP in packet:
        with _lock:
            proto_stats["UDP"] += 1
        dp = packet[UDP].dport

        # R-06: DNS anomaly
        if dp == 53 and DNS in packet and packet[DNS].qr == 0:
            rule_dns_anomaly(src_ip)

    # ── ICMP ──────────────────────────────────────────────────
    elif ICMP in packet:
        with _lock:
            proto_stats["ICMP"] += 1
        # R-04: ICMP flood
        rule_icmp_flood(src_ip, dst_ip)

    else:
        with _lock:
            proto_stats["OTHER"] += 1


# ══════════════════ FLASK DASHBOARD ════════════════════════════
DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NIDS Dashboard — CodeAlpha</title>
<style>
:root{--bg:#0d1117;--surf:#161b22;--border:#30363d;--text:#c9d1d9;--dim:#8b949e;
  --crit:#ff4d4f;--high:#fa8c16;--med:#fadb14;--low:#52c41a;--info:#69c0ff;--link:#58a6ff}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,sans-serif;min-height:100vh}
header{background:linear-gradient(90deg,#0f2e45,#1a1f2e);padding:16px 24px;
  display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--border)}
header h1{color:#8ecae6;font-size:1.3rem}
header .meta{color:var(--dim);font-size:0.8rem;text-align:right}
.main{padding:24px;max-width:1400px;margin:0 auto}
.stats-row{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:16px;margin-bottom:24px}
.stat-card{background:var(--surf);border:1px solid var(--border);border-radius:8px;padding:16px;text-align:center}
.stat-card .num{font-size:2.2rem;font-weight:700;line-height:1}
.stat-card .lbl{color:var(--dim);font-size:0.72rem;text-transform:uppercase;letter-spacing:1px;margin-top:6px}
.crit-c{color:var(--crit)} .high-c{color:var(--high)} .med-c{color:var(--med)}
.low-c{color:var(--low)} .blue-c{color:var(--link)}
.grid2{display:grid;grid-template-columns:2fr 1fr;gap:16px;margin-bottom:24px}
@media(max-width:900px){.grid2{grid-template-columns:1fr}}
.card{background:var(--surf);border:1px solid var(--border);border-radius:8px;overflow:hidden}
.card-header{background:#1a2535;padding:12px 16px;font-size:0.85rem;color:var(--dim);
  text-transform:uppercase;letter-spacing:0.5px;display:flex;justify-content:space-between;align-items:center}
.card-body{padding:0}
/* Alert table */
#alert-table{width:100%;border-collapse:collapse;font-size:0.82rem}
#alert-table th{background:#1a2535;color:var(--dim);padding:10px 12px;text-align:left;
  font-size:0.75rem;text-transform:uppercase;letter-spacing:0.5px;position:sticky;top:0}
#alert-table td{padding:9px 12px;border-bottom:1px solid var(--border);vertical-align:middle}
#alert-table tr:hover td{background:rgba(255,255,255,0.03)}
.table-wrap{max-height:420px;overflow-y:auto}
/* Badges */
.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:0.7rem;font-weight:700}
.b-crit{background:#3d1414;color:var(--crit);border:1px solid var(--crit)}
.b-high{background:#3d2200;color:var(--high);border:1px solid var(--high)}
.b-med {background:#3d3200;color:var(--med); border:1px solid var(--med)}
.b-low {background:#0f2d1a;color:var(--low); border:1px solid var(--low)}
/* Proto bars */
.proto-row{display:flex;align-items:center;gap:10px;padding:10px 16px;border-bottom:1px solid var(--border)}
.proto-row:last-child{border-bottom:none}
.proto-name{width:60px;font-size:0.8rem;color:var(--dim)}
.proto-bar-wrap{flex:1;background:var(--bg);border-radius:4px;height:10px;overflow:hidden}
.proto-bar{height:100%;border-radius:4px;transition:width 0.5s}
.proto-count{width:60px;font-size:0.8rem;text-align:right;color:var(--text)}
/* Top talkers */
.talker-row{display:flex;justify-content:space-between;padding:8px 16px;
  border-bottom:1px solid var(--border);font-size:0.83rem}
.talker-row:last-child{border-bottom:none}
/* Blocked IPs */
.block-row{padding:7px 16px;border-bottom:1px solid var(--border);font-size:0.83rem;color:var(--crit)}
/* Status dot */
.dot{width:8px;height:8px;border-radius:50%;background:var(--low);display:inline-block;
  animation:pulse 1.5s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:0.4}}
footer{text-align:center;padding:24px;color:var(--dim);font-size:0.8rem;border-top:1px solid var(--border);margin-top:16px}
</style>
</head>
<body>
<header>
  <h1>🛡 NIDS Dashboard — CodeAlpha Cyber Security</h1>
  <div class="meta">
    <span class="dot"></span> LIVE &nbsp;|&nbsp;
    Author: Qasim Saeed &nbsp;|&nbsp; ID: CA/DF1/325852
  </div>
</header>

<div class="main">

<!-- ── Stats Row ── -->
<div class="stats-row">
  <div class="stat-card"><div class="num blue-c" id="s-total">0</div><div class="lbl">Total Packets</div></div>
  <div class="stat-card"><div class="num" id="s-alerts">0</div><div class="lbl">Total Alerts</div></div>
  <div class="stat-card"><div class="num crit-c" id="s-crit">0</div><div class="lbl">Critical</div></div>
  <div class="stat-card"><div class="num high-c" id="s-high">0</div><div class="lbl">High</div></div>
  <div class="stat-card"><div class="num med-c"  id="s-med">0</div><div class="lbl">Medium</div></div>
  <div class="stat-card"><div class="num low-c"  id="s-low">0</div><div class="lbl">Low</div></div>
  <div class="stat-card"><div class="num" style="color:var(--crit)" id="s-blocked">0</div><div class="lbl">Blocked IPs</div></div>
</div>

<!-- ── Main Grid ── -->
<div class="grid2">

  <!-- Alert Table -->
  <div class="card">
    <div class="card-header">
      <span>⚠ Live Alerts Feed</span>
      <span id="last-update" style="font-size:0.75rem"></span>
    </div>
    <div class="card-body table-wrap">
      <table id="alert-table">
        <thead><tr>
          <th>Time</th><th>Severity</th><th>Rule</th>
          <th>Source</th><th>Destination</th><th>Detail</th>
        </tr></thead>
        <tbody id="alert-tbody"></tbody>
      </table>
    </div>
  </div>

  <!-- Right column -->
  <div style="display:flex;flex-direction:column;gap:16px">

    <!-- Protocol Distribution -->
    <div class="card">
      <div class="card-header">📊 Protocol Distribution</div>
      <div class="card-body" id="proto-bars"></div>
    </div>

    <!-- Top Talkers -->
    <div class="card">
      <div class="card-header">🔥 Top Talkers (by packets)</div>
      <div class="card-body" id="top-talkers"></div>
    </div>

    <!-- Blocked IPs -->
    <div class="card">
      <div class="card-header">🚫 Auto-Blocked IPs</div>
      <div class="card-body" id="blocked-ips"><div style="padding:12px 16px;color:var(--dim);font-size:0.83rem">None yet</div></div>
    </div>

  </div>
</div>

<!-- Alert counts by rule -->
<div class="card" style="margin-bottom:24px">
  <div class="card-header">📈 Alert Counts by Rule</div>
  <div class="card-body">
    <div id="rule-counts" style="padding:12px 16px;display:flex;flex-wrap:wrap;gap:12px"></div>
  </div>
</div>

</div><!-- /main -->

<footer>CodeAlpha Internship — Task 4: Network Intrusion Detection System<br>
Author: Qasim Saeed | Student ID: CA/DF1/325852 | Refreshes every 2 seconds</footer>

<script>
const BADGE = {
  CRITICAL:"b-crit", HIGH:"b-high", MEDIUM:"b-med", LOW:"b-low", INFO:""
};
const PROTO_COLORS = {
  TCP:"#52c41a", UDP:"#fadb14", ICMP:"#69c0ff", ARP:"#b37feb", OTHER:"#8b949e"
};

let knownAlertIds = new Set();

async function refresh(){
  try{
    const r = await fetch("/api/state");
    const d = await r.json();

    // Stats
    document.getElementById("s-total").textContent   = d.total_packets.toLocaleString();
    document.getElementById("s-alerts").textContent  = d.alerts.length;
    document.getElementById("s-crit").textContent    = d.alerts.filter(a=>a.severity==="CRITICAL").length;
    document.getElementById("s-high").textContent    = d.alerts.filter(a=>a.severity==="HIGH").length;
    document.getElementById("s-med").textContent     = d.alerts.filter(a=>a.severity==="MEDIUM").length;
    document.getElementById("s-low").textContent     = d.alerts.filter(a=>a.severity==="LOW").length;
    document.getElementById("s-blocked").textContent = d.blocked_ips.length;
    document.getElementById("last-update").textContent = "Updated: "+new Date().toLocaleTimeString();

    // Alert table — prepend new rows
    const tbody = document.getElementById("alert-tbody");
    const newAlerts = d.alerts.filter(a=>!knownAlertIds.has(a.id)).reverse();
    newAlerts.forEach(a=>{
      knownAlertIds.add(a.id);
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td style="white-space:nowrap;color:var(--dim)">${a.timestamp.split(" ")[1]}</td>
        <td><span class="badge ${BADGE[a.severity]||''}">${a.severity}</span></td>
        <td style="font-family:monospace;font-size:0.78rem;color:#8ecae6">${a.rule}</td>
        <td style="font-family:monospace;font-size:0.78rem">${a.src_ip}</td>
        <td style="font-family:monospace;font-size:0.78rem">${a.dst_ip}</td>
        <td style="color:var(--dim);font-size:0.78rem">${a.description.substring(0,80)}</td>`;
      tbody.insertBefore(tr, tbody.firstChild);
    });
    // Keep only last 100 rows in DOM
    while(tbody.rows.length > 100) tbody.deleteRow(tbody.rows.length-1);

    // Protocol bars
    const total = d.total_packets || 1;
    const protos = ["TCP","UDP","ICMP","ARP","OTHER"];
    document.getElementById("proto-bars").innerHTML = protos.map(p=>{
      const cnt = d.proto_stats[p]||0;
      const pct = Math.round(cnt/total*100);
      return `<div class="proto-row">
        <div class="proto-name">${p}</div>
        <div class="proto-bar-wrap"><div class="proto-bar" style="width:${pct}%;background:${PROTO_COLORS[p]}"></div></div>
        <div class="proto-count">${cnt.toLocaleString()}</div>
      </div>`;
    }).join("");

    // Top talkers
    document.getElementById("top-talkers").innerHTML =
      d.top_talkers.slice(0,8).map(([ip,cnt])=>
        `<div class="talker-row"><span>${ip}</span><span style="color:var(--dim)">${cnt.toLocaleString()} pkts</span></div>`
      ).join("") || '<div style="padding:12px 16px;color:var(--dim);font-size:0.83rem">No data yet</div>';

    // Blocked IPs
    document.getElementById("blocked-ips").innerHTML =
      d.blocked_ips.length
        ? d.blocked_ips.map(ip=>`<div class="block-row">🚫 ${ip}</div>`).join("")
        : '<div style="padding:12px 16px;color:var(--dim);font-size:0.83rem">None yet</div>';

    // Rule counts
    document.getElementById("rule-counts").innerHTML =
      Object.entries(d.alert_counts).map(([rule,cnt])=>
        `<div style="background:var(--bg);border:1px solid var(--border);border-radius:6px;
         padding:6px 14px;font-size:0.8rem"><span style="color:var(--link)">${rule}</span>
         <span style="color:var(--dim);margin-left:8px">${cnt}</span></div>`
      ).join("") || '<span style="color:var(--dim);font-size:0.83rem">No alerts yet</span>';

  }catch(e){ console.error(e); }
}

setInterval(refresh, 2000);
refresh();
</script>
</body>
</html>
"""

# ══════════════════ FLASK APP ═══════════════════════════════════
if FLASK_OK:
    flask_app = Flask(__name__)
    flask_app.logger.setLevel(logging.WARNING)
    import logging as _log
    _log.getLogger("werkzeug").setLevel(_log.WARNING)

    @flask_app.route("/")
    def dashboard():
        return render_template_string(DASHBOARD_HTML)

    @flask_app.route("/api/state")
    def api_state():
        with _lock:
            top5 = sorted(top_talkers.items(), key=lambda x: -x[1])[:10]
            return jsonify({
                "total_packets": total_packets[0],
                "alerts":        list(alerts),
                "proto_stats":   dict(proto_stats),
                "top_talkers":   top5,
                "blocked_ips":   list(blocked_ips),
                "alert_counts":  dict(alert_counts),
                "uptime_s":      int(time.time() - start_time) if start_time else 0,
            })

    @flask_app.route("/api/alerts")
    def api_alerts():
        sev = flask_req.args.get("severity")
        result = list(alerts)
        if sev:
            result = [a for a in result if a["severity"] == sev.upper()]
        return jsonify(result[-100:])


def run_dashboard():
    """Run Flask in a background daemon thread."""
    if FLASK_OK:
        flask_app.run(host="0.0.0.0", port=5050, debug=False, use_reloader=False)


# ══════════════════ BANNER / UTILS ═════════════════════════════

def banner():
    art = """
 ███╗   ██╗██╗██████╗ ███████╗
 ████╗  ██║██║██╔══██╗██╔════╝
 ██╔██╗ ██║██║██║  ██║███████╗
 ██║╚██╗██║██║██║  ██║╚════██║
 ██║ ╚████║██║██████╔╝███████║
 ╚═╝  ╚═══╝╚═╝╚═════╝ ╚══════╝"""
    print(Fore.CYAN + art)
    print(Fore.YELLOW + f"\n  {'─'*72}")
    print(Fore.WHITE  + "  CodeAlpha Internship | Cyber Security | Task 4 — NIDS")
    print(Fore.WHITE  + f"  Author: {AUTHOR}  |  ID: {STUDENT_ID}  |  v{VERSION}")
    print(Fore.YELLOW + f"  {'─'*72}\n")


def print_config(args):
    rules = [
        "R-01 Port Scan Detection",    "R-02 SYN Flood",
        "R-03 Null/FIN/Xmas Scan",     "R-04 ICMP Flood",
        "R-05 ARP Spoofing/MITM",      "R-06 DNS Query Flood",
        "R-07 SSH Brute Force",        "R-08 FTP Brute Force",
        "R-09 Large Payload Anomaly",  "R-10 Malicious User-Agent",
    ]
    print(Fore.GREEN  + f"  Interface       : {args.iface or 'default (all)'}")
    print(Fore.GREEN  + f"  Packet filter   : {args.filter}")
    print(Fore.GREEN  + f"  Dashboard       : {'http://localhost:5050' if not args.no_dashboard else 'disabled'}")
    print(Fore.GREEN  + f"  Alert log       : nids_alerts.log")
    print(Fore.YELLOW + f"\n  Active Rules ({len(rules)}):")
    for r in rules:
        print(Fore.WHITE + f"    ✔ {r}")
    print()
    print(Fore.MAGENTA + "  Severity colours:")
    for sev, color in SEV_COLOR.items():
        print(f"  {color}  [{sev}]{Style.RESET_ALL}")
    print(Fore.YELLOW + f"\n  {'─'*72}")
    print(Fore.MAGENTA+ "  [Press Ctrl+C to stop]\n")


def on_sigint(sig, frame):
    elapsed = int(time.time() - start_time) if start_time else 0
    print(Fore.RED + "\n\n[!] NIDS stopped by user.")
    print(Fore.CYAN + f"\n  Session summary:")
    print(f"  Duration       : {elapsed}s")
    print(f"  Total packets  : {total_packets[0]}")
    print(f"  Total alerts   : {len(alerts)}")
    print(f"  Blocked IPs    : {len(blocked_ips)}")
    print(f"  Alert log      : nids_alerts.log")
    if blocked_ips:
        print(f"\n  Blocked IPs:")
        for ip in blocked_ips:
            print(f"    🚫 {ip}")
    sys.exit(0)


# ══════════════════ MAIN ═══════════════════════════════════════

def parse_args():
    p = argparse.ArgumentParser(description="CodeAlpha NIDS — Task 4")
    p.add_argument("-i", "--iface",          default=None, help="Network interface")
    p.add_argument("-f", "--filter",         default="ip or arp", help="BPF filter")
    p.add_argument("--no-dashboard",         action="store_true", help="Disable web dashboard")
    p.add_argument("--list-interfaces",      action="store_true", help="List interfaces and exit")
    p.add_argument("--timeout",              type=int, default=0, help="Run for N seconds (0=forever)")
    return p.parse_args()


def main():
    global start_time, args_global

    args = parse_args()
    args_global = args

    banner()

    if args.list_interfaces:
        ifaces = get_if_list()
        print(Fore.CYAN + "Available interfaces:")
        for i in ifaces:
            print(f"  • {i}")
        sys.exit(0)

    if os.name != "nt" and os.geteuid() != 0:
        print(Fore.RED + "[!] Error: Run as root → sudo python nids.py")
        sys.exit(1)

    signal.signal(signal.SIGINT, on_sigint)
    start_time = time.time()

    # ── Launch dashboard in background thread ─────────────────
    if not args.no_dashboard and FLASK_OK:
        t = threading.Thread(target=run_dashboard, daemon=True)
        t.start()
        print(Fore.GREEN + "  [*] Dashboard started → http://localhost:5050\n")

    print_config(args)
    fire_alert("NIDS_STARTED", "INFO", "localhost",
               description=f"NIDS engine started. Monitoring: {args.iface or 'all interfaces'}")

    # ── Start packet capture ──────────────────────────────────
    sniff(
        iface   = args.iface  or None,
        filter  = args.filter,
        prn     = process_packet,
        store   = False,
        timeout = args.timeout or None
    )

    # Normal exit (timeout reached)
    on_sigint(None, None)


if __name__ == "__main__":
    main()
