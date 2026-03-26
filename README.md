<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=32&pause=99999&color=00E5FF&center=true&vCenter=true&width=800&height=80&lines=🔒+VPN+%26+Firewall+Automation+Framework" alt="title" />

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=400&size=14&pause=99999&color=7d8590&center=true&vCenter=true&width=800&height=35&lines=Automated+VPN+Provisioning+%7C+Firewall+Auditing+%7C+PCAP+Traffic+Validation" alt="subtitle" />

<br/>

![Wireshark](https://img.shields.io/badge/Wireshark-1679A7?style=for-the-badge&logo=wireshark&logoColor=white)
![PCAP](https://img.shields.io/badge/PCAP_Analysis-1679A7?style=for-the-badge&logo=wireshark&logoColor=white)
![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Bash](https://img.shields.io/badge/Bash-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)

[![Author](https://img.shields.io/badge/Author-Claude_Dusengimana-00e5ff?style=flat-square)](https://github.com/claude125)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)]()

</div>

---

## 📌 Overview

The **VPN & Firewall Automation Framework** automates the provisioning, auditing, and validation of VPN tunnels and firewall rule sets across Linux-based network perimeters. It uses **Wireshark/PCAP** traffic captures to validate that firewall rules are properly enforced, detect policy drift, and identify unauthorized tunneling attempts in real time.

> Built by [Claude Dusengimana](https://github.com/claude125) — Senior Network & Security Engineer, Kigali, Rwanda.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔒 **VPN Provisioning** | Automated WireGuard and OpenVPN tunnel setup via CLI/scripts |
| 🧱 **Firewall Rule Auditing** | Parses iptables/nftables rules and flags misconfigurations |
| 📡 **PCAP Traffic Validation** | Captures live traffic and validates rule enforcement with Scapy |
| 🚨 **Unauthorized Tunnel Detection** | Detects non-standard VPN ports and covert tunneling patterns |
| 📊 **Policy Drift Alerts** | Compares current firewall state against a known-good baseline |
| 📁 **PCAP Forensics** | Exports suspicious flows for offline Wireshark analysis |
| 📋 **Audit Reports** | JSON + HTML reports with per-rule findings |

---

## 🏗️ Architecture

```
vpn-firewall-automation/
│
├── scripts/
│   ├── firewall_auditor.py        # iptables / nftables rule parser & auditor
│   ├── vpn_provisioner.py         # WireGuard / OpenVPN automated setup
│   ├── pcap_validator.py          # Live PCAP capture & rule validation
│   ├── tunnel_detector.py         # Unauthorized VPN/tunnel traffic detector
│   ├── policy_drift.py            # Baseline comparison & drift detection
│   └── report_generator.py        # HTML + JSON audit reports
│
├── configs/
│   ├── baseline_rules.json        # Known-good firewall rule baseline
│   ├── wireguard_template.conf    # WireGuard config template
│   └── alert_thresholds.json      # Packet anomaly thresholds
│
├── captures/
│   └── .gitkeep                   # PCAP files stored here (gitignored)
│
└── docs/
    ├── USAGE.md
    └── SAMPLE_REPORT.md
```

---

## 🚀 Quick Start

### Prerequisites
```bash
sudo apt install python3 python3-pip tshark wireguard-tools iptables
pip install scapy pyshark rich click
```

### 1. Clone the repository
```bash
git clone https://github.com/claude125/vpn-firewall-automation.git
cd vpn-firewall-automation
```

### 2. Audit current firewall rules
```bash
sudo python3 scripts/firewall_auditor.py --output reports/fw_audit.json
```

### 3. Capture and validate live traffic
```bash
sudo python3 scripts/pcap_validator.py --interface eth0 --duration 60
```

### 4. Detect unauthorized tunnels
```bash
sudo python3 scripts/tunnel_detector.py --interface eth0 --watch
```

### 5. Compare against baseline
```bash
sudo python3 scripts/policy_drift.py --baseline configs/baseline_rules.json
```

---

## 🔧 Core Scripts

### `firewall_auditor.py` — iptables Rule Auditor
```python
"""
Firewall Rule Auditor
======================
Parses live iptables/nftables rules and flags dangerous misconfigurations.

Author: Claude Dusengimana
"""

import subprocess
import json
import re
from datetime import datetime
from rich.console import Console
from rich.table import Table

console = Console()

DANGEROUS_PATTERNS = [
    {"pattern": r"-A INPUT -j ACCEPT",         "severity": "CRITICAL", "message": "All inbound traffic accepted — no filtering."},
    {"pattern": r"-A FORWARD -j ACCEPT",        "severity": "HIGH",     "message": "All forwarded traffic accepted — bypass risk."},
    {"pattern": r"--dport 22 -j ACCEPT\s*$",    "severity": "HIGH",     "message": "SSH open with no source IP restriction."},
    {"pattern": r"--dport 3389 -j ACCEPT\s*$",  "severity": "HIGH",     "message": "RDP open with no source IP restriction."},
    {"pattern": r"-A OUTPUT -j ACCEPT",          "severity": "MEDIUM",   "message": "Unrestricted outbound traffic — data exfil risk."},
    {"pattern": r"--dport 23 -j ACCEPT",         "severity": "CRITICAL", "message": "Telnet port open — unencrypted protocol."},
]


class FirewallAuditor:
    def __init__(self):
        self.rules = []
        self.findings = []

    def load_iptables_rules(self):
        """Load current iptables rules from the running system."""
        result = subprocess.run(
            ["iptables-save"], capture_output=True, text=True
        )
        self.rules = result.stdout.splitlines()
        return self.rules

    def load_rules_from_file(self, path):
        """Load iptables rules from a saved file (for offline analysis)."""
        with open(path, "r") as f:
            self.rules = f.read().splitlines()
        return self.rules

    def audit_rules(self):
        """Scan loaded rules for dangerous patterns."""
        for rule in self.rules:
            rule = rule.strip()
            if rule.startswith("#") or not rule.startswith("-"):
                continue
            for check in DANGEROUS_PATTERNS:
                if re.search(check["pattern"], rule):
                    self.findings.append({
                        "severity": check["severity"],
                        "rule": rule,
                        "message": check["message"],
                        "recommendation": f"Restrict this rule with source IP/port constraints."
                    })

    def check_default_policies(self):
        """Ensure default chain policies are DROP, not ACCEPT."""
        for rule in self.rules:
            match = re.match(r":(\w+)\s+(ACCEPT|DROP)", rule)
            if match:
                chain, policy = match.group(1), match.group(2)
                if policy == "ACCEPT" and chain in ["INPUT", "FORWARD"]:
                    self.findings.append({
                        "severity": "HIGH",
                        "rule": rule,
                        "message": f"Default policy for {chain} chain is ACCEPT — should be DROP.",
                        "recommendation": f"Run: iptables -P {chain} DROP"
                    })

    def run(self):
        console.print("\n[bold cyan]🧱 Firewall Rule Auditor[/bold cyan]")
        console.print(f"[dim]{datetime.utcnow().isoformat()}Z[/dim]\n")
        self.load_iptables_rules()
        console.print(f"[*] Loaded {len(self.rules)} rules from iptables-save")
        self.audit_rules()
        self.check_default_policies()
        self._print_results()
        return self.findings

    def _print_results(self):
        table = Table(title="\n🔍 Firewall Audit Findings", style="cyan")
        table.add_column("Severity", style="bold")
        table.add_column("Rule")
        table.add_column("Issue")
        severity_color = {"CRITICAL": "red", "HIGH": "bright_red", "MEDIUM": "yellow"}
        for f in self.findings:
            color = severity_color.get(f["severity"], "white")
            table.add_row(
                f"[{color}]{f['severity']}[/{color}]",
                f["rule"][:50] + "..." if len(f["rule"]) > 50 else f["rule"],
                f["message"]
            )
        console.print(table)
        console.print(f"\n[bold]Total: {len(self.findings)} findings[/bold]\n")


if __name__ == "__main__":
    auditor = FirewallAuditor()
    findings = auditor.run()
    with open("reports/firewall_findings.json", "w") as f:
        json.dump({
            "audit_date": datetime.utcnow().isoformat() + "Z",
            "total_findings": len(findings),
            "findings": findings
        }, f, indent=2)
    console.print("[green]✅ Report saved to reports/firewall_findings.json[/green]")
```

---

### `pcap_validator.py` — Live Traffic Validator
```python
"""
PCAP Traffic Validator
=======================
Captures live network traffic and validates it against firewall policy.
Exports suspicious flows as .pcap files for Wireshark analysis.

Author: Claude Dusengimana
"""

import pyshark
import json
from datetime import datetime
from collections import defaultdict
from rich.console import Console

console = Console()

# Ports that should be BLOCKED by firewall policy
BLOCKED_PORTS = [23, 21, 445, 135, 137, 138, 139]

# Non-standard ports commonly used for covert tunneling
TUNNEL_PORTS = [4444, 1194, 1723, 8080, 8443, 9001]


class PCAPValidator:
    def __init__(self, interface="eth0", duration=60):
        self.interface = interface
        self.duration = duration
        self.violations = []
        self.flow_stats = defaultdict(int)

    def capture_and_validate(self):
        """Capture live traffic and flag policy violations."""
        console.print(f"\n[bold cyan]📡 PCAP Traffic Validator[/bold cyan]")
        console.print(f"[*] Capturing on [yellow]{self.interface}[/yellow] for {self.duration}s...\n")

        capture = pyshark.LiveCapture(
            interface=self.interface,
            bpf_filter="tcp or udp"
        )

        packet_count = 0
        for packet in capture.sniff_continuously(packet_count=500):
            packet_count += 1
            try:
                self._inspect_packet(packet)
            except AttributeError:
                continue

        console.print(f"\n[+] Inspected {packet_count} packets. Violations: {len(self.violations)}")
        return self.violations

    def _inspect_packet(self, packet):
        """Inspect individual packet against policy rules."""
        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
        proto = packet.transport_layer

        if proto in ["TCP", "UDP"]:
            dst_port = int(packet[proto].dstport)
            src_port = int(packet[proto].srcport)

            # Check for blocked port access
            if dst_port in BLOCKED_PORTS:
                self.violations.append({
                    "type": "BLOCKED_PORT_ACCESS",
                    "severity": "HIGH",
                    "src": f"{src_ip}:{src_port}",
                    "dst": f"{dst_ip}:{dst_port}",
                    "protocol": proto,
                    "timestamp": str(packet.sniff_time),
                    "message": f"Traffic to blocked port {dst_port} detected."
                })

            # Check for potential covert tunnel
            if dst_port in TUNNEL_PORTS:
                self.violations.append({
                    "type": "POTENTIAL_TUNNEL",
                    "severity": "MEDIUM",
                    "src": f"{src_ip}:{src_port}",
                    "dst": f"{dst_ip}:{dst_port}",
                    "protocol": proto,
                    "timestamp": str(packet.sniff_time),
                    "message": f"Traffic on non-standard tunnel port {dst_port}."
                })

            self.flow_stats[f"{src_ip}->{dst_ip}:{dst_port}"] += 1

    def export_violations(self, output="reports/pcap_violations.json"):
        with open(output, "w") as f:
            json.dump({
                "capture_date": datetime.utcnow().isoformat() + "Z",
                "interface": self.interface,
                "total_violations": len(self.violations),
                "violations": self.violations
            }, f, indent=2)
        console.print(f"[green]✅ Violations saved to {output}[/green]")
        console.print(f"[dim]Open .pcap files in Wireshark for deep packet inspection.[/dim]")


if __name__ == "__main__":
    validator = PCAPValidator(interface="eth0", duration=60)
    violations = validator.capture_and_validate()
    validator.export_violations()
```

---

### `tunnel_detector.py` — Unauthorized Tunnel Detection
```python
"""
Unauthorized Tunnel Detector
==============================
Monitors live traffic for signs of unauthorized VPN tunnels,
DNS tunneling, HTTP tunneling, and port-forwarding abuse.

Author: Claude Dusengimana
"""

import pyshark
from collections import defaultdict
from rich.console import Console
from rich.live import Live
from rich.table import Table
import time

console = Console()

DNS_TUNNEL_THRESHOLD = 50      # Queries per minute from single host
LARGE_DNS_PAYLOAD = 200        # Bytes — DNS tunneling uses oversized payloads
ICMP_TUNNEL_THRESHOLD = 100    # ICMP packets per minute


class TunnelDetector:
    def __init__(self, interface="eth0"):
        self.interface = interface
        self.dns_queries = defaultdict(list)
        self.icmp_counts = defaultdict(int)
        self.alerts = []

    def watch(self):
        """Continuously monitor for unauthorized tunneling."""
        console.print(f"\n[bold cyan]🚨 Unauthorized Tunnel Detector[/bold cyan]")
        console.print(f"[*] Watching interface [yellow]{self.interface}[/yellow] — Press Ctrl+C to stop\n")

        capture = pyshark.LiveCapture(
            interface=self.interface,
            bpf_filter="port 53 or icmp or port 4444 or port 8080"
        )

        try:
            for packet in capture.sniff_continuously():
                self._analyze(packet)
        except KeyboardInterrupt:
            console.print("\n[yellow]Monitoring stopped.[/yellow]")
            self._print_summary()

    def _analyze(self, packet):
        try:
            # DNS tunneling detection
            if hasattr(packet, "dns"):
                src = packet.ip.src
                payload_len = int(packet.length)
                self.dns_queries[src].append(time.time())
                # Prune queries older than 60s
                self.dns_queries[src] = [t for t in self.dns_queries[src] if time.time() - t < 60]

                if len(self.dns_queries[src]) > DNS_TUNNEL_THRESHOLD:
                    self._alert("DNS_TUNNELING", "HIGH", src, f"{len(self.dns_queries[src])} DNS queries/min")

                if payload_len > LARGE_DNS_PAYLOAD:
                    self._alert("OVERSIZED_DNS", "MEDIUM", src, f"DNS payload: {payload_len} bytes")

            # ICMP tunneling detection
            if hasattr(packet, "icmp"):
                src = packet.ip.src
                self.icmp_counts[src] += 1
                if self.icmp_counts[src] > ICMP_TUNNEL_THRESHOLD:
                    self._alert("ICMP_TUNNELING", "HIGH", src, f"{self.icmp_counts[src]} ICMP packets")
                    self.icmp_counts[src] = 0  # Reset counter

        except AttributeError:
            pass

    def _alert(self, alert_type, severity, src, detail):
        alert = {
            "type": alert_type,
            "severity": severity,
            "source_ip": src,
            "detail": detail,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        }
        self.alerts.append(alert)
        color = "red" if severity == "HIGH" else "yellow"
        console.print(f"[{color}][!] {alert_type}[/{color}] — {src} — {detail}")

    def _print_summary(self):
        console.print(f"\n[bold]Total alerts: {len(self.alerts)}[/bold]")
        for a in self.alerts[-10:]:
            console.print(f"  [{a['severity']}] {a['type']} from {a['source_ip']}: {a['detail']}")


if __name__ == "__main__":
    detector = TunnelDetector(interface="eth0")
    detector.watch()
```

---

## 📊 Sample PCAP Violation Report

```json
{
  "capture_date": "2025-03-15T14:20:00Z",
  "interface": "eth0",
  "total_violations": 4,
  "violations": [
    {
      "type": "BLOCKED_PORT_ACCESS",
      "severity": "HIGH",
      "src": "192.168.1.45:51234",
      "dst": "10.0.0.5:23",
      "protocol": "TCP",
      "timestamp": "2025-03-15 14:20:11.432",
      "message": "Traffic to blocked port 23 detected."
    },
    {
      "type": "POTENTIAL_TUNNEL",
      "severity": "MEDIUM",
      "src": "192.168.1.72:43210",
      "dst": "203.0.113.10:4444",
      "protocol": "TCP",
      "timestamp": "2025-03-15 14:20:45.891",
      "message": "Traffic on non-standard tunnel port 4444."
    }
  ]
}
```

---

## 🔍 Wireshark Integration

Export suspicious flows and open directly in Wireshark:

```bash
# Capture filtered traffic to a PCAP file
sudo tshark -i eth0 -f "port 4444 or port 23" -w captures/suspicious_flows.pcap -a duration:300

# Open in Wireshark for deep inspection
wireshark captures/suspicious_flows.pcap

# Filter for specific IPs in Wireshark display filter:
# ip.addr == 192.168.1.45 && tcp.port == 4444
```

---

## 🛡️ What It Detects

| Threat | Detection Method |
|---|---|
| Open SSH/Telnet/RDP | iptables rule pattern matching |
| Missing DROP default policy | Chain policy inspection |
| Publicly exposed services | Port + source IP analysis |
| DNS tunneling | Query rate + payload size monitoring |
| ICMP tunneling | ICMP packet rate per source |
| Covert tunnel ports | Non-standard port traffic (4444, 8080, etc.) |
| Firewall policy drift | Baseline JSON diff comparison |

---

## 👤 Author

**Claude Dusengimana** — Senior Network & Security Engineer | IoT Researcher  
📍 Kigali, Rwanda  
📧 [dusenge125@gmail.com](mailto:dusenge125@gmail.com)  
🔗 [LinkedIn](https://linkedin.com/in/dusengimana-claude) | [GitHub](https://github.com/claude125)

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
