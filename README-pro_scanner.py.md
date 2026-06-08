# 🚀 Pro Async Port Scanner

An enterprise-grade, highly optimized, and robust asynchronous port scanner built from scratch using Python's native `asyncio` framework. This tool resolves the common flaws of basic scanners, such as aggressive rate-limiting, false negatives, and poor protocol banner extraction.

---

### 🔥 Key Features & Capabilities

* **⚡ Blazing Fast Performance:** Leverages Python async coroutines to scan thousands of ports concurrently within seconds, maximizing network throughput with minimal CPU overhead.
* **🛡️ Smart Anti-Block Mechanism (Rate Limiting):** Implements a millisecond-level delay system (`delay_ms`) between requests to slide under firewall detection limits (e.g., Google's IDS/IPS).
* **🔍 Real Service Fingerprinting (Advanced Banner Grabbing):** Unlike primitive scanners, it initiates valid handshakes (like sending HTTP HEAD requests for web ports) to safely bypass firewall dropping rules and extract real server names (e.g., `gws`, `nginx`, `Apache`).
* **🛑 Traffic & Packet Control:** Uses `BoundedSemaphore` to tightly throttle concurrent workers, eliminating false negatives caused by buffer overflows on local routers or target nodes.
* **📋 Structured JSON Logging:** Automatically generates clean, machine-readable `pro_report.json` files for post-scan analytics or integration with other security tools.

---

### 🛠️ Installation & Execution in Termux / Linux

Ensure Python is installed on your system before proceeding:
```bash
pkg install python -y
```

#### Execution Syntax:
```bash
python pro_scanner.py <target> [ports] [concurrency] [delay_ms]
```

#### 💡 Practical Examples:

1. **Stealth/Safe Scan on Google** (Minimal port target, low concurrency, and 50ms delay to prevent IP temporary bans):
```bash
python pro_scanner.py google.com 80,443 10 50
```

2. **Fast Range Scan on Authorized Test Servers** (Scanning ports 1-100 on Nmap's official testing domain with a tighter delay):
```bash
python pro_scanner.py scanme.nmap.org 1-100 50 10
```

---

### 📊 Output Schema (`pro_report.json`)
The script exports highly organized logs upon completion:
```json
{
    "target": "google.com",
    "ip": "172.253.62.139",
    "scan_time": "2026-06-08T18:05:12",
    "open_ports": [
        {
            "port": 443,
            "status": "open",
            "service": "HTTPS",
            "banner": "gws"
        }
    ]
}
```

---

### ⚠️ Disclaimer
This framework is developed strictly for educational purposes, academic research, and authorized security diagnostics. Unauthorized scanning of public infrastructure is strictly prohibited. The user assumes all legal liabilities.
