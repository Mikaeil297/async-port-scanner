# async-port-scanner
# Advanced Asynchronous Network Port Scanner & Service Fingerprinter

[![Python Version](https://shields.io)](https://python.org)
[![License: MIT](https://shields.io)](https://opensource.org)

An enterprise-grade, high-performance, asynchronous TCP port-scanning and service reconnaissance utility engineered in pure Python. Utilizing the structural advantages of low-level `asyncio` coroutines, this repository offers lightning-fast port probing, automated service mapping, and deep banner grabbing capabilities while maintaining absolute freedom from third-party runtime package dependencies.

## Key Architecture Frameworks
- **High-Concurrency Non-Blocking I/O:** Powered entirely via `asyncio.Semaphore` parameters, managing simultaneous connection pooling smoothly without flooding client network sockets.
- **Service Verification (IANA Standards):** Evaluates connection streams against standard well-known service records, performing automatic protocol classification.
- **Smart Banner Grabbing:** Integrates multi-tiered protocol probing to securely retrieve live software/version details from open vectors.
- **Comprehensive Output Parsing:** Offers immediate runtime visual feedback alongside options for structured `JSON` automation report logging.

## Installation & Deployment

No complex configuration or setup installations are required. Clone the repository and run instantly using any Python standard implementation higher than version 3.8:

```bash
git clone https://github.com
cd async-port-scanner
```

## Production Examples & Command Implementations

### 1. Broad Diagnostic Audit against a Target Network
Efficiently evaluates standard privileged spaces (system services) within local or wide networks:
```bash
python port_scanner.py 192.168.1.1 --ports 1-1024 --concurrency 250
```

### 2. Specific Protocol Discovery & Service Fingerprinting
```bash
python port_scanner.py 8.8.8.8 --ports 21,22,23,53,80,443,3306 --timeout 1.0
```

### 3. Comprehensive Domain Discovery with Automated JSON Reporting
Resolves targeted domains natively, maps parameters, and compiles JSON arrays for automated parser ingestion:
```bash
python port_scanner.py scanme.nmap.org --ports 20-500 -o network_report.json
```

---

## Legal & Absolute Non-Liability Disclaimer

**CRITICAL CRITERIA: PLEASE ASSIMILATE THE PROVISIONS SPECIFIED BELOW PRIOR TO DEPLOYING THE CODEBASE.**

This security diagnostic engine is researched, designed, and constructed strictly for **academic exploration, educational purposes, and authorized corporate infrastructure penetration testing**.

1. **NO WARRANTY & NO LIABILITY:** This program is distributed "as-is" without warranty of any form, implied or explicit. Under no circumstances shall the developer (**Mikaeil297**) or any associated contributors be held accountable or legally liable for any form of direct, consequential, collateral, punitive, or incidental damages, losses, network disruptions, or criminal investigations resulting from execution, modification, or distribution of this code.
2. **USER AUDITING MANDATE:** The operator of this software bears sole and absolute legal liability for ensuring compliance with all regional, state, national, and international cybersecurity policies and laws (e.g., Computer Fraud and Abuse Act).
3. **AUTHORIZATION EXCLUSIVITY:** Executing unauthorized network probing or diagnostic scans against hosts without explicit, signed, and verifiable written consent from the network/system owner is strictly illegal. 

**By cloning, retaining, executing, or sharing this asset, you bind yourself to these terms unconditionally.**
