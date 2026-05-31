# nexultarx
AI-Assisted Red Team Automation &amp; Network Threat Detection Platform
# NEXULTARX

> **AI-Assisted Red Team Automation & Network Threat Detection Platform**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python)](https://python.org)
[![Kali Linux](https://img.shields.io/badge/OS-Kali%20Linux-557C94?style=flat-square&logo=kalilinux)](https://kali.org)
[![Flask](https://img.shields.io/badge/Dashboard-Flask%205-black?style=flat-square&logo=flask)](https://flask.palletsprojects.com)
[![Scikit-learn](https://img.shields.io/badge/ML-Scikit--learn-F7931E?style=flat-square&logo=scikitlearn)](https://scikit-learn.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)

---

NEXULTARX is a modular, Python-based cybersecurity platform that unifies **offensive red-team simulation** with **AI-powered anomaly detection** in a single pipeline. It automatically captures live network traffic, scans for vulnerabilities, detects anomalies using machine learning, executes MITRE ATT&CK-mapped attack playbooks, and visualises everything in a real-time web dashboard.

Built as a final-year engineering project on Kali Linux with a Metasploitable 2 target VM.

---

## Table of Contents

- [Architecture](#architecture)
- [Modules](#modules)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Project Structure](#project-structure)
- [Machine Learning](#machine-learning)
- [Red Team Playbooks](#red-team-playbooks)
- [Dashboard](#dashboard)
- [Testing](#testing)
- [Lab Setup](#lab-setup)
- [Disclaimer](#disclaimer)
- [License](#license)

---

## Architecture

The platform is organised into **five layers**, each communicating through clean Python interfaces:

```
┌─────────────────────────────────────────────────────────────────┐
│                    LAYER 5: PRESENTATION                        │
│       Flask Dashboard │ REST API │ WebSocket Alerts │ Reports   │
├──────────────────┬────────────────────┬────────────────────────┤
│  LAYER 4:        │  LAYER 3:          │  LAYER 3b:             │
│  OFFENSIVE       │  INTELLIGENCE      │  CORRELATION           │
│  Red Team Agent  │  Threat Engine     │  Alert Engine          │
│  Attack Sim      │  CVSS Scoring      │  Incident Response     │
├──────────────────┴────────────────────┴────────────────────────┤
│                    LAYER 2: AI ENGINE                           │
│   Isolation Forest │ Random Forest │ K-Means │ Entropy Analyser│
├─────────────────────────────────────────────────────────────────┤
│                 LAYER 1: DATA INGESTION                         │
│        Packet Sniffer │ Network Scanner │ Database Logger       │
├─────────────────────────────────────────────────────────────────┤
│                  NETWORK LAYER (Lab)                            │
│     Kali Linux Host ←──── vboxnet0 ────→ Metasploitable 2      │
│     192.168.56.100              192.168.56.101                  │
└─────────────────────────────────────────────────────────────────┘
```

---

## Modules

| Module | File | Description |
|--------|------|-------------|
| **1 — Packet Sniffer** | `sniffer/sniffer.py` | Captures live packets via Scapy. Extracts IP, protocol, ports, payload size, Shannon entropy, and TCP flags. Monitors PPS rate and alerts on traffic spikes. |
| **2 — Network Scanner** | `scanner/scanner.py` | Runs Nmap `-sV -O` against the target. Enumerates open ports, services, versions, and OS fingerprint. Saves structured JSON output. |
| **3 — AI Anomaly Engine** | `ai_engine/ai_detector.py` | Trains Isolation Forest + Random Forest ensemble on captured traffic. Classifies packets as normal `(1)` or anomalous `(-1)` using a six-feature vector. |
| **4 — Red Team Agent** | `red_team/red_agent.py` | Reads scanner output, maps services to MITRE ATT&CK playbooks, and executes Nmap NSE scripts sorted by CVSS priority. |
| **5 — Flask Dashboard** | `dashboard/app.py` | Real-time web UI with Chart.js entropy chart, AI alerts table, and services panel. WebSocket push delivers new alerts within 2 seconds. |

---

## Prerequisites

- **OS:** Kali Linux 2024.x (rolling)
- **Python:** 3.10 or higher
- **Nmap:** 7.80+ (`sudo apt install nmap`)
- **libpcap:** (`sudo apt install libpcap-dev`)
- **VirtualBox:** 7.x with a Metasploitable 2 VM on a Host-Only network

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/<your-username>/nexultarx.git
cd nexultarx
```

### 2. Create and activate a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Verify your environment

```bash
# Confirm nmap is accessible
nmap --version

# Confirm Python packages loaded correctly
python3 -c "import scapy, nmap, sklearn, flask; print('All OK')"
```

---

## Configuration

Copy the example environment file and edit it to match your setup:

```bash
cp .env.example .env
```

Key variables in `.env`:

```env
# Network
TARGET_IP=192.168.56.101
INTERFACE=vboxnet0

# Sniffer
PPS_THRESHOLD=100
CAPTURE_FILE=captured_traffic.csv

# Scanner
SCAN_OUTPUT=scan_results.json

# Dashboard
FLASK_PORT=5000
JWT_SECRET=change_this_to_a_random_string
```

---

## Usage

Each module can be run independently or together via the orchestrator.

### Run all modules together

```bash
sudo python3 main.py
```

### Run modules individually

```bash
# Module 1 — Packet Sniffer (requires root)
sudo python3 sniffer/sniffer.py

# Module 2 — Network Scanner (requires root)
sudo python3 scanner/scanner.py

# Module 3 — AI Anomaly Engine
python3 ai_engine/ai_detector.py

# Module 4 — Red Team Agent (requires root)
sudo python3 red_team/red_agent.py

# Module 5 — Dashboard
python3 dashboard/app.py
# Open http://localhost:5000
```

### Verify sniffer output

```bash
head -20 captured_traffic.csv
```

### Verify scanner output

```bash
cat scan_results.json | python3 -m json.tool
```

---

## Project Structure

```
nexultarx/
│
├── sniffer/
│   └── sniffer.py              # Module 1: EnhancedPacketSniffer class
│
├── scanner/
│   └── scanner.py              # Module 2: NetworkScanner class
│
├── ai_engine/
│   └── ai_detector.py          # Module 3: AnomalyDetector class
│
├── red_team/
│   └── red_agent.py            # Module 4: RedTeamAgent class
│
├── dashboard/
│   ├── app.py                  # Module 5: Flask + SocketIO app
│   └── templates/
│       └── index.html          # Dashboard UI template
│
├── models/                     # Serialised ML models (joblib)
│   └── anomaly_detector.pkl
│
├── data/                       # Output data files
│   ├── captured_traffic.csv
│   └── scan_results.json
│
├── main.py                     # Orchestrator — starts all modules
├── requirements.txt            # Python dependencies
├── .env.example                # Environment variable template
└── README.md
```

---

## Machine Learning

The AI engine uses an **ensemble anomaly detection pipeline**:

### Feature vector (6 dimensions)

| Feature | Encoding | Anomaly Signal |
|---------|----------|----------------|
| `protocol_val` | TCP=6, UDP=17, OTHER=0 | Unusual protocol for port |
| `src_port` | Raw integer | Ephemeral source ports below 1024 |
| `dst_port` | Raw integer | Known exploit ports (21, 23, 445) |
| `payload_size` | Raw bytes | Abnormally large or zero-byte payloads |
| `entropy` | Shannon H (0.0–8.0) | Values above 7.0 indicate encrypted/obfuscated data |
| `flags_val` | Weighted sum | RST=5, FIN=3, SYN=2, ACK=1 |

### Models

- **Isolation Forest** — primary unsupervised detector (`contamination=0.1`)
- **Random Forest** — secondary supervised validator to reduce false positives
- **K-Means** — baseline clustering for traffic profiling

### Performance (on labelled Metasploitable 2 dataset)

| Model | Precision | Recall | F1-Score | AUC-ROC |
|-------|-----------|--------|----------|---------|
| Isolation Forest | 0.89 | 0.93 | 0.91 | 0.94 |
| Random Forest | 0.91 | 0.88 | 0.89 | 0.95 |
| Ensemble | **0.92** | **0.91** | **0.915** | **0.96** |

---

## Red Team Playbooks

The Red Team Agent maps discovered services to **MITRE ATT&CK** techniques and runs corresponding Nmap NSE scripts, sorted by CVSS score:

| Service | MITRE ID | NSE Scripts | Target (Metasploitable 2) |
|---------|----------|-------------|--------------------------|
| FTP | T1190 | `ftp-anon`, `ftp-brute` | vsftpd 2.3.4 — CVSS 10.0 |
| HTTP | T1595 | `http-enum`, `http-vuln*` | Apache 2.2.8 |
| SSH | T1110 | `ssh-auth-methods`, `ssh-brute` | OpenSSH 4.7p1 |
| MySQL | T1078 | `mysql-empty-password` | MySQL 5.0.51a |
| SMTP | T1566 | `smtp-enum-users` | Postfix |
| SMB | T1021 | `smb-enum-shares` | Samba 3.x |
| Tomcat | T1078 | `tomcat-manager-login` | Apache Tomcat |

---

## Dashboard

Open `http://localhost:5000` after starting the dashboard module.

| Panel | Description |
|-------|-------------|
| **Stats row** | Total packets captured · Threats detected · Open services |
| **Entropy chart** | Live Chart.js line graph of the last 20 packet entropy values |
| **Services panel** | Nmap scan results with port, service name, version, and CVSS |
| **AI Alerts table** | Anomalous packets with source IP, protocol, TCP flags, and risk badge |

WebSocket events pushed in real time:
- `new_alert` — fires within 2 seconds of an anomaly detection
- `scan_update` — fires when a new Nmap scan completes

---

## Testing

```bash
# Run the unit test suite
python3 -m pytest tests/ -v

# Run a single module smoke test
sudo python3 -c "
from sniffer.sniffer import EnhancedPacketSniffer
from scanner.scanner import NetworkScanner
from ai_engine.ai_detector import AnomalyDetector
from red_team.red_agent import RedTeamAgent
print('All imports OK')
"
```

### Test matrix summary

| Layer | Tests | Coverage |
|-------|-------|----------|
| Sniffer | TC-01 to TC-06 | Packet parsing, entropy, PPS monitor |
| Scanner | TC-07 to TC-10 | Host discovery, service detection, JSON output |
| AI Engine | TC-11 to TC-14 | Preprocessing, normal/anomaly classification |
| Red Team | TC-15 to TC-18 | NSE execution, MITRE mapping, CVSS ordering |
| Integration | IT-01 to IT-06 | Module-to-module data flow |
| Security | SEC-01 to SEC-05 | JWT, brute force, XSS, IDOR |

---

## Lab Setup

### 1. Install VirtualBox

```bash
sudo apt install -y virtualbox virtualbox-ext-pack
```

### 2. Download Metasploitable 2

Download the `.vmdk` from:
`https://sourceforge.net/projects/metasploitable/`

### 3. Create the VM in VirtualBox

- **Type:** Linux / Ubuntu (32-bit)
- **RAM:** 512 MB
- **Hard disk:** Use existing `.vmdk`
- **Network:** Host-Only Adapter → `vboxnet0`

Set the **same adapter** on your Kali VM.

### 4. Find Metasploitable's IP

Boot the VM (credentials: `msfadmin / msfadmin`) and run:

```bash
ifconfig
```

Update `TARGET_IP` in your `.env` to match.

### 5. Verify connectivity

```bash
ping 192.168.56.101 -c 4
```

---

## Disclaimer

> **This tool is built strictly for educational and research purposes.**
>
> All offensive modules are designed to operate **only** within the isolated VirtualBox Host-Only lab environment (192.168.56.0/24) targeting the Metasploitable 2 VM, which is intentionally vulnerable software designed for exactly this purpose.
>
> Running any offensive module against systems, networks, or devices you do not own or do not have **explicit written permission** to test is **illegal** under the Computer Misuse Act, the CFAA, and equivalent legislation in most jurisdictions.
>
> The authors accept no liability for misuse of this software.

---

## Requirements

Key dependencies — see [`requirements.txt`](requirements.txt) for the full pinned list.

```
scapy==2.5.0
python-nmap==1.6.0
pandas==2.2.2
numpy==1.26.4
scikit-learn==1.5.0
flask==3.0.3
flask-socketio==5.3.6
python-dotenv==1.0.1
requests==2.32.3
```

---

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

<p align="center">Built with Python · Scapy · Scikit-learn · Flask · Nmap</p>
<p align="center">KLESNC / BCA VI SEM / 2025-2026</p>
