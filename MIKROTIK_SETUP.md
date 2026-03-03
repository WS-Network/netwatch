# MikroTik Network Configuration Analyzer — Setup Guide

## Quick Start (Windows)

```powershell
# 1. Install Python dependencies
pip install -r requirements.txt

# 2. Run the analyzer (full interactive workflow)
python mikrotik_main.py

# 3. Or target a specific device directly
python mikrotik_main.py --ip 192.168.88.1

# 4. Or scan a specific subnet
python mikrotik_main.py --subnet 192.168.88.0/24
```

## What It Does

This tool scans your local network for MikroTik RouterOS devices, connects to them via SSH, pulls their full configuration, and analyzes it against 20+ best-practice rules and an ML anomaly detection model.

### Workflow

```
┌──────────────┐    ┌──────────────────┐    ┌────────────────┐
│  1. SCAN     │ -> │  2. CONNECT &    │ -> │  3. ANALYZE    │
│  Network     │    │  COLLECT Config  │    │  Rules + ML    │
│  Discovery   │    │  via SSH         │    │  Model         │
└──────────────┘    └──────────────────┘    └────────────────┘
                                                    │
                                                    v
┌──────────────┐    ┌──────────────────┐    ┌────────────────┐
│  6. VERIFY   │ <- │  5. APPLY FIXES  │ <- │  4. REPORT     │
│  Changes     │    │  (with consent)  │    │  + Recommend   │
└──────────────┘    └──────────────────┘    └────────────────┘
```

### Step 1: Network Scan
- Discovers all devices on the local subnet
- Identifies MikroTik devices by MAC OUI, Winbox port (8291), SSH banner, HTTP/WebFig
- Works on Windows and Linux (no Nmap required)

### Step 2: SSH Connect & Collect
- Connects to each MikroTik via SSH (tries default credentials first)
- Exports full RouterOS configuration (`/export`)
- Collects 30+ command outputs (firewall, NAT, services, users, DNS, DHCP, etc.)

### Step 3: Analyze
- **Rule-Based Analysis**: 20+ checks covering security, reliability, and performance:
  - Firewall input/forward chain protection
  - Default password detection
  - Unnecessary services (telnet, ftp, www)
  - DNS open resolver
  - Bandwidth-test server
  - SOCKS/web proxy
  - SNMP community strings
  - MAC server / neighbor discovery on WAN
  - NTP configuration
  - Fasttrack optimization
  - And more...
- **ML Anomaly Detection**: Isolation Forest model learns "normal" configuration patterns and flags outliers. Improves automatically as more devices are scanned.
- **Setup Intent Inference**: Determines what the device is being used for (home router, enterprise gateway, wireless AP, switch, unconfigured)

### Step 4: Report
- Generates a human-readable text report with:
  - What we see on the network
  - What the setup appears to be trying to do
  - Issues found (prioritized by severity)
  - Recommended approach for best configuration
- Saves detailed JSON report for programmatic use

### Step 5: Fix (with consent)
- Lists all auto-fixable issues and the exact commands that would be applied
- Asks for explicit user consent before making any changes
- Creates a backup on the device before applying fixes
- Applies fixes one at a time via SSH
- Verifies changes after application

## Command-Line Options

| Flag | Description |
|------|-------------|
| `--ip IP` | Target a specific device (skip network scan) |
| `--subnet CIDR` | Scan a specific subnet |
| `-u, --username` | SSH username |
| `-p, --password` | SSH password |
| `--scan-only` | Only discover devices, don't connect |
| `--no-fix` | Skip the fix application step |
| `--workers N` | Number of parallel scan threads (default: 50) |
| `-o, --output DIR` | Custom output directory |

## Output Files

```
output/
├── scans/              # Network scan results
├── device_data/        # Raw device configs and command outputs
├── analysis/           # Per-device analysis results
├── reports/            # Human-readable and JSON reports
├── fixes/              # Fix application logs and pre-fix backups
└── models/             # ML model files (auto-generated)
```

## Security Rules Checked

| ID | Severity | What it checks |
|----|----------|---------------|
| SEC-001 | Critical | Default/empty admin password |
| SEC-002 | Critical | Missing firewall input chain |
| SEC-003 | Critical | Missing firewall forward chain |
| SEC-004 | High | DNS open resolver |
| SEC-005 | High | Unnecessary services (telnet, ftp, www, api) |
| SEC-006 | High | Bandwidth-test server enabled |
| SEC-007 | Medium | SOCKS proxy enabled |
| SEC-008 | Medium | Web proxy enabled |
| SEC-009 | Medium | SNMP default community string |
| SEC-010 | Medium | MAC server on WAN interfaces |
| SEC-011 | Medium | Neighbor discovery on all interfaces |
| WIFI-001 | Critical | WEP or no wireless encryption |
| REL-001 | High | No NTP client |
| REL-002 | Medium | Insufficient logging |
| REL-003 | Medium | No default route |
| REL-004 | Low | High CPU load |
| REL-005 | Low | Low free memory |
| PERF-001 | Medium | Missing fasttrack rule |
| PERF-002 | Low | No masquerade NAT |

## Requirements

- Python 3.8+
- `paramiko` (SSH connections)
- `scikit-learn` (ML model)
- `numpy` (numeric processing)
- `joblib` (model serialization)
- Network access to MikroTik devices (SSH port 22)
