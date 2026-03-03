# Netwatch Quick Start Guide

## Quick Setup (5 minutes)

### 1. Install Dependencies

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch

# Install system packages
sudo apt update
sudo apt install -y python3-pip nmap wireless-tools iw tcpdump snmp

# Install Python packages
pip3 install -r requirements.txt
```

### 2. Find Your Wireless Interface

```bash
iw dev
# Note the interface name (e.g., wlan0, wlp1s0, wlP1p1s0)
```

### 3. Run WiFi Scanner

```bash
cd core
sudo python3 WifiScanner.py
```

Open browser: http://localhost:8080/dashboard

### 4. Run Network Discovery (Separate Terminal)

```bash
cd core
sudo python3 Netdiscover.py
```

Check console output for dashboard URL (usually http://localhost:8080/dashboard)

## Common Commands

```bash
# Enable monitor mode manually
sudo ./scripts/enable_monitor_ai.sh

# Run full scan
sudo ./scripts/scan_runner.sh

# Train AI model (if you have wifi_log.csv)
python3 ai_model/train_model.py
```

## Quick Troubleshooting

- **Permission denied**: Use `sudo`
- **Interface not found**: Update interface name in code
- **Port in use**: `sudo fuser -k 8080/tcp`
- **Module not found**: `pip3 install -r requirements.txt`

## Default Paths

- WiFi Scanner: http://localhost:8080/dashboard
- Network Discovery: http://localhost:8080/dashboard (check console for port)
- Model path: `core/wifi_rf_model.joblib`
- Logs: `logs/wifi_log.csv`

