# Netwatch - WiFi Interference Detection & Network Discovery System

A comprehensive network monitoring system that combines WiFi interference detection with AI-powered anomaly detection and network device discovery.

## Features

- **WiFi Scanning**: Real-time packet capture and analysis using monitor mode
- **AI Interference Detection**: Isolation Forest model to detect interfering devices
- **Spectrum Analysis**: Frequency heatmaps and spectral scanning (4.6-6.5 GHz)
- **Network Discovery**: Automatic device discovery, port scanning, and OS detection
- **SSH/SNMP Integration**: Remote device management for MikroTik, Cisco, and Linux devices
- **Web Dashboards**: Real-time web interfaces for monitoring and control

## Prerequisites

### System Requirements
- Linux (Kali Linux recommended)
- Python 3.8+
- Root/sudo access (required for monitor mode and network scanning)
- Wireless interface with monitor mode support
- Network tools: `nmap`, `iw`, `iwconfig`, `tcpdump`, `snmpget`

### Install System Dependencies

```bash
# Update package list
sudo apt update

# Install required system packages
sudo apt install -y \
    python3-pip \
    python3-dev \
    nmap \
    wireless-tools \
    iw \
    tcpdump \
    snmp \
    snmp-mibs-downloader

# Enable WiFi monitor mode support
sudo modprobe mac80211
```

## Installation

### 1. Clone/Navigate to Project Directory

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch
```

### 2. Create Virtual Environment (Recommended)

```bash
# Create virtual environment
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate
```

### 3. Install Python Dependencies

```bash
# Install requirements
pip install -r requirements.txt

# Or install manually
pip install scapy numpy matplotlib scikit-learn joblib pandas \
    python-nmap paramiko pysnmp requests tabulate
```

### 4. Configure Paths

**Important**: The code has hardcoded paths that need to be updated:

1. **WifiScanner.py** (line 64):
   ```python
   MODEL_PATH = "/home/hawtsauce/Documents/WireStorm/netwatch/core/wifi_rf_model.joblib"
   ```

2. **train_model.py** (line 7):
   ```python
   INPUT_FILE = "/home/hawtsauce/Documents/WireStorm/netwatch/logs/wifi_log.csv"
   ```

3. **scan_runner.sh** (line 4):
   ```bash
   BASE_DIR="/home/hawtsauce/Documents/WireStorm/netwatch"
   ```

4. **WifiScanner.py** (line 412):
   ```python
   iw_output = os.popen("iw dev wlP1p1s0 survey dump").read()
   ```
   Update `wlP1p1s0` to your wireless interface name.

### 5. Identify Your Wireless Interface

```bash
# List wireless interfaces
iw dev

# Or
ip link show

# Common interface names: wlan0, wlp1s0, wlP1p1s0, etc.
```

Update the interface name in:
- `WifiScanner.py` (line 154, 412)
- `enable_monitor_ai.sh` (line 3)
- `scan_runner.sh` (line 5)

### 6. Prepare AI Model (Optional but Recommended)

If you have WiFi log data, train the model:

```bash
# Ensure you have wifi_log.csv in logs/ directory
# Format: Source MAC, Destination MAC, RSSI, Verdict

# Train the model
python3 ai_model/train_model.py

# This will create: ai_model/wifi_rf_model.joblib
# Copy it to: core/wifi_rf_model.joblib
cp ai_model/wifi_rf_model.joblib core/wifi_rf_model.joblib
```

**Note**: If the model file doesn't exist, WifiScanner will run without AI detection.

## Usage

### Option 1: Run WiFi Scanner Only

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch/core

# Activate virtual environment if using one
source ../venv/bin/activate  # or use the existing myenv
source myenv/bin/activate

# Run WiFi scanner (requires sudo for monitor mode)
sudo python3 WifiScanner.py
```

**Access Web Dashboard**: http://localhost:8080/dashboard

### Option 2: Run Network Discovery Only

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch/core

# Run network discovery (requires sudo for network scanning)
sudo python3 Netdiscover.py
```

**Access Web Dashboard**: http://localhost:8080/dashboard (or check console for actual port)

### Option 3: Run Full Scan (Recommended)

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch/scripts

# Make scripts executable
chmod +x enable_monitor_ai.sh
chmod +x scan_runner.sh

# Update BASE_DIR and interface name in scan_runner.sh first!

# Run full scan (requires sudo)
sudo ./scan_runner.sh
```

### Option 4: Run Components Separately

```bash
# Terminal 1: WiFi Scanner
cd /home/hawtsauce/Documents/WireStorm/netwatch/core
sudo python3 WifiScanner.py

# Terminal 2: Network Discovery
cd /home/hawtsauce/Documents/WireStorm/netwatch/core
sudo python3 Netdiscover.py
```

## Web Dashboards

### WiFi Scanner Dashboard (Port 8080)
- **Main Dashboard**: http://localhost:8080/dashboard
  - Shows detected WiFi devices with MAC, signal strength, frequency, and interference status
  - Auto-refreshes every 15 seconds

- **Spectral Scan**: http://localhost:8080/spectral
  - Bar chart showing 2.4GHz, 5GHz, Noise, and Utilization levels

- **Spectrum Heatmap**: http://localhost:8080/spectrum
  - Real-time frequency heatmap (4.6-6.5 GHz)
  - Auto-refreshes every 10 seconds

- **Spectral History**: http://localhost:8080/history
  - Time series chart of historical spectral data

### Network Discovery Dashboard (Port 8080-8090)
- **Device Dashboard**: http://localhost:8080/dashboard (or check console output)
  - Shows all discovered devices with IP, MAC, vendor, OS, ports, and uptime
  - Click "Login" to enter SSH credentials
  - View command logs and SNMP data

## Configuration

### WiFi Scanner Settings

Edit `core/WifiScanner.py`:

```python
# Frequency range for spectrum analysis
FREQ_START = 4600  # MHz
FREQ_END = 6500    # MHz
FREQ_STEP = 10     # MHz

# Spectrum history length
MAX_HISTORY = 50

# Spectral scan interval (seconds)
background_spectral_loop(20)  # Change 20 to desired interval
```

### Network Discovery Settings

Edit `core/Netdiscover.py`:

```python
# Port scan timeout
PORT_SCAN_TIMEOUT = 1.0

# SSH retry settings
SSH_RETRY_SECONDS = 15
SSH_RETRY_MAX_ATTEMPTS = 8

# Default subnet (if auto-detection fails)
# Line 63: return "192.168.1.0/24"
```

## Troubleshooting

### Issue: "No wireless interface found"
**Solution**: 
- Check interface name: `iw dev`
- Update interface name in code
- Ensure WiFi adapter supports monitor mode

### Issue: "Permission denied" for monitor mode
**Solution**: 
- Run with `sudo`
- Check if interface is being used by NetworkManager: `sudo systemctl stop NetworkManager`

### Issue: "AI model file not found"
**Solution**: 
- Train the model first: `python3 ai_model/train_model.py`
- Copy model to correct path
- Or update MODEL_PATH in WifiScanner.py

### Issue: Port 8080 already in use
**Solution**: 
- Kill existing process: `sudo fuser -k 8080/tcp`
- Or change port in code
- Network Discovery automatically tries ports 8080-8090

### Issue: "Module not found" errors
**Solution**: 
- Ensure virtual environment is activated
- Install requirements: `pip install -r requirements.txt`
- Check Python version: `python3 --version` (needs 3.8+)

### Issue: SNMP queries fail
**Solution**: 
- Ensure SNMP is enabled on target devices
- Check community string (default: "public")
- Verify network connectivity to target devices

## File Structure

```
netwatch/
├── ai_model/
│   └── train_model.py          # AI model training script
├── core/
│   ├── WifiScanner.py          # Main WiFi scanning and interference detection
│   ├── Netdiscover.py          # Network device discovery and management
│   ├── wifi_rf_model.joblib    # Trained AI model (after training)
│   └── static/                 # Generated images (heatmaps, etc.)
├── scripts/
│   ├── enable_monitor_ai.sh    # Enable monitor mode script
│   └── scan_runner.sh          # Full scan orchestration script
├── logs/
│   ├── wifi_log.csv            # WiFi scan logs for training
│   └── ai_model/               # Trained models
├── data/
│   └── captures/               # PCAP files
└── requirements.txt            # Python dependencies
```

## Security Notes

⚠️ **Important Security Considerations**:

1. **Root Access Required**: This tool requires sudo/root access for:
   - Monitor mode (WiFi packet capture)
   - Network scanning
   - Port scanning

2. **Credential Storage**: SSH credentials are stored in memory during runtime. Consider implementing secure credential storage for production use.

3. **Network Scanning**: Port scanning may be detected by network security systems. Use responsibly and only on networks you own or have permission to scan.

4. **Monitor Mode**: Enables promiscuous mode on WiFi interface. Ensure compliance with local regulations.

## Development

### Training Custom AI Model

1. Collect WiFi scan data in CSV format:
   ```
   Source MAC,Destination MAC,RSSI,Verdict
   aa:bb:cc:dd:ee:ff,ff:ff:ff:ff:ff:ff,-45,normal
   ```

2. Update `train_model.py` with your data path

3. Train model:
   ```bash
   python3 ai_model/train_model.py
   ```

4. Copy model to core directory:
   ```bash
   cp ai_model/wifi_rf_model.joblib core/wifi_rf_model.joblib
   ```

## License

This project appears to be for network monitoring and security research purposes.

## Support

For issues or questions:
1. Check troubleshooting section
2. Verify all dependencies are installed
3. Ensure correct interface names and paths are configured
4. Check system logs for detailed error messages

## Notes

- The system automatically detects and enables monitor mode
- Both dashboards can run simultaneously on different ports
- Spectral scans run in background every 20 seconds (configurable)
- Network discovery rescans every 60 seconds automatically
- All scan results are saved to JSON files in the core/ directory

