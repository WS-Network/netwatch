# How to Run Netwatch - Step by Step Guide

## Prerequisites Checklist

- [ ] Linux system (Kali Linux recommended)
- [ ] Python 3.8 or higher
- [ ] Root/sudo access
- [ ] Wireless interface with monitor mode support
- [ ] Internet connection (for installing packages)

## Step 1: Install System Dependencies

```bash
# Update package list
sudo apt update

# Install required packages
sudo apt install -y python3-pip python3-dev nmap wireless-tools iw tcpdump snmp snmp-mibs-downloader

# Load WiFi module
sudo modprobe mac80211
```

## Step 2: Install Python Dependencies

```bash
# Navigate to project directory
cd /home/hawtsauce/Documents/WireStorm/netwatch

# Install Python packages
pip3 install -r requirements.txt

# Or install manually if requirements.txt doesn't work:
pip3 install scapy numpy matplotlib scikit-learn joblib pandas \
    python-nmap paramiko pysnmp requests tabulate
```

## Step 3: Identify Your Wireless Interface

```bash
# List available wireless interfaces
iw dev

# Look for output like:
# phy#0
#     Interface wlan0
#         type managed
# 
# Note the interface name (e.g., wlan0, wlp1s0, wlP1p1s0)
```

The scripts will auto-detect the interface, but you can manually set it if needed.

## Step 4: Run the Project

### Option A: Run WiFi Scanner (Recommended for first time)

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch

# Method 1: Use the run script
./run_wifi_scanner.sh

# Method 2: Run directly
cd core
sudo python3 WifiScanner.py
```

**Access Dashboard**: Open browser to http://localhost:8080/dashboard

### Option B: Run Network Discovery

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch

# Method 1: Use the run script
./run_netdiscover.sh

# Method 2: Run directly
cd core
sudo python3 Netdiscover.py
```

**Access Dashboard**: Check console output for the URL (usually http://localhost:8080/dashboard)

### Option C: Run Full Scan (All Components)

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch

# Run the full orchestration script
sudo ./scripts/scan_runner.sh
```

This will:
1. Enable monitor mode
2. Capture 60 seconds of traffic
3. Run AI detection (if pcap_runner.py exists)
4. Run network discovery

## Step 5: Access Web Dashboards

### WiFi Scanner Dashboard
- **URL**: http://localhost:8080/dashboard
- **Features**:
  - Real-time device list
  - Signal strength and frequency
  - Interference detection status
  - Spectral scan button
  - Spectrum heatmap
  - Historical data

### Network Discovery Dashboard
- **URL**: http://localhost:8080/dashboard (check console for actual port)
- **Features**:
  - Device discovery list
  - IP, MAC, vendor, OS information
  - Port scanning results
  - SSH login form
  - SNMP data display

## Step 6: (Optional) Train AI Model

If you have WiFi log data, train the model for better interference detection:

```bash
# Ensure you have logs/wifi_log.csv with format:
# Source MAC,Destination MAC,RSSI,Verdict

# Train the model
cd /home/hawtsauce/Documents/WireStorm/netwatch
python3 ai_model/train_model.py

# The model will be automatically saved to:
# - ai_model/wifi_rf_model.joblib
# - core/wifi_rf_model.joblib (for WifiScanner to use)
```

## Troubleshooting

### "Permission denied" errors
**Solution**: Always use `sudo` when running the scripts

### "No wireless interface found"
**Solution**: 
1. Check if WiFi adapter is connected: `iw dev`
2. If no interface, the scripts will show an error
3. Manually set interface in code if needed

### "Port 8080 already in use"
**Solution**: 
```bash
# Kill the process using port 8080
sudo fuser -k 8080/tcp

# Or wait a few seconds and try again
```

### "Module not found" errors
**Solution**: 
```bash
# Make sure you installed dependencies
pip3 install -r requirements.txt

# Or install in user space
pip3 install --user -r requirements.txt
```

### "AI model file not found"
**Solution**: 
- The system will run without AI detection
- Train a model if you want AI features: `python3 ai_model/train_model.py`
- Or ignore the warning (system works without AI)

### Monitor mode fails
**Solution**:
```bash
# Stop NetworkManager (it may interfere)
sudo systemctl stop NetworkManager

# Try enabling monitor mode manually
sudo ./scripts/enable_monitor_ai.sh

# Check if interface supports monitor mode
iw phy | grep -A 10 "Supported interface modes"
```

## Running in Background

### WiFi Scanner in Background

```bash
# Start in background
cd /home/hawtsauce/Documents/WireStorm/netwatch/core
sudo nohup python3 WifiScanner.py > wifi_scanner.log 2>&1 &

# Check if running
ps aux | grep WifiScanner

# Stop it
sudo pkill -f WifiScanner.py
```

### Network Discovery in Background

```bash
# Start in background
cd /home/hawtsauce/Documents/WireStorm/netwatch/core
sudo nohup python3 Netdiscover.py > netdiscover.log 2>&1 &

# Check if running
ps aux | grep Netdiscover

# Stop it
sudo pkill -f Netdiscover.py
```

## Testing the Setup

### Quick Test 1: Check Dependencies

```bash
python3 -c "import scapy, numpy, matplotlib, sklearn, joblib, nmap, paramiko; print('All dependencies installed!')"
```

### Quick Test 2: Check Wireless Interface

```bash
iw dev
# Should show at least one wireless interface
```

### Quick Test 3: Test Monitor Mode

```bash
# Enable monitor mode
sudo ./scripts/enable_monitor_ai.sh

# Check interface status
iw dev
# Should show type: monitor
```

### Quick Test 4: Run WiFi Scanner (30 seconds)

```bash
# Start WiFi Scanner
cd core
sudo timeout 30 python3 WifiScanner.py

# Check if dashboard is accessible
curl http://localhost:8080/dashboard
```

## Common Workflows

### Workflow 1: Monitor WiFi Interference

```bash
# Terminal 1: Start WiFi Scanner
cd /home/hawtsauce/Documents/WireStorm/netwatch
./run_wifi_scanner.sh

# Browser: Open http://localhost:8080/dashboard
# Watch for interfering devices in real-time
```

### Workflow 2: Discover Network Devices

```bash
# Terminal 1: Start Network Discovery
cd /home/hawtsauce/Documents/WireStorm/netwatch
./run_netdiscover.sh

# Browser: Open dashboard (check console for URL)
# Click "Login" on devices to enter SSH credentials
# View SNMP data and device configurations
```

### Workflow 3: Full Network Audit

```bash
# Run full scan
cd /home/hawtsauce/Documents/WireStorm/netwatch
sudo ./scripts/scan_runner.sh

# This will:
# - Scan WiFi for interference
# - Discover all network devices
# - Scan ports
# - Attempt SSH/SNMP connections
```

## Next Steps

1. **Train AI Model**: Collect WiFi data and train the model for better detection
2. **Configure Scanning**: Adjust frequency ranges and scan intervals in code
3. **Set Up Alerts**: Add notification system for detected interference
4. **Customize Dashboards**: Modify web interfaces for your needs
5. **Automate Scans**: Set up cron jobs for periodic scanning

## Support

If you encounter issues:
1. Check the troubleshooting section above
2. Verify all dependencies are installed
3. Check system logs: `journalctl -xe`
4. Verify interface names and paths are correct
5. Ensure you have proper permissions (sudo)

## Notes

- WiFi Scanner requires monitor mode (promiscuous mode)
- Network Discovery requires network scanning permissions
- Both tools can run simultaneously on different ports
- All data is saved to JSON files in the `core/` directory
- Spectral scans run automatically every 20 seconds
- Network discovery rescans every 60 seconds

