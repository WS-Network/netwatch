# Netwatch Integration Guide - Running All Components Together

## Overview

Netwatch consists of multiple components that work together:
1. **WiFi Scanner** - Real-time WiFi interference detection (Port 8080)
2. **Network Discovery** - Device discovery and SNMP management (Port 8081)
3. **Unified Main** - Runs both together seamlessly

## Quick Start - Run Everything Together

### Method 1: Unified Runner (Recommended)

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch
sudo ./run_netwatch.sh
```

This starts both WiFi Scanner and Network Discovery together.

**Access Dashboards:**
- WiFi Scanner: http://localhost:8080/dashboard
- Network Discovery: http://localhost:8081/dashboard

### Method 2: Python Main Script

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch/core
sudo python3 netwatch_main.py
```

### Method 3: Run Separately (Two Terminals)

**Terminal 1 - WiFi Scanner:**
```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch/core
sudo python3 WifiScanner.py
```
Access: http://localhost:8080/dashboard

**Terminal 2 - Network Discovery:**
```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch/core
sudo python3 Netdiscover.py
```
Access: http://localhost:8081/dashboard

## Port Configuration

- **WiFi Scanner**: Port 8080 (fixed)
- **Network Discovery**: Port 8081 (fixed, avoids conflict)
- Both can run simultaneously without conflicts

## How Components Work Together

### 1. WiFi Scanner
- Captures WiFi packets in monitor mode
- Detects interference using AI model
- Generates spectrum heatmaps
- Scans frequency spectrum (4.6-6.5 GHz)
- Displays real-time interference data

### 2. Network Discovery
- Discovers all devices on network
- Scans open ports
- Identifies operating systems
- Allows SSH login to devices
- Retrieves SNMP data from devices
- Exports MikroTik router configurations

### 3. Integration Benefits
- **Combined Monitoring**: Monitor both WiFi interference and network devices
- **Cross-Reference**: Compare WiFi interference with network device data
- **Unified Interface**: Both dashboards accessible from same system
- **Shared Resources**: Both use same network interface and permissions

## Workflow Example

### Step 1: Start Unified System
```bash
sudo ./run_netwatch.sh
```

### Step 2: Monitor WiFi Interference
1. Open http://localhost:8080/dashboard
2. View real-time WiFi devices
3. Check interference detection
4. View spectrum heatmaps
5. Monitor spectral scans

### Step 3: Discover Network Devices
1. Open http://localhost:8081/dashboard
2. View discovered devices
3. Click "🔐 Login" on devices
4. Enter SSH credentials
5. View SNMP data

### Step 4: Cross-Reference Data
- Compare WiFi MAC addresses with network device MACs
- Identify which devices are causing interference
- Check device configurations via SNMP
- Monitor device status and health

## System Requirements

### All Components Need:
```bash
# System packages
sudo apt install nmap wireless-tools iw tcpdump snmp

# Python packages
pip3 install scapy numpy matplotlib scikit-learn joblib pandas \
    python-nmap paramiko pysnmp requests
```

### WiFi Scanner Needs:
- Wireless interface with monitor mode support
- Root/sudo access for monitor mode
- AI model (optional, works without it)

### Network Discovery Needs:
- Network access for scanning
- Root/sudo access for network scanning
- SSH credentials for device login (optional)

## Troubleshooting

### Port Conflicts
If you get port conflicts:
```bash
# Kill processes on ports
sudo fuser -k 8080/tcp
sudo fuser -k 8081/tcp

# Or change ports in code
# WifiScanner.py: line ~1006 (change 8080)
# Netdiscover.py: line ~433 (change 8081)
```

### Both Won't Start
```bash
# Check if dependencies are installed
pip3 install -r requirements.txt

# Check if running as root
sudo ./run_netwatch.sh

# Check for errors in console output
```

### WiFi Scanner Fails
```bash
# Check wireless interface
iw dev

# Enable monitor mode manually
sudo ./scripts/enable_monitor_ai.sh

# Check permissions
sudo python3 WifiScanner.py
```

### Network Discovery Fails
```bash
# Check Nmap installation
which nmap
sudo apt install nmap

# Check network connectivity
ping 8.8.8.8

# Check subnet detection
ip route | grep default
```

## File Structure

```
netwatch/
├── core/
│   ├── WifiScanner.py          # WiFi interference detection
│   ├── Netdiscover.py          # Network device discovery
│   ├── netwatch_main.py        # Unified main script
│   └── ...
├── scripts/
│   ├── run_netwatch.sh         # Unified runner script
│   ├── run_wifi_scanner.sh     # WiFi scanner only
│   ├── run_netdiscover.sh      # Network discovery only
│   └── scan_runner.sh          # Full scan workflow
└── ...
```

## Advanced Usage

### Custom Port Configuration

Edit `netwatch_main.py` to change ports:
```python
# WiFi Scanner port
WIFI_PORT = 8080

# Network Discovery port  
NETDISCOVER_PORT = 8081
```

### Run in Background

```bash
# Start in background
sudo nohup ./run_netwatch.sh > netwatch.log 2>&1 &

# Check if running
ps aux | grep netwatch

# Stop it
sudo pkill -f netwatch_main.py
```

### Integration with scan_runner.sh

The `scan_runner.sh` script runs a complete workflow:
1. Enable monitor mode
2. Capture WiFi traffic (60 seconds)
3. Analyze PCAP file (if pcap_runner.py exists)
4. Run network discovery

```bash
sudo ./scripts/scan_runner.sh
```

## Best Practices

1. **Run as Root**: Both components need sudo for full functionality
2. **Check Dependencies**: Install all required packages first
3. **Monitor Resources**: Both components use network resources
4. **Use Unified Runner**: Easier to manage both together
5. **Check Logs**: Monitor console output for errors
6. **Port Management**: Use default ports (8080, 8081) to avoid conflicts

## Summary

✅ **Unified System**: Run both WiFi Scanner and Network Discovery together
✅ **No Conflicts**: Different ports (8080, 8081) prevent conflicts  
✅ **Easy Management**: Single script starts everything
✅ **Cross-Reference**: Compare WiFi and network data
✅ **Shared Resources**: Efficient use of system resources

## Quick Reference

| Component | Port | Purpose | Command |
|-----------|------|---------|---------|
| WiFi Scanner | 8080 | WiFi interference detection | `sudo python3 WifiScanner.py` |
| Network Discovery | 8081 | Device discovery & SNMP | `sudo python3 Netdiscover.py` |
| Unified | 8080, 8081 | Both together | `sudo ./run_netwatch.sh` |

All components work together seamlessly! 🚀

