# Netwatch Unified - Terminal-Based Monitoring with API

## Overview

**Everything runs in terminal** with clear, organized output. Web dashboard is **graph-only**. All scan results are available via **API** for external integration.

## Quick Start

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch
sudo ./run_unified.sh
```

## What You Get

### ✅ Terminal Dashboard (Main Interface)
- **Clear, organized display** showing:
  - WiFi devices detected
  - Bad frequencies found
  - Interfering devices
  - Network devices discovered
  - SSH connection status
  - SNMP data retrieved
- **Auto-updates every 5 seconds**
- **Color-coded status** indicators
- **All information in one place**

### ✅ API Endpoints (For External Integration)
- **GET /api/scan** - All scan results (WiFi + Network)
- **GET /api/wifi** - WiFi scan results only
- **GET /api/network** - Network discovery results only
- **CORS enabled** - Can be called from any web application

### ✅ Web Dashboard (Graphs Only)
- **Simple page** showing spectrum heatmap
- **No data tables** - all data in terminal
- **Graphs only** for visualization

## Features

### 1. ✅ Auto-Detect Wireless Interface
- Automatically finds wireless interface
- Multiple detection methods
- Works with any WiFi adapter

### 2. ✅ Scan Wireless + Wired Networks
- **WiFi Scanner**: Scans WiFi frequencies (2.4GHz, 5GHz)
- **Network Discovery**: Scans wired LAN network
- **Both work together** seamlessly

### 3. ✅ Detect All Bad Frequencies
- High noise detection
- Strong interference detection
- Non-standard channel detection
- DFS channel detection (weather radar)
- **All bad frequencies shown in terminal**

### 4. ✅ Auto SSH Login
- Automatically tries admin/admin
- Tries multiple credential combinations
- Immediately retrieves SNMP data after login
- **Status shown in terminal**

### 5. ✅ SNMP Data Retrieval
- Automatically gets SNMP data after SSH login
- For MikroTik: Enables SNMP, exports configuration
- **All data shown in terminal**

## Terminal Dashboard Layout

```
================================================================================
                    🔍 NETWATCH - Network Monitoring System
================================================================================

📡 WIFI SCANNER STATUS
--------------------------------------------------------------------------------
  ✅ WiFi Devices Detected: 5
  🔴 Bad Frequencies Found: 2
  ⚠️  Interfering Devices: 1

  🔴 Recent Bad Frequencies:
    • 5180 MHz (Signal: -28 dBm) - Strong interference (-28 dBm)
    • 2437 MHz (Signal: -90 dBm) - High noise (-90 dBm)

  📶 Recent WiFi Devices:
    • MAC: e4:8d:8c:62:3f:8d | Signal: -28 dBm | Freq: 5180 MHz | Interfering: ✅ NO

🔍 NETWORK DISCOVERY STATUS
--------------------------------------------------------------------------------
  ✅ Network Devices Found: 8
  🔐 SSH Connected: 2
  📊 SNMP Data Retrieved: 2

  📱 Discovered Network Devices:
    ✅ 192.168.1.55    | E4:8D:8C:62:3F:8C | Routerboard.com    | Ports: 22, 80, 443    | SSH: connected
      └─ SNMP: "AP2" | Uptime: Timeticks: (4883700) 13:33:57.00
    ⚪ 192.168.1.100   | 60:01:94:BE:56:6A  | Espressif Inc.     | Ports: 8081           | SSH: not connected

🕐 Last Update: 5 seconds ago

================================================================================
💡 API Endpoint: http://localhost:8080/api/scan | Web (Graphs): http://localhost:8080/dashboard
================================================================================
Press Ctrl+C to stop
================================================================================
```

## API Usage

### Get All Scan Results
```bash
curl http://localhost:8080/api/scan
```

### Get WiFi Results Only
```bash
curl http://localhost:8080/api/wifi
```

### Get Network Results Only
```bash
curl http://localhost:8080/api/network
```

### Use in External Web Application
```javascript
// Fetch all scan results
fetch('http://localhost:8080/api/scan')
  .then(response => response.json())
  .then(data => {
    console.log('WiFi Devices:', data.wifi_devices);
    console.log('Bad Frequencies:', data.bad_frequencies);
    console.log('Network Devices:', data.network_devices);
    console.log('SNMP Data:', data.snmp_data);
  });
```

## How It Works

### 1. WiFi Scanning
- Auto-detects wireless interface
- Enables monitor mode
- Captures WiFi packets
- Detects interference (AI + rule-based)
- Identifies bad frequencies
- Updates terminal dashboard

### 2. Network Discovery
- Auto-detects network subnet
- Scans for all devices (wired + wireless)
- Scans open ports
- Detects operating systems
- Auto-logins via SSH (admin/admin)
- Retrieves SNMP data
- Updates terminal dashboard

### 3. Bad Frequency Detection
- Monitors signal strength
- Detects high noise levels
- Identifies interference sources
- Flags non-standard channels
- Detects DFS channels
- Shows all bad frequencies in terminal

### 4. SSH Auto-Login
- Finds devices with SSH ports (22/23)
- Tries admin/admin automatically
- Tries multiple credential combinations
- Gets SNMP data immediately after login
- Shows status in terminal

## Verification

### ✅ Wireless Scan Works?
- Check terminal: "WiFi Devices Detected: X"
- Check terminal: "Bad Frequencies Found: X"
- Check API: `curl http://localhost:8080/api/wifi`

### ✅ Local Network Scan Works?
- Check terminal: "Network Devices Found: X"
- Check terminal: Shows device list with IPs
- Check API: `curl http://localhost:8080/api/network`

### ✅ Bad Frequencies Detected?
- Check terminal: "Bad Frequencies Found: X"
- Check terminal: Shows list of bad frequencies with reasons
- Check API: `curl http://localhost:8080/api/wifi | jq .bad_frequencies`

### ✅ SSH Auto-Login Works?
- Check terminal: "SSH Connected: X"
- Check terminal: Shows "connected" status for devices
- Check terminal: Shows SNMP data for connected devices
- Check API: `curl http://localhost:8080/api/network | jq '.devices[] | select(.ssh_status == "connected")'`

## Troubleshooting

### No Devices Appearing
1. **Check network connectivity**: `ping 8.8.8.8`
2. **Check subnet detection**: Look for subnet in terminal
3. **Check firewall**: May be blocking scans
4. **Check permissions**: Need sudo/root for network scanning
5. **Check Nmap**: `which nmap` and `sudo nmap -sn 192.168.1.0/24`

### No WiFi Devices
1. **Check wireless interface**: Should auto-detect
2. **Check monitor mode**: Should enable automatically
3. **Check permissions**: Need sudo/root for monitor mode
4. **Check adapter**: Ensure WiFi adapter supports monitor mode

### No Bad Frequencies
1. **Wait for scanning**: Takes time to detect
2. **Check signal levels**: Bad frequencies need activity
3. **Check thresholds**: May need to adjust in code
4. **Check interference log**: Look for interfering devices

### SSH Not Working
1. **Check ports**: Devices must have port 22 or 23 open
2. **Check credentials**: Uses admin/admin by default
3. **Check network**: Must be able to reach devices
4. **Check firewall**: May be blocking SSH connections

## File Structure

```
netwatch/
├── core/
│   ├── netwatch_unified.py    # Main unified script (USE THIS!)
│   ├── WifiScanner.py          # WiFi scanning (called by unified)
│   └── Netdiscover.py          # Network discovery (called by unified)
├── run_unified.sh              # Easy runner script
└── ...
```

## Summary

✅ **Terminal-based**: Everything in terminal, clear and organized
✅ **API for external**: All data available via REST API
✅ **Web for graphs**: Simple dashboard showing graphs only
✅ **Auto-detection**: Wireless interface, network subnet
✅ **Bad frequencies**: Detects all problematic frequencies
✅ **Auto SSH login**: Automatically logs in with admin/admin
✅ **SNMP data**: Retrieves SNMP data automatically
✅ **Unified display**: All information in one terminal dashboard

**Run with**: `sudo ./run_unified.sh`

Everything works together smoothly! 🚀

