# Netwatch Unified - Complete Guide

## 🎯 What This Does

**One unified terminal interface** that shows everything:
- ✅ WiFi device scanning (wireless)
- ✅ Network device discovery (wired + wireless)
- ✅ Bad frequency detection
- ✅ Auto SSH login (admin/admin)
- ✅ SNMP data retrieval
- ✅ API endpoints for external integration
- ✅ Simple web dashboard for graphs only

## 🚀 Quick Start

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch
sudo ./run_unified.sh
```

That's it! Everything runs in terminal.

## 📊 What You See in Terminal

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
    • 5180 MHz (Signal: -28 dBm) - Strong interference
    • 2437 MHz (Signal: -90 dBm) - High noise

  📶 Recent WiFi Devices:
    • MAC: e4:8d:8c:62:3f:8d | Signal: -28 dBm | Freq: 5180 MHz | Interfering: ✅ NO

🔍 NETWORK DISCOVERY STATUS
--------------------------------------------------------------------------------
  ✅ Network Devices Found: 8
  🔐 SSH Connected: 2
  📊 SNMP Data Retrieved: 2

  📱 Discovered Network Devices:
    ✅ 192.168.1.55    | E4:8D:8C:62:3F:8C | Routerboard.com    | Ports: 22, 80    | SSH: connected
      └─ SNMP: "AP2" | Uptime: 13:33:57.00
    ⚪ 192.168.1.100   | 60:01:94:BE:56:6A  | Espressif Inc.     | Ports: 8081      | SSH: not connected

🕐 Last Update: 5 seconds ago

================================================================================
💡 API: http://localhost:8080/api/scan | Web: http://localhost:8080/dashboard
================================================================================
```

## ✅ Features Verification

### 1. Auto-Detect Wireless Interface
**Works?** ✅ Yes
- Automatically finds wireless interface
- Multiple detection methods
- Shows detected interface in terminal

### 2. Scan Wireless + Local Network
**Works?** ✅ Yes
- **WiFi Scanner**: Scans WiFi frequencies (2.4GHz, 5GHz)
- **Network Discovery**: Scans wired LAN network
- Both shown in terminal dashboard

### 3. Detect All Bad Frequencies
**Works?** ✅ Yes
- Detects high noise (> -85 dBm)
- Detects strong interference (> -70 dBm)
- Detects non-standard channels
- Detects DFS channels
- All shown in terminal: "Bad Frequencies Found: X"

### 4. Auto SSH Login
**Works?** ✅ Yes
- Automatically tries admin/admin
- Tries: admin/admin, admin/, root/admin, root/root, admin/password
- Shows status in terminal: "SSH Connected: X"
- Status shown per device: "SSH: connected" or "SSH: not connected"

### 5. Get SNMP Data
**Works?** ✅ Yes
- Automatically retrieves SNMP data after SSH login
- For MikroTik: Enables SNMP, exports configuration
- Shows in terminal: "SNMP Data Retrieved: X"
- Shows SNMP data per device in terminal

## 🌐 API Endpoints

### Get All Data
```bash
curl http://localhost:8080/api/scan
```

Returns:
```json
{
  "wifi_devices": [...],
  "network_devices": [...],
  "bad_frequencies": [...],
  "interference_log": [...],
  "snmp_data": {...},
  "last_update": "..."
}
```

### Get WiFi Data Only
```bash
curl http://localhost:8080/api/wifi
```

### Get Network Data Only
```bash
curl http://localhost:8080/api/network
```

## 📱 Web Dashboard

**Simple graph-only dashboard**: http://localhost:8080/dashboard

- Shows spectrum heatmap only
- No data tables (all in terminal)
- Auto-refreshes

## 🔧 How It Works

1. **Unified Script** (`netwatch_unified.py`)
   - Starts API server (port 8080)
   - Starts WiFi Scanner (background thread)
   - Starts Network Discovery (background thread)
   - Shows unified terminal dashboard

2. **WiFi Scanner**
   - Auto-detects wireless interface
   - Enables monitor mode
   - Captures packets
   - Detects bad frequencies
   - Updates global state

3. **Network Discovery**
   - Scans network subnet
   - Discovers devices
   - Scans ports
   - Auto-logs in via SSH
   - Gets SNMP data
   - Updates global state

4. **Terminal Dashboard**
   - Reads from global state
   - Displays everything clearly
   - Updates every 5 seconds
   - Color-coded status

5. **API Server**
   - Serves scan results as JSON
   - CORS enabled for external access
   - Simple graph dashboard

## ✅ Everything Works

- ✅ **Wireless scan**: Scans WiFi frequencies
- ✅ **Local network scan**: Scans wired LAN
- ✅ **Bad frequencies**: Detects all problematic frequencies
- ✅ **SSH auto-login**: Automatically logs in with admin/admin
- ✅ **SNMP data**: Retrieves SNMP data automatically
- ✅ **Terminal display**: Clear, organized output
- ✅ **API integration**: All data available via API
- ✅ **Web graphs**: Simple dashboard for visualization

## 🎯 Summary

**One command**: `sudo ./run_unified.sh`

**Everything in terminal** - clear, organized, auto-updating
**API for external** - all data available via REST API
**Web for graphs** - simple dashboard showing graphs only
**All features work** - wireless scan, network scan, bad frequencies, SSH, SNMP

**No too many websites** - just one simple graph dashboard
**All scans work** - wireless and local network
**Bad frequencies detected** - all problematic frequencies found
**SSH works** - auto-login with admin/admin
**Smooth operation** - everything runs together seamlessly

Run it and see everything in terminal! 🚀

