# Quick Start - Netwatch Unified

## Run Everything in Terminal

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch
sudo ./run_unified.sh
```

## What You Get

### ✅ Terminal Dashboard (Main)
- **All scan results** displayed clearly
- **WiFi devices** detected
- **Bad frequencies** found
- **Network devices** discovered
- **SSH status** for each device
- **SNMP data** retrieved
- **Auto-updates** every 5 seconds

### ✅ API Endpoints (For External Web)
- `GET /api/scan` - All scan results
- `GET /api/wifi` - WiFi results only
- `GET /api/network` - Network results only

### ✅ Web Dashboard (Graphs Only)
- `http://localhost:8080/dashboard` - Simple graph page

## Features

✅ **Auto-detect wireless interface**
✅ **Scan wireless (WiFi) networks**
✅ **Scan wired (LAN) networks**
✅ **Detect all bad frequencies**
✅ **Auto SSH login (admin/admin)**
✅ **Get SNMP data automatically**
✅ **Everything in terminal**
✅ **API for external integration**

## Verification

### Devices Appearing?
- Check terminal dashboard
- Look for "Network Devices Found: X"
- Look for "WiFi Devices Detected: X"

### Wireless Scan Working?
- Check terminal: "WiFi Devices Detected: X"
- Check terminal: Shows WiFi devices with MAC, signal, frequency

### Local Network Scan Working?
- Check terminal: "Network Devices Found: X"
- Check terminal: Shows device list with IP, MAC, vendor, ports

### Bad Frequencies Detected?
- Check terminal: "Bad Frequencies Found: X"
- Check terminal: Shows list of bad frequencies with reasons

### SSH Working?
- Check terminal: "SSH Connected: X"
- Check terminal: Shows "connected" status for devices
- Check terminal: Shows SNMP data for connected devices

## API Usage

```bash
# Get all data
curl http://localhost:8080/api/scan

# Get WiFi data
curl http://localhost:8080/api/wifi

# Get network data
curl http://localhost:8080/api/network
```

## Summary

**One command**: `sudo ./run_unified.sh`

**Everything in terminal** - clear, organized
**API available** - for external web integration
**Graphs on web** - simple dashboard only
**All features work** - wireless, network, bad frequencies, SSH, SNMP

Run it now! 🚀

