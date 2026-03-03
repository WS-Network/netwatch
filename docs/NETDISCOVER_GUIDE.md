# Netdiscover - Device Discovery & SNMP Guide

## Overview

Netdiscover automatically discovers devices on your network, allows you to login via SSH, and retrieves SNMP data from devices.

## How It Works

### 1. Device Discovery
- Automatically detects your network subnet
- Scans for all active devices using Nmap
- Discovers MAC addresses and identifies vendors
- Scans open ports on each device
- Detects operating systems

### 2. SSH Login
- Click "🔐 Login" button next to devices with SSH/Telnet ports (22 or 23)
- Enter your SSH credentials (username and password)
- System automatically connects and retrieves device information

### 3. SNMP Data Retrieval
After successful SSH login:
- **For MikroTik devices**:
  - Automatically enables SNMP if not enabled
  - Exports router configuration
  - Retrieves SNMP data (CPU, memory, uptime, temperature, etc.)
  
- **For all devices**:
  - Retrieves SNMP data using standard SNMP OIDs
  - Displays system description, uptime, CPU load, memory, etc.

### 4. Data Display
- SNMP data is displayed prominently in green boxes on the dashboard
- RouterOS export configuration is shown in collapsible sections
- All data is saved to JSON files for later reference

## Usage Instructions

### Step 1: Start Netdiscover

```bash
cd /home/hawtsauce/Documents/WireStorm/netwatch/core
sudo python3 Netdiscover.py
```

### Step 2: Open Dashboard

Open your browser to: http://localhost:8080/dashboard

### Step 3: Wait for Discovery

The system will automatically:
- Scan your network
- Discover all devices
- Scan ports
- Identify operating systems

### Step 4: Login to Devices

1. Find a device with SSH/Telnet ports (22 or 23) in the table
2. Click the "🔐 Login" button
3. Enter SSH credentials:
   - **Username**: Your SSH username
   - **Password**: Your SSH password
4. Click "Submit"

### Step 5: View SNMP Data

After successful login:
- SNMP data will automatically appear in green boxes below the device table
- For MikroTik devices, router configuration will also be displayed
- Data refreshes automatically every 30 seconds

## Features

### Automatic Discovery
- Scans network every 60 seconds automatically
- Preserves SNMP data and login status during rescans
- Shows device count and status

### SSH Login
- Supports both SSH (port 22) and Telnet (port 23)
- Automatic port detection
- Detailed error messages for failed logins
- Status indicators (✓ Logged In, ✗ Failed, 🔐 Login)

### SNMP Data
- System description
- System uptime
- System name
- CPU load (for MikroTik)
- Free memory (for MikroTik)
- Board model (for MikroTik)
- Temperature (for MikroTik)
- Interface statistics

### MikroTik Support
- Automatically enables SNMP via SSH
- Exports full router configuration
- Retrieves MikroTik-specific OIDs
- Displays configuration in readable format

## SNMP Data Fields

| Field | Description |
|-------|-------------|
| sysDescr | System description |
| sysUpTime | System uptime |
| sysName | System name |
| cpuLoad | CPU load (MikroTik) |
| freeMemory | Free memory in MB (MikroTik) |
| boardModel | Board model (MikroTik) |
| temperature | Temperature (MikroTik) |
| interfaces | Network interfaces |
| ifInOctets | Input octets |
| ifOutOctets | Output octets |

## Files Created

- `scan_results.json` - All discovered devices with details
- `snmp_data_{IP}.json` - SNMP data for each device
- `export_output_{IP}.txt` - RouterOS export configuration

## Troubleshooting

### No Devices Discovered
- Check if you're on the correct network
- Verify Nmap is installed: `sudo apt install nmap`
- Check if scan is running: Look for scan messages in console
- Try manual rescan: Click "🔄 Manual Rescan Now" button

### SSH Login Fails
- Verify SSH port is open (22 or 23)
- Check credentials are correct
- Ensure device allows SSH connections
- Check firewall settings
- Look at error messages in console

### SNMP Data Not Showing
- Verify SNMP is enabled on the device
- Check SNMP community string (default: "public")
- Ensure device supports SNMP
- For MikroTik: SNMP is automatically enabled via SSH
- Check console for SNMP error messages

### Port Scanning Fails
- Ensure you have sudo/root permissions
- Verify Nmap is installed: `sudo apt install nmap`
- Check if firewall is blocking scans
- Try scanning manually: `sudo nmap -sn 192.168.1.0/24`

## Requirements

### System Packages
```bash
sudo apt install nmap snmp snmp-mibs-downloader
```

### Python Packages
```bash
pip3 install python-nmap paramiko pysnmp requests tabulate
```

## Security Notes

⚠️ **Important**:
- This tool requires sudo/root access for network scanning
- SSH credentials are stored in memory (not saved to disk)
- SNMP community strings may be visible in logs
- Use only on networks you own or have permission to scan

## Example Workflow

1. **Start Netdiscover**:
   ```bash
   sudo python3 Netdiscover.py
   ```

2. **Open Dashboard**: http://localhost:8080/dashboard

3. **Wait for Discovery**: Devices appear in table

4. **Login to MikroTik Router**:
   - Find device with IP (e.g., 192.168.1.55)
   - Click "🔐 Login"
   - Enter username: `admin`
   - Enter password: `your_password`
   - Click "Submit"

5. **View SNMP Data**:
   - SNMP data appears in green box
   - Router configuration appears below
   - Data includes: CPU, memory, uptime, temperature

6. **Auto-Refresh**:
   - Dashboard refreshes every 30 seconds
   - Network rescans every 60 seconds
   - SNMP data is preserved during rescans

## Advanced Features

### Custom SNMP Community
Edit `run_snmpwalk()` function to change community string:
```python
def run_snmpwalk(ip, community="public"):  # Change "public" to your community
```

### Custom Port Range
Edit `detect_subnet()` function to scan different subnet:
```python
return "192.168.1.0/24"  # Change to your subnet
```

### Disable Auto-Rescan
Edit `main()` function to change rescan interval:
```python
time.sleep(60)  # Change 60 to desired seconds, or remove loop
```

## Support

For issues:
1. Check console output for error messages
2. Verify all dependencies are installed
3. Check network connectivity
4. Ensure proper permissions (sudo)
5. Review SNMP settings on target devices

