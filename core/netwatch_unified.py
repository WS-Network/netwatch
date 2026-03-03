#!/usr/bin/env python3
"""
Netwatch Unified - Terminal-Based Network Monitoring with API
- Everything runs in terminal with clear output
- Web dashboard for graphs only
- API endpoint for external integration
"""

import os
import sys
import time
import threading
import json
import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Organized file paths
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(SCRIPT_DIR)
OUTPUT_DIR = os.path.join(BASE_DIR, "output")
SCANS_DIR = os.path.join(OUTPUT_DIR, "scans")

# Create directories if they don't exist
for dir_path in [OUTPUT_DIR, SCANS_DIR]:
    os.makedirs(dir_path, exist_ok=True)

# Global state
scan_results = {
    'wifi_devices': [],
    'network_devices': [],
    'bad_frequencies': [],
    'interference_log': [],
    'snmp_data': {},
    'last_update': None
}

def clear_screen():
    """Clear terminal screen"""
    os.system('clear' if os.name != 'nt' else 'cls')

def print_header():
    """Print header"""
    print("\n" + "="*80)
    print(" " * 25 + "🔍 NETWATCH - Network Monitoring System")
    print("="*80)

def print_status(status_type, message, status="INFO"):
    """Print colored status message"""
    colors = {
        'INFO': '\033[94m',    # Blue
        'SUCCESS': '\033[92m', # Green
        'WARNING': '\033[93m', # Yellow
        'ERROR': '\033[91m',   # Red
        'RESET': '\033[0m'     # Reset
    }
    icons = {
        'INFO': 'ℹ️',
        'SUCCESS': '✅',
        'WARNING': '⚠️',
        'ERROR': '❌'
    }
    timestamp = datetime.datetime.now().strftime("%H:%M:%S")
    print(f"{colors.get(status, '')}[{timestamp}] {icons.get(status, '')} {status_type}: {message}{colors['RESET']}")

def display_dashboard():
    """Display unified terminal dashboard"""
    import datetime
    while True:
        try:
            clear_screen()
            print_header()
            
            # WiFi Scanner Status
            print("\n📡 WIFI SCANNER STATUS")
            print("-" * 80)
            wifi_count = len(scan_results.get('wifi_devices', []))
            bad_freq_count = len(scan_results.get('bad_frequencies', []))
            interference_log = scan_results.get('interference_log', [])
            interference_count = sum(1 for d in interference_log if d.get('interfering', False))
            
            print(f"  ✅ WiFi Devices Detected: {wifi_count}")
            print(f"  🔴 Bad Frequencies Found: {bad_freq_count}")
            print(f"  ⚠️  Interfering Devices: {interference_count}")
            
            if scan_results.get('bad_frequencies'):
                print("\n  🔴 Recent Bad Frequencies:")
                for bf in scan_results['bad_frequencies'][-5:]:  # Show last 5
                    freq = bf.get('freq', 'N/A')
                    signal = bf.get('signal', 'N/A')
                    reasons = ", ".join(bf.get('reasons', []))[:50]  # Limit length
                    print(f"    • {freq} MHz (Signal: {signal} dBm) - {reasons}")
            else:
                print("  ℹ️  No bad frequencies detected yet...")
            
            if wifi_count > 0:
                print("\n  📶 Recent WiFi Devices:")
                for dev in scan_results.get('wifi_devices', [])[-5:]:  # Show last 5
                    mac = dev.get('mac', 'N/A')
                    signal = dev.get('signal', 'N/A')
                    freq = dev.get('freq', 'N/A')
                    interfering = "🔴 YES" if dev.get('interfering', False) else "✅ NO"
                    print(f"    • MAC: {mac} | Signal: {signal} dBm | Freq: {freq} MHz | Interfering: {interfering}")
            
            # Network Discovery Status
            print("\n🔍 NETWORK DISCOVERY STATUS")
            print("-" * 80)
            net_devices = scan_results.get('network_devices', [])
            net_count = len(net_devices)
            ssh_count = sum(1 for d in net_devices if d.get('ssh_status') == 'connected')
            snmp_count = len([d for d in net_devices if d.get('snmp')])
            
            print(f"  ✅ Network Devices Found: {net_count}")
            print(f"  🔐 SSH Connected: {ssh_count}")
            print(f"  📊 SNMP Data Retrieved: {snmp_count}")
            
            if net_devices:
                print("\n  📱 Discovered Network Devices:")
                for dev in net_devices[:15]:  # Show first 15
                    ip = dev.get('ip', 'N/A')
                    mac = dev.get('mac', 'N/A')[:17]  # Limit MAC length
                    vendor = (dev.get('vendor', 'Unknown') or 'Unknown')[:20]  # Limit vendor length
                    ports = dev.get('ports', [])
                    ports_str = ', '.join(map(str, ports[:5])) if ports else 'None'
                    if len(ports) > 5:
                        ports_str += f" (+{len(ports)-5} more)"
                    
                    ssh_status = dev.get('ssh_status', 'not connected')
                    if ssh_status == 'connected':
                        status_icon = '✅'
                        status_color = '\033[92m'  # Green
                    elif ssh_status == 'failed':
                        status_icon = '❌'
                        status_color = '\033[91m'  # Red
                    else:
                        status_icon = '⚪'
                        status_color = '\033[93m'  # Yellow
                    
                    reset_color = '\033[0m'
                    print(f"    {status_icon} {ip:15s} | {mac:17s} | {vendor:20s} | Ports: {ports_str:20s} | SSH: {status_color}{ssh_status}{reset_color}")
                    
                    # Show SNMP data if available
                    if dev.get('snmp'):
                        snmp = dev['snmp']
                        sysname = snmp.get('sysName', 'N/A')
                        uptime = snmp.get('sysUpTime', 'N/A')
                        if sysname != 'N/A' or uptime != 'N/A':
                            print(f"      └─ SNMP: {sysname} | Uptime: {uptime}")
            else:
                print("  ℹ️  No network devices discovered yet. Scanning...")
            
            # Last Update
            last_update = scan_results.get('last_update')
            if last_update:
                try:
                    dt = datetime.datetime.fromisoformat(last_update.replace('Z', '+00:00'))
                    time_ago = datetime.datetime.now() - dt.replace(tzinfo=None)
                    seconds_ago = int(time_ago.total_seconds())
                    if seconds_ago < 60:
                        update_str = f"{seconds_ago} seconds ago"
                    else:
                        update_str = f"{seconds_ago // 60} minutes ago"
                    print(f"\n🕐 Last Update: {update_str}")
                except:
                    print(f"\n🕐 Last Update: {last_update}")
            else:
                print("\n🕐 Last Update: Never")
            
            print("\n" + "="*80)
            print("💡 API Endpoint: http://localhost:8080/api/scan | Web (Graphs): http://localhost:8080/dashboard")
            print("="*80)
            print("Press Ctrl+C to stop")
            print("="*80 + "\n")
            
        except Exception as e:
            print(f"\n[!] Dashboard error: {e}")
        
        time.sleep(5)  # Update every 5 seconds

def run_wifi_scanner():
    """Run WiFi Scanner and update global state"""
    try:
        import WifiScanner
        
        # Set environment variable to indicate unified mode
        os.environ['NETWATCH_UNIFIED'] = '1'
        
        # Disable web server in WifiScanner
        WifiScanner.start_web = lambda: None
        WifiScanner.http_ready.set()  # Set ready so it doesn't wait
        
        # Update bad frequencies and interference log periodically
        def update_wifi_data():
            while True:
                try:
                    if hasattr(WifiScanner, 'bad_frequencies'):
                        scan_results['bad_frequencies'] = WifiScanner.bad_frequencies.copy()
                    if hasattr(WifiScanner, 'interference_log'):
                        # Get unique devices
                        seen_macs = set()
                        unique_devices = []
                        for item in WifiScanner.interference_log[-100:]:
                            mac = item.get('mac', '')
                            if mac and mac not in seen_macs:
                                seen_macs.add(mac)
                                unique_devices.append(item)
                        scan_results['wifi_devices'] = unique_devices
                        scan_results['interference_log'] = WifiScanner.interference_log[-50:].copy()
                    scan_results['last_update'] = datetime.datetime.now().isoformat()
                except Exception as e:
                    pass
                time.sleep(3)
        
        threading.Thread(target=update_wifi_data, daemon=True).start()
        time.sleep(1)
        
        print_status("WIFI_SCANNER", "Starting WiFi Scanner...", "INFO")
        WifiScanner.main()
        
    except Exception as e:
        print_status("WIFI_SCANNER", f"Error: {e}", "ERROR")
        import traceback
        traceback.print_exc()

def run_netdiscover():
    """Run Network Discovery and update global state"""
    try:
        import Netdiscover
        
        # Set environment variable to indicate unified mode
        os.environ['NETWATCH_UNIFIED'] = '1'
        
        # Disable web server in Netdiscover
        Netdiscover.start_web = lambda: None
        Netdiscover.http_ready.set()  # Set ready so it doesn't wait
        
        # Update network devices periodically
        def update_network_data():
            while True:
                try:
                    scan_results['network_devices'] = Netdiscover.devices_cache.copy()
                    scan_results['last_update'] = datetime.datetime.now().isoformat()
                    
                    # Update SNMP data and SSH status
                    for dev in scan_results['network_devices']:
                        if dev.get('ip') in Netdiscover.credential_store:
                            cred_status = Netdiscover.credential_store[dev['ip']].get('status', '')
                            if 'OK' in cred_status or 'Auto-login' in cred_status:
                                dev['ssh_status'] = 'connected'
                            else:
                                dev['ssh_status'] = 'failed'
                        else:
                            dev['ssh_status'] = 'not connected'
                        
                        if dev.get('snmp'):
                            scan_results['snmp_data'][dev['ip']] = dev['snmp']
                except Exception as e:
                    pass
                time.sleep(5)
        
        threading.Thread(target=update_network_data, daemon=True).start()
        time.sleep(1)
        
        print_status("NETDISCOVER", "Starting Network Discovery...", "INFO")
        Netdiscover.main()
        
    except Exception as e:
        print_status("NETDISCOVER", f"Error: {e}", "ERROR")
        import traceback
        traceback.print_exc()

# API Server for external integration
class APIHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        
        if parsed.path == "/api/scan":
            # Return all scan results as JSON
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(json.dumps(scan_results, indent=2).encode())
        
        elif parsed.path == "/api/wifi":
            # Return WiFi scan results
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            wifi_data = {
                'devices': scan_results['wifi_devices'],
                'bad_frequencies': scan_results['bad_frequencies'],
                'interference': scan_results['interference_log']
            }
            self.wfile.write(json.dumps(wifi_data, indent=2).encode())
        
        elif parsed.path == "/api/network":
            # Return network discovery results
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            network_data = {
                'devices': scan_results['network_devices'],
                'snmp_data': scan_results['snmp_data']
            }
            self.wfile.write(json.dumps(network_data, indent=2).encode())
        
        elif parsed.path.startswith("/graph") or parsed.path.startswith("/dashboard"):
            # Redirect to simple graph dashboard
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            html = """
            <html><head><title>Netwatch - Graphs</title>
            <meta http-equiv='refresh' content='10'>
            <style>
            body { font-family: Arial; margin: 20px; background: #f5f5f5; }
            .container { max-width: 1200px; margin: 0 auto; background: white; padding: 20px; }
            h2 { color: #333; }
            img { max-width: 100%; border: 1px solid #ddd; }
            </style></head><body>
            <div class="container">
            <h2>📊 Netwatch - Graphs Only</h2>
            <p>All monitoring is done in terminal. This page shows graphs only.</p>
            <h3>Spectrum Heatmap</h3>
            <img src="/static/spectrum_heatmap.png" onerror="this.alt='Graph not available yet'; this.style.display='block';">
            <p><small>All monitoring data is in terminal. Use API endpoint: <a href="/api/scan">/api/scan</a></small></p>
            <p><small>Terminal shows all scan results. Use API endpoint for data: /api/scan</small></p>
            </div>
            </body></html>
            """
            self.wfile.write(html.encode())
        
        elif parsed.path.startswith("/static/"):
            # Serve static files (graphs) from output/static
            SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
            BASE_DIR = os.path.dirname(SCRIPT_DIR)
            STATIC_DIR = os.path.join(BASE_DIR, "output", "static")
            
            file_name = parsed.path.split("/")[-1]  # Get filename
            file_path = os.path.join(STATIC_DIR, file_name)
            
            if os.path.exists(file_path):
                self.send_response(200)
                if file_path.endswith('.png'):
                    self.send_header('Content-type', 'image/png')
                elif file_path.endswith('.json'):
                    self.send_header('Content-type', 'application/json')
                self.end_headers()
                with open(file_path, 'rb') as f:
                    self.wfile.write(f.read())
            else:
                self.send_response(404)
                self.end_headers()
        
        else:
            self.send_response(404)
            self.end_headers()

def start_api_server():
    """Start API server"""
    try:
        server = HTTPServer(('0.0.0.0', 8080), APIHandler)
        print_status("API_SERVER", "API server started at http://localhost:8080", "SUCCESS")
        print_status("API_SERVER", "API endpoints:", "INFO")
        print_status("API_SERVER", "  - GET /api/scan - All scan results", "INFO")
        print_status("API_SERVER", "  - GET /api/wifi - WiFi scan results", "INFO")
        print_status("API_SERVER", "  - GET /api/network - Network discovery results", "INFO")
        print_status("API_SERVER", "  - GET /dashboard - Simple graph dashboard", "INFO")
        server.serve_forever()
    except Exception as e:
        print_status("API_SERVER", f"Failed to start: {e}", "ERROR")

def main():
    """Main function"""
    clear_screen()
    print_header()
    print_status("SYSTEM", "Starting Netwatch Unified System...", "INFO")
    print_status("SYSTEM", "Terminal-based monitoring with API for external integration", "INFO")
    print_status("SYSTEM", "Features: WiFi Scan | Network Discovery | Bad Frequency Detection | Auto SSH Login", "INFO")
    
    # Check root
    if os.geteuid() != 0:
        print_status("SYSTEM", "WARNING: Not running as root. Some features may not work.", "WARNING")
        print_status("SYSTEM", "Run with: sudo python3 netwatch_unified.py", "WARNING")
        time.sleep(2)
    
    print_status("SYSTEM", "Initializing components...", "INFO")
    
    # Start API server in background
    api_thread = threading.Thread(target=start_api_server, daemon=True, name="API_Server")
    api_thread.start()
    time.sleep(1)
    
    # Start WiFi Scanner in background
    print_status("SYSTEM", "Starting WiFi Scanner...", "INFO")
    wifi_thread = threading.Thread(target=run_wifi_scanner, daemon=True, name="WifiScanner")
    wifi_thread.start()
    time.sleep(3)  # Give WiFi scanner time to initialize
    
    # Start Network Discovery in background
    print_status("SYSTEM", "Starting Network Discovery...", "INFO")
    netdiscover_thread = threading.Thread(target=run_netdiscover, daemon=True, name="Netdiscover")
    netdiscover_thread.start()
    time.sleep(3)  # Give network discovery time to do initial scan
    
    print_status("SYSTEM", "All components started. Showing dashboard...", "SUCCESS")
    time.sleep(2)
    
    # Start terminal dashboard
    try:
        display_dashboard()
    except KeyboardInterrupt:
        clear_screen()
        print_status("SYSTEM", "Shutting down Netwatch...", "INFO")
        print_status("SYSTEM", "Goodbye!", "INFO")
        sys.exit(0)
    except Exception as e:
        print_status("SYSTEM", f"Fatal error: {e}", "ERROR")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == '__main__':
    main()

