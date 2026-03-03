"""
MikroTik Network Scanner
Discovers MikroTik devices on the local network.
Windows & Linux compatible.

Discovery methods:
1. ARP scan to find all devices on subnet
2. Port fingerprinting (8291=Winbox, 8728/8729=API, 22=SSH, 80=WebFig)
3. MAC vendor prefix matching (MikroTik OUI prefixes)
4. Banner grabbing on SSH/HTTP to confirm RouterOS
"""

import socket
import struct
import threading
import ipaddress
import os
import platform
import re
import json
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# MikroTik MAC OUI prefixes (first 3 bytes)
MIKROTIK_OUI_PREFIXES = [
    "00:0c:42", "2c:c8:1b", "4c:5e:0c", "48:8f:5a", "48:a9:8a",
    "64:d1:54", "6c:3b:6b", "74:4d:28", "b8:69:f4", "c4:ad:34",
    "cc:2d:e0", "d4:01:c3", "d4:ca:6d", "dc:2c:6e", "e4:8d:8c",
    "18:fd:74", "08:55:31", "72:4d:7e", "78:9a:18", "b0:69:72",
]

# Ports that indicate MikroTik
MIKROTIK_PORTS = {
    8291: "Winbox",
    8728: "RouterOS API",
    8729: "RouterOS API-SSL",
    22: "SSH",
    23: "Telnet",
    80: "HTTP/WebFig",
    443: "HTTPS/WebFig",
    161: "SNMP",
}

# Key ports to check for MikroTik identification
FINGERPRINT_PORTS = [8291, 8728, 8729, 22, 80, 443, 23]


def get_local_ip():
    """Get the local IP address of this machine (cross-platform)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "192.168.1.1"


def get_subnet(local_ip, prefix_len=24):
    """Derive the subnet from local IP."""
    network = ipaddress.IPv4Network(f"{local_ip}/{prefix_len}", strict=False)
    return network


def get_arp_table():
    """Read the OS ARP table (cross-platform)."""
    entries = {}
    try:
        if platform.system() == "Windows":
            output = os.popen("arp -a").read()
            # Windows format: 192.168.1.1   00-0c-42-xx-xx-xx   dynamic
            for line in output.splitlines():
                match = re.search(
                    r"(\d+\.\d+\.\d+\.\d+)\s+([\da-fA-F]{2}[:-][\da-fA-F]{2}[:-][\da-fA-F]{2}[:-][\da-fA-F]{2}[:-][\da-fA-F]{2}[:-][\da-fA-F]{2})",
                    line,
                )
                if match:
                    ip = match.group(1)
                    mac = match.group(2).replace("-", ":").lower()
                    entries[ip] = mac
        else:
            output = os.popen("arp -an 2>/dev/null || ip neigh show 2>/dev/null").read()
            for line in output.splitlines():
                match = re.search(
                    r"(\d+\.\d+\.\d+\.\d+).*?([\da-fA-F]{2}:[\da-fA-F]{2}:[\da-fA-F]{2}:[\da-fA-F]{2}:[\da-fA-F]{2}:[\da-fA-F]{2})",
                    line,
                )
                if match:
                    ip = match.group(1)
                    mac = match.group(2).lower()
                    entries[ip] = mac
    except Exception as e:
        print(f"[!] Error reading ARP table: {e}")
    return entries


def is_mikrotik_mac(mac):
    """Check if MAC address belongs to MikroTik OUI range."""
    if not mac:
        return False
    mac_prefix = mac[:8].lower()
    return mac_prefix in MIKROTIK_OUI_PREFIXES


def check_port(ip, port, timeout=1.5):
    """Check if a TCP port is open on a host."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except Exception:
        return False


def grab_ssh_banner(ip, timeout=3):
    """Grab SSH banner to identify RouterOS."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, 22))
        banner = sock.recv(256).decode(errors="ignore").strip()
        sock.close()
        return banner
    except Exception:
        return ""


def grab_http_banner(ip, port=80, timeout=3):
    """Make a simple HTTP request to identify WebFig/RouterOS."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        request = f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n"
        sock.sendall(request.encode())
        response = sock.recv(2048).decode(errors="ignore")
        sock.close()
        return response
    except Exception:
        return ""


def ping_host(ip, timeout=1):
    """Ping a host to check if it's alive (cross-platform)."""
    try:
        if platform.system() == "Windows":
            cmd = f"ping -n 1 -w {timeout * 1000} {ip}"
        else:
            cmd = f"ping -c 1 -W {timeout} {ip}"
        result = os.popen(cmd + " 2>&1").read()
        return "ttl=" in result.lower() or "TTL=" in result
    except Exception:
        return False


def scan_host(ip, arp_table=None):
    """Scan a single host for MikroTik indicators."""
    ip_str = str(ip)
    result = {
        "ip": ip_str,
        "mac": "",
        "is_alive": False,
        "is_mikrotik": False,
        "mikrotik_confidence": 0,  # 0-100
        "open_ports": {},
        "ssh_banner": "",
        "http_banner_snippet": "",
        "routeros_version": "",
        "identification_methods": [],
    }

    # Check ARP table first
    if arp_table and ip_str in arp_table:
        result["mac"] = arp_table[ip_str]
        result["is_alive"] = True
        if is_mikrotik_mac(result["mac"]):
            result["mikrotik_confidence"] += 40
            result["identification_methods"].append("MAC OUI match")

    # Quick port check for Winbox (8291) - strongest MikroTik indicator
    if check_port(ip_str, 8291, timeout=1.0):
        result["is_alive"] = True
        result["open_ports"][8291] = "Winbox"
        result["mikrotik_confidence"] += 50
        result["identification_methods"].append("Winbox port 8291 open")

    # If no sign of life yet, do a quick TCP check on common ports
    if not result["is_alive"]:
        for port in [22, 80, 8291]:
            if check_port(ip_str, port, timeout=0.8):
                result["is_alive"] = True
                break

    if not result["is_alive"]:
        return result

    # Check remaining fingerprint ports
    for port in FINGERPRINT_PORTS:
        if port == 8291 and port in result["open_ports"]:
            continue  # Already checked
        if check_port(ip_str, port, timeout=1.0):
            result["open_ports"][port] = MIKROTIK_PORTS.get(port, "Unknown")
            if port in (8728, 8729):
                result["mikrotik_confidence"] += 30
                result["identification_methods"].append(f"RouterOS API port {port} open")

    # SSH banner grab
    if 22 in result["open_ports"]:
        banner = grab_ssh_banner(ip_str)
        result["ssh_banner"] = banner
        if "mikrotik" in banner.lower() or "routeros" in banner.lower():
            result["mikrotik_confidence"] += 30
            result["identification_methods"].append("SSH banner contains MikroTik/RouterOS")
            # Try to extract version
            ver_match = re.search(r"RouterOS[/ ]*v?(\d+\.\d+[\.\d]*)", banner, re.IGNORECASE)
            if not ver_match:
                ver_match = re.search(r"ROSSSH[- ]*(\d+\.\d+[\.\d]*)", banner, re.IGNORECASE)
            if ver_match:
                result["routeros_version"] = ver_match.group(1)

    # HTTP banner grab
    if 80 in result["open_ports"]:
        http_resp = grab_http_banner(ip_str)
        result["http_banner_snippet"] = http_resp[:500]
        if "mikrotik" in http_resp.lower() or "routeros" in http_resp.lower() or "webfig" in http_resp.lower():
            result["mikrotik_confidence"] += 25
            result["identification_methods"].append("HTTP response contains MikroTik/RouterOS")
            ver_match = re.search(r"RouterOS v?(\d+\.\d+[\.\d]*)", http_resp, re.IGNORECASE)
            if ver_match:
                result["routeros_version"] = ver_match.group(1)

    # Cap confidence at 100
    result["mikrotik_confidence"] = min(result["mikrotik_confidence"], 100)
    result["is_mikrotik"] = result["mikrotik_confidence"] >= 40

    return result


def discover_mikrotik_devices(subnet=None, max_workers=50, progress_callback=None):
    """
    Scan the local network and return a list of discovered MikroTik devices.
    
    Args:
        subnet: Optional subnet to scan (e.g., "192.168.1.0/24"). Auto-detected if None.
        max_workers: Number of parallel scanning threads.
        progress_callback: Optional callable(scanned, total, current_ip) for progress updates.
    
    Returns:
        List of device dicts with MikroTik identification info.
    """
    local_ip = get_local_ip()
    if subnet is None:
        network = get_subnet(local_ip)
    else:
        network = ipaddress.IPv4Network(subnet, strict=False)

    hosts = list(network.hosts())
    total = len(hosts)
    
    print(f"[*] Local IP: {local_ip}")
    print(f"[*] Scanning subnet: {network} ({total} hosts)")
    print(f"[*] Using {max_workers} parallel workers")

    # Pre-populate ARP table by pinging a few hosts to warm it up
    print("[*] Warming up ARP table...")
    arp_table = get_arp_table()

    # If ARP table is sparse, do a quick broadcast ping
    if len(arp_table) < 5:
        if platform.system() == "Windows":
            broadcast = str(network.broadcast_address)
            os.popen(f"ping -n 1 -w 500 {broadcast}").read()
        time.sleep(1)
        arp_table = get_arp_table()

    print(f"[*] ARP table has {len(arp_table)} entries")

    # Scan all hosts in parallel
    all_results = []
    mikrotik_devices = []
    scanned = 0

    print(f"[*] Scanning {total} hosts for MikroTik devices...")

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_ip = {
            executor.submit(scan_host, ip, arp_table): ip for ip in hosts
        }
        for future in as_completed(future_to_ip):
            scanned += 1
            try:
                result = future.result()
                if result["is_alive"]:
                    all_results.append(result)
                    if result["is_mikrotik"]:
                        mikrotik_devices.append(result)
                        print(
                            f"  [+] MikroTik found: {result['ip']} "
                            f"(confidence: {result['mikrotik_confidence']}%, "
                            f"methods: {', '.join(result['identification_methods'])})"
                        )
                if progress_callback:
                    progress_callback(scanned, total, str(future_to_ip[future]))
                elif scanned % 25 == 0 or scanned == total:
                    print(f"  [{scanned}/{total}] hosts scanned...")
            except Exception as e:
                pass

    print(f"\n[*] Scan complete: {len(all_results)} alive hosts, {len(mikrotik_devices)} MikroTik devices")
    
    return mikrotik_devices, all_results


def save_scan_results(mikrotik_devices, all_devices, output_dir):
    """Save scan results to JSON files."""
    os.makedirs(output_dir, exist_ok=True)
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    mikrotik_file = os.path.join(output_dir, f"mikrotik_devices_{timestamp}.json")
    with open(mikrotik_file, "w") as f:
        json.dump(mikrotik_devices, f, indent=2)
    
    all_file = os.path.join(output_dir, f"all_devices_{timestamp}.json")
    with open(all_file, "w") as f:
        json.dump(all_devices, f, indent=2)
    
    # Also save latest
    latest_mikrotik = os.path.join(output_dir, "mikrotik_devices_latest.json")
    with open(latest_mikrotik, "w") as f:
        json.dump(mikrotik_devices, f, indent=2)
    
    print(f"[*] Scan results saved to {output_dir}")
    return mikrotik_file, all_file


if __name__ == "__main__":
    print("=" * 60)
    print("  MikroTik Network Scanner")
    print("=" * 60)
    
    devices, all_hosts = discover_mikrotik_devices()
    
    if devices:
        print(f"\n{'=' * 60}")
        print(f"  Found {len(devices)} MikroTik device(s):")
        print(f"{'=' * 60}")
        for d in devices:
            print(f"  IP: {d['ip']}")
            print(f"    MAC: {d['mac'] or 'N/A'}")
            print(f"    Confidence: {d['mikrotik_confidence']}%")
            print(f"    Open Ports: {d['open_ports']}")
            print(f"    RouterOS Version: {d['routeros_version'] or 'Unknown'}")
            print(f"    SSH Banner: {d['ssh_banner'][:80] if d['ssh_banner'] else 'N/A'}")
            print()
    else:
        print("\n[!] No MikroTik devices found on the network.")
