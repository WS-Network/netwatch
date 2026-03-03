"""
MikroTik SSH Connector
Connects to MikroTik devices via SSH, pulls configuration and system data.

Retrieves:
- Full RouterOS export (configuration)
- System resource info (CPU, memory, uptime, version)
- Interface list and status
- IP addresses / DHCP / DNS settings
- Firewall rules
- User list
- Service list
- Routing table
- Neighbor discovery info
- Wireless config (if applicable)
- Log entries
"""

import time
import re
import json
import os
import socket
from datetime import datetime

try:
    import paramiko
except ImportError:
    paramiko = None
    print("[!] paramiko not installed. Install with: pip install paramiko")


# Default credentials to try for MikroTik (admin with empty password is RouterOS default)
DEFAULT_CREDENTIALS = [
    ("admin", ""),
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "1234"),
]


class MikroTikConnector:
    """SSH-based connector for MikroTik RouterOS devices."""

    def __init__(self, ip, username=None, password=None, port=22, timeout=10, source_ip=None):
        self.ip = ip
        self.username = username
        self.password = password
        self.port = port
        self.timeout = timeout
        self.source_ip = source_ip
        self.client = None
        self.connected = False
        self.routeros_version = None

    def _make_sock(self):
        """Create a TCP socket, optionally bound to source_ip, connected to target."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        if self.source_ip:
            sock.bind((self.source_ip, 0))
        sock.connect((self.ip, self.port))
        return sock

    def connect(self):
        """Establish SSH connection to the device."""
        if paramiko is None:
            raise RuntimeError("paramiko is not installed")

        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        # If credentials are provided, use them directly
        if self.username is not None:
            try:
                sock = self._make_sock()
                self.client.connect(
                    self.ip,
                    port=self.port,
                    username=self.username,
                    password=self.password or "",
                    timeout=self.timeout,
                    allow_agent=False,
                    look_for_keys=False,
                    sock=sock,
                )
                self.connected = True
                # Verify the connection actually works with a test command
                try:
                    stdin, stdout, stderr = self.client.exec_command(
                        '/system identity print', timeout=5
                    )
                    out = stdout.read().decode('utf-8', errors='replace')
                    err_text = stderr.read().decode('utf-8', errors='replace')
                    if 'bad' in err_text.lower() or 'error' in err_text.lower():
                        print(f"[-] Connection to {self.ip} as {self.username}: auth accepted but command failed")
                        self.client.close()
                        self.connected = False
                        return False
                except Exception:
                    pass  # test failed but ssh connected — allow it
                print(f"[+] Connected to {self.ip} as {self.username}")
                return True
            except paramiko.AuthenticationException:
                print(f"[-] Authentication failed for {self.ip} with {self.username}")
                return False
            except Exception as e:
                print(f"[-] Connection failed to {self.ip}: {e}")
                return False

        # Try default credentials
        for user, passwd in DEFAULT_CREDENTIALS:
            try:
                sock = self._make_sock()
                self.client = paramiko.SSHClient()
                self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                self.client.connect(
                    self.ip,
                    port=self.port,
                    username=user,
                    password=passwd,
                    timeout=self.timeout,
                    allow_agent=False,
                    look_for_keys=False,
                    sock=sock,
                )
                self.connected = True
                self.username = user
                self.password = passwd
                passwd_display = passwd if passwd else "(empty)"
                print(f"[+] Connected to {self.ip} with {user}/{passwd_display}")
                return True
            except paramiko.AuthenticationException:
                continue
            except Exception as e:
                print(f"[-] Connection error to {self.ip}: {e}")
                return False

        print(f"[-] All default credentials failed for {self.ip}")
        return False

    def disconnect(self):
        """Close the SSH connection."""
        if self.client:
            try:
                self.client.close()
            except Exception:
                pass
            self.connected = False

    def execute_command(self, command, timeout=15):
        """Execute a RouterOS command and return the output."""
        if not self.connected or not self.client:
            raise RuntimeError("Not connected")

        try:
            stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
            
            # Collect output with timeout
            chunks = []
            end_time = time.time() + timeout
            while time.time() < end_time:
                if stdout.channel.recv_ready():
                    chunk = stdout.channel.recv(65536).decode(errors="ignore")
                    if chunk:
                        chunks.append(chunk)
                if stdout.channel.exit_status_ready():
                    # Read any remaining data
                    while stdout.channel.recv_ready():
                        chunk = stdout.channel.recv(65536).decode(errors="ignore")
                        if chunk:
                            chunks.append(chunk)
                    break
                time.sleep(0.1)

            return "".join(chunks).strip()
        except Exception as e:
            print(f"[!] Command failed on {self.ip}: {e}")
            return ""

    def get_full_export(self):
        """Get the full RouterOS configuration export."""
        print(f"[*] Exporting full configuration from {self.ip}...")
        output = self.execute_command("/export", timeout=30)
        if output:
            print(f"[+] Configuration exported ({len(output)} chars)")
        else:
            print(f"[!] Empty config export from {self.ip}")
        return output

    def get_system_resource(self):
        """Get system resource information."""
        return self.execute_command("/system resource print")

    def get_system_identity(self):
        """Get system identity (device name)."""
        return self.execute_command("/system identity print")

    def get_system_routerboard(self):
        """Get RouterBoard hardware info."""
        return self.execute_command("/system routerboard print")

    def get_interfaces(self):
        """Get all interfaces and their status."""
        return self.execute_command("/interface print detail")

    def get_ip_addresses(self):
        """Get IP address assignments."""
        return self.execute_command("/ip address print detail")

    def get_ip_routes(self):
        """Get routing table."""
        return self.execute_command("/ip route print detail")

    def get_firewall_filter(self):
        """Get firewall filter rules."""
        return self.execute_command("/ip firewall filter print detail")

    def get_firewall_nat(self):
        """Get NAT rules."""
        return self.execute_command("/ip firewall nat print detail")

    def get_firewall_mangle(self):
        """Get mangle rules."""
        return self.execute_command("/ip firewall mangle print detail")

    def get_dns_settings(self):
        """Get DNS configuration."""
        return self.execute_command("/ip dns print")

    def get_dhcp_server(self):
        """Get DHCP server config."""
        return self.execute_command("/ip dhcp-server print detail")

    def get_dhcp_networks(self):
        """Get DHCP networks/pools."""
        return self.execute_command("/ip dhcp-server network print detail")

    def get_ip_services(self):
        """Get enabled IP services."""
        return self.execute_command("/ip service print detail")

    def get_users(self):
        """Get user accounts."""
        return self.execute_command("/user print detail")

    def get_snmp_settings(self):
        """Get SNMP configuration."""
        return self.execute_command("/snmp print")

    def get_neighbors(self):
        """Get discovered neighbors."""
        return self.execute_command("/ip neighbor print detail")

    def get_wireless(self):
        """Get wireless configuration (if applicable)."""
        output = self.execute_command("/interface wireless print detail")
        if "no such command" in output.lower() or "bad command" in output.lower():
            return ""
        return output

    def get_wireless_security(self):
        """Get wireless security profiles."""
        output = self.execute_command("/interface wireless security-profiles print detail")
        if "no such command" in output.lower() or "bad command" in output.lower():
            return ""
        return output

    def get_bridge(self):
        """Get bridge configuration."""
        return self.execute_command("/interface bridge print detail")

    def get_bridge_ports(self):
        """Get bridge port assignments."""
        return self.execute_command("/interface bridge port print detail")

    def get_ip_pool(self):
        """Get IP pools."""
        return self.execute_command("/ip pool print detail")

    def get_system_logging(self):
        """Get logging configuration."""
        return self.execute_command("/system logging print detail")

    def get_system_ntp(self):
        """Get NTP client configuration."""
        return self.execute_command("/system ntp client print")

    def get_system_clock(self):
        """Get clock settings."""
        return self.execute_command("/system clock print")

    def get_system_packages(self):
        """Get installed packages and versions."""
        return self.execute_command("/system package print detail")

    def get_log_entries(self, count=50):
        """Get recent log entries."""
        return self.execute_command(f"/log print count={count}")

    def get_ip_firewall_connection_tracking(self):
        """Get connection tracking settings."""
        return self.execute_command("/ip firewall connection tracking print")

    def get_tool_bandwidth_server(self):
        """Get bandwidth-test server settings."""
        return self.execute_command("/tool bandwidth-server print")

    def get_ip_proxy(self):
        """Get proxy settings."""
        return self.execute_command("/ip proxy print")

    def get_ip_socks(self):
        """Get SOCKS proxy settings."""
        return self.execute_command("/ip socks print")

    def get_neighbor_discovery(self):
        """Get neighbor discovery settings."""
        output = self.execute_command("/ip neighbor discovery-settings print")
        if "no such command" in output.lower():
            output = self.execute_command("/ip neighbor discovery print")
        return output

    def get_mac_server(self):
        """Get MAC server settings."""
        return self.execute_command("/tool mac-server print")

    def get_mac_server_mac_winbox(self):
        """Get MAC Winbox settings."""
        return self.execute_command("/tool mac-server mac-winbox print")

    def collect_all_data(self):
        """Collect all configuration and system data from the device."""
        print(f"\n[*] Collecting comprehensive data from {self.ip}...")
        
        data = {
            "ip": self.ip,
            "collection_time": datetime.now().isoformat(),
            "credentials_used": {"username": self.username, "password": "***"},
            "raw": {},
            "export": "",
        }

        # Collect each section
        commands = {
            "export": self.get_full_export,
            "system_resource": self.get_system_resource,
            "system_identity": self.get_system_identity,
            "system_routerboard": self.get_system_routerboard,
            "interfaces": self.get_interfaces,
            "ip_addresses": self.get_ip_addresses,
            "ip_routes": self.get_ip_routes,
            "firewall_filter": self.get_firewall_filter,
            "firewall_nat": self.get_firewall_nat,
            "firewall_mangle": self.get_firewall_mangle,
            "dns_settings": self.get_dns_settings,
            "dhcp_server": self.get_dhcp_server,
            "dhcp_networks": self.get_dhcp_networks,
            "ip_services": self.get_ip_services,
            "users": self.get_users,
            "snmp_settings": self.get_snmp_settings,
            "neighbors": self.get_neighbors,
            "wireless": self.get_wireless,
            "wireless_security": self.get_wireless_security,
            "bridge": self.get_bridge,
            "bridge_ports": self.get_bridge_ports,
            "ip_pool": self.get_ip_pool,
            "system_logging": self.get_system_logging,
            "system_ntp": self.get_system_ntp,
            "system_clock": self.get_system_clock,
            "system_packages": self.get_system_packages,
            "log_entries": self.get_log_entries,
            "connection_tracking": self.get_ip_firewall_connection_tracking,
            "bandwidth_server": self.get_tool_bandwidth_server,
            "ip_proxy": self.get_ip_proxy,
            "ip_socks": self.get_ip_socks,
            "neighbor_discovery": self.get_neighbor_discovery,
            "mac_server": self.get_mac_server,
            "mac_server_winbox": self.get_mac_server_mac_winbox,
        }

        total = len(commands)
        for i, (name, func) in enumerate(commands.items(), 1):
            try:
                print(f"  [{i}/{total}] Collecting {name}...")
                result = func()
                if name == "export":
                    data["export"] = result
                else:
                    data["raw"][name] = result
            except Exception as e:
                data["raw"][name] = f"ERROR: {e}"
                print(f"  [!] Error collecting {name}: {e}")

        # Extract version from system_resource
        res = data["raw"].get("system_resource", "")
        ver_match = re.search(r"version:\s*(\S+)", res)
        if ver_match:
            data["routeros_version"] = ver_match.group(1)
            self.routeros_version = ver_match.group(1)

        # Extract identity
        identity = data["raw"].get("system_identity", "")
        name_match = re.search(r"name:\s*(.+)", identity)
        if name_match:
            data["device_name"] = name_match.group(1).strip()

        print(f"[+] Data collection complete for {self.ip}")
        return data

    def apply_command(self, command):
        """Apply a single RouterOS command (for fixes)."""
        print(f"[*] Applying: {command}")
        result = self.execute_command(command)
        if result:
            print(f"    Result: {result}")
        return result

    def apply_commands(self, commands):
        """Apply a list of RouterOS commands."""
        results = []
        for cmd in commands:
            result = self.apply_command(cmd)
            results.append({"command": cmd, "result": result})
            time.sleep(0.5)  # Small delay between commands
        return results


def save_device_data(data, output_dir):
    """Save collected device data to disk."""
    os.makedirs(output_dir, exist_ok=True)
    
    ip_safe = data["ip"].replace(".", "_")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    # Save full data as JSON
    json_file = os.path.join(output_dir, f"mikrotik_{ip_safe}_{timestamp}.json")
    with open(json_file, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    
    # Save export separately
    if data.get("export"):
        export_file = os.path.join(output_dir, f"export_{ip_safe}_{timestamp}.rsc")
        with open(export_file, "w", encoding="utf-8") as f:
            f.write(data["export"])
    
    # Save latest version
    latest_file = os.path.join(output_dir, f"mikrotik_{ip_safe}_latest.json")
    with open(latest_file, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    
    print(f"[*] Device data saved to {output_dir}")
    return json_file
