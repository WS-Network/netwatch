"""
MikroTik Live Monitor
======================
Maintains a persistent SSH connection and polls real-time system metrics,
interface traffic, DHCP leases, connection counts, and log entries.

Uses the same MikroTikConnector SSH layer — no external SNMP daemon needed.
Data is returned as structured dicts for SSE streaming.
"""

import re
import time
import threading
from datetime import datetime


class LiveMonitor:
    """Persistent poller for a single MikroTik device."""

    def __init__(self, connector):
        """
        Parameters
        ----------
        connector : MikroTikConnector
            An *already-connected* connector instance.
        """
        self.conn = connector
        self.ip = connector.ip
        self._prev_iface_bytes = {}     # for delta calculation
        self._prev_poll_time = None
        self._seen_logs = set()         # dedup log lines

    # ── helpers ────────────────────────────────────────────────────────────

    @staticmethod
    def _parse_kv(text):
        """Parse 'key: value' lines into a dict (handles RouterOS indented output)."""
        d = {}
        for line in text.splitlines():
            m = re.match(r"\s*([\w._-]+):\s*(.*)", line)
            if m:
                d[m.group(1).strip()] = m.group(2).strip()
        return d

    @staticmethod
    def _mem_to_bytes(s):
        """Convert RouterOS memory string like '21.7MiB' or '3972.0KiB' to int bytes."""
        s = s.strip()
        m = re.match(r"([\d.]+)\s*(KiB|MiB|GiB|TiB|B)?", s, re.IGNORECASE)
        if not m:
            try:
                return int(s)
            except (ValueError, TypeError):
                return 0
        val = float(m.group(1))
        unit = (m.group(2) or "B").lower()
        mult = {"b": 1, "kib": 1024, "mib": 1024**2, "gib": 1024**3, "tib": 1024**4}
        return int(val * mult.get(unit, 1))

    @staticmethod
    def _pct_to_int(s):
        """Parse '14%' -> 14."""
        m = re.match(r"(\d+)", s.strip())
        return int(m.group(1)) if m else 0

    @staticmethod
    def _freq_to_int(s):
        """Parse '600MHz' -> 600."""
        m = re.match(r"(\d+)", s.strip())
        return int(m.group(1)) if m else 0

    @staticmethod
    def _human_bytes(n):
        for u in ("B", "KB", "MB", "GB", "TB"):
            if abs(n) < 1024:
                return f"{n:.1f} {u}"
            n /= 1024
        return f"{n:.1f} PB"

    # ── individual pollers ─────────────────────────────────────────────────

    def poll_system_resource(self):
        """CPU load, memory, uptime, version, board name."""
        raw = self.conn.execute_command("/system resource print", timeout=5)
        if not raw:
            return None
        d = self._parse_kv(raw)

        total_mem = self._mem_to_bytes(d.get("total-memory", "0"))
        free_mem = self._mem_to_bytes(d.get("free-memory", "0"))
        used_mem = total_mem - free_mem
        mem_pct = (used_mem / total_mem * 100) if total_mem else 0

        total_hdd = self._mem_to_bytes(d.get("total-hdd-space", "0"))
        free_hdd = self._mem_to_bytes(d.get("free-hdd-space", "0"))
        used_hdd = total_hdd - free_hdd
        hdd_pct = (used_hdd / total_hdd * 100) if total_hdd else 0

        return {
            "cpu_load": self._pct_to_int(d.get("cpu-load", "0")),
            "cpu_count": int(d.get("cpu-count", "1")),
            "cpu_name": d.get("cpu", ""),
            "cpu_freq": self._freq_to_int(d.get("cpu-frequency", "0")),
            "total_memory": total_mem,
            "free_memory": free_mem,
            "used_memory": used_mem,
            "memory_pct": round(mem_pct, 1),
            "total_memory_h": self._human_bytes(total_mem),
            "used_memory_h": self._human_bytes(used_mem),
            "free_memory_h": self._human_bytes(free_mem),
            "total_hdd": total_hdd,
            "free_hdd": free_hdd,
            "hdd_pct": round(hdd_pct, 1),
            "uptime": d.get("uptime", ""),
            "version": d.get("version", ""),
            "board_name": d.get("board-name", ""),
            "architecture": d.get("architecture-name", ""),
            "build_time": d.get("build-time", ""),
            "factory_software": d.get("factory-software", ""),
        }

    def poll_identity(self):
        """Device identity/hostname."""
        raw = self.conn.execute_command("/system identity print", timeout=3)
        m = re.search(r"name:\s*(.+)", raw or "")
        return m.group(1).strip() if m else ""

    def poll_interfaces(self):
        """Interface list with real-time traffic stats from /interface print stats."""
        raw = self.conn.execute_command(
            "/interface print stats without-paging", timeout=5
        )
        if not raw:
            return []

        now = time.time()
        dt = (now - self._prev_poll_time) if self._prev_poll_time else None

        interfaces = []

        # Parse the table:
        # Columns: NAME, RX-BYTE, TX-BYTE, RX-PACKET, TX-PACKET, RX-DROP, TX-DROP, TX-QUEUE-DROP, RX-ERROR, TX-ERROR
        # 0 RS ether1   18 300 955  33 340 843     56 469     36 887        0  0  0  0  0

        lines = raw.replace("\r", "").split("\n")
        for line in lines:
            # Match lines starting with a number (row index)
            m = re.match(
                r"\s*(\d+)\s+(\S+)\s+(\S+)\s+"  # index, flags, name
                r"(.+)",                          # rest: numbers
                line,
            )
            if not m:
                continue

            flags = m.group(2)
            name = m.group(3)

            # Extract stat numbers from the rest of the line
            nums = self._extract_stat_numbers(m.group(4))

            rx_byte = nums[0] if len(nums) > 0 else 0
            tx_byte = nums[1] if len(nums) > 1 else 0
            rx_pkt  = nums[2] if len(nums) > 2 else 0
            tx_pkt  = nums[3] if len(nums) > 3 else 0
            rx_drop = nums[4] if len(nums) > 4 else 0
            tx_drop = nums[5] if len(nums) > 5 else 0
            tx_qdrop= nums[6] if len(nums) > 6 else 0
            rx_err  = nums[7] if len(nums) > 7 else 0
            tx_err  = nums[8] if len(nums) > 8 else 0

            # Compute rates from deltas
            prev = self._prev_iface_bytes.get(name, {})
            if dt and dt > 0.5 and prev:
                tx_rate = max(0, (tx_byte - prev.get("tx", tx_byte)) / dt)
                rx_rate = max(0, (rx_byte - prev.get("rx", rx_byte)) / dt)
                tx_pps = max(0, (tx_pkt - prev.get("tx_pkt", tx_pkt)) / dt)
                rx_pps = max(0, (rx_pkt - prev.get("rx_pkt", rx_pkt)) / dt)
            else:
                tx_rate = rx_rate = tx_pps = rx_pps = 0

            self._prev_iface_bytes[name] = {
                "tx": tx_byte, "rx": rx_byte,
                "tx_pkt": tx_pkt, "rx_pkt": rx_pkt,
            }

            running = "R" in flags

            interfaces.append({
                "name": name,
                "flags": flags,
                "running": running,
                "tx_byte": tx_byte,
                "rx_byte": rx_byte,
                "tx_rate": round(tx_rate),
                "rx_rate": round(rx_rate),
                "tx_rate_h": self._human_bytes(tx_rate) + "/s",
                "rx_rate_h": self._human_bytes(rx_rate) + "/s",
                "tx_pps": round(tx_pps),
                "rx_pps": round(rx_pps),
                "tx_error": tx_err,
                "rx_error": rx_err,
                "tx_drop": tx_drop,
                "rx_drop": rx_drop,
            })

        self._prev_poll_time = now
        return interfaces

    @staticmethod
    def _extract_stat_numbers(text):
        """
        Extract stat numbers from RouterOS table row.
        RouterOS formats large numbers with spaces: '18 300 955  33 340 843  ...'
        Column separator is 2+ spaces, internal digit groups use single space.
        """
        # Split by 2+ spaces (column separator)
        columns = re.split(r"\s{2,}", text.strip())
        nums = []
        for col in columns:
            col = col.strip()
            if not col:
                continue
            # Remove internal spaces in numbers: "18 300 955" -> "18300955"
            cleaned = col.replace(" ", "")
            try:
                nums.append(int(cleaned))
            except ValueError:
                for part in col.split():
                    try:
                        nums.append(int(part))
                    except ValueError:
                        pass
        return nums

    def poll_dhcp_leases(self):
        """Active DHCP leases."""
        raw = self.conn.execute_command(
            "/ip dhcp-server lease print detail without-paging", timeout=5
        )
        if not raw or "no such command" in raw.lower():
            return []

        leases = []
        for block in re.split(r"(?:\r?\n)\s*\d+\s+", "\n" + raw):
            if not block.strip():
                continue
            d = {}
            for m in re.finditer(r"([\w-]+)=(\"[^\"]*\"|[^\s]+)", block):
                d[m.group(1)] = m.group(2).strip('"')
            if d.get("address"):
                leases.append({
                    "address": d.get("address", ""),
                    "mac": d.get("mac-address", ""),
                    "hostname": d.get("host-name", ""),
                    "status": d.get("status", ""),
                    "server": d.get("server", ""),
                    "last_seen": d.get("last-seen", ""),
                    "expires_after": d.get("expires-after", ""),
                })
        return leases

    def poll_connections(self):
        """Firewall connection count."""
        count_raw = self.conn.execute_command(
            "/ip firewall connection print count-only", timeout=5
        )
        try:
            count = int(count_raw.strip())
        except (ValueError, TypeError):
            count = 0

        return {
            "active_connections": count,
        }

    def poll_logs(self, count=30):
        """Recent log entries."""
        raw = self.conn.execute_command("/log print", timeout=5)
        if not raw:
            return []

        entries = []
        for line in raw.strip().replace("\r", "").split("\n"):
            line = line.strip()
            if not line:
                continue

            # Format 1: "00:00:19 system,error,critical router was rebooted..."
            m = re.match(
                r"(\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)", line
            )
            if m:
                entries.append({
                    "time": m.group(1),
                    "topics": m.group(2),
                    "message": m.group(3),
                })
                continue

            # Format 2: "jan/01/2025 00:00:00 topic message"
            m2 = re.match(
                r"(\w{3}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)", line
            )
            if m2:
                entries.append({
                    "time": m2.group(1),
                    "topics": m2.group(2),
                    "message": m2.group(3),
                })

        # Return last N entries (newest at end)
        return entries[-count:]

    def poll_wireless_clients(self):
        """Wireless registration table (if device has wireless)."""
        raw = self.conn.execute_command(
            "/interface wireless registration-table print detail without-paging",
            timeout=5,
        )
        if not raw or "no such command" in raw.lower() or "bad command" in raw.lower():
            return None  # No wireless

        clients = []
        for block in re.split(r"(?:\r?\n)\s*\d+\s+", "\n" + raw):
            if not block.strip():
                continue
            d = {}
            for m in re.finditer(r"([\w-]+)=(\"[^\"]*\"|[^\s]+)", block):
                d[m.group(1)] = m.group(2).strip('"')
            if d.get("mac-address"):
                clients.append({
                    "mac": d.get("mac-address", ""),
                    "interface": d.get("interface", ""),
                    "signal": d.get("signal-strength", ""),
                    "tx_rate": d.get("tx-rate", ""),
                    "rx_rate": d.get("rx-rate", ""),
                    "uptime": d.get("uptime", ""),
                    "last_ip": d.get("last-ip", ""),
                })
        return clients

    def poll_arp_table(self):
        """ARP table — who's on the network."""
        raw = self.conn.execute_command(
            "/ip arp print without-paging", timeout=5
        )
        if not raw:
            return []

        entries = []
        for line in raw.replace("\r", "").split("\n"):
            # Column format: #  FLAGS  ADDRESS  MAC-ADDRESS  INTERFACE
            m = re.match(
                r"\s*\d+\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)",
                line,
            )
            if m:
                entries.append({
                    "flags": m.group(1),
                    "address": m.group(2),
                    "mac": m.group(3),
                    "interface": m.group(4),
                })
        return entries

    def poll_routes(self):
        """Active routes count."""
        raw = self.conn.execute_command(
            "/ip route print count-only", timeout=3
        )
        try:
            count = int(raw.strip())
        except (ValueError, TypeError):
            count = 0
        return {"total_routes": count}

    # ── full snapshot ─────────────────────────────────────────────────────

    def poll_all(self):
        """Collect a full snapshot of all live metrics."""
        ts = datetime.now().isoformat()
        data = {"timestamp": ts, "ip": self.ip}

        try:
            data["system"] = self.poll_system_resource() or {}
        except Exception as e:
            data["system"] = {"error": str(e)}

        try:
            data["identity"] = self.poll_identity()
        except Exception:
            data["identity"] = ""

        try:
            data["interfaces"] = self.poll_interfaces()
        except Exception as e:
            data["interfaces"] = []

        try:
            data["dhcp_leases"] = self.poll_dhcp_leases()
        except Exception:
            data["dhcp_leases"] = []

        try:
            data["connections"] = self.poll_connections()
        except Exception:
            data["connections"] = {}

        try:
            data["logs"] = self.poll_logs(count=30)
        except Exception:
            data["logs"] = []

        try:
            data["wireless_clients"] = self.poll_wireless_clients()
        except Exception:
            data["wireless_clients"] = None

        try:
            data["arp"] = self.poll_arp_table()
        except Exception:
            data["arp"] = []

        try:
            data["routes"] = self.poll_routes()
        except Exception:
            data["routes"] = {}

        return data


# ══════════════════════════════════════════════════════════════════════════
#   Monitor Manager — keeps track of active monitors per device
# ══════════════════════════════════════════════════════════════════════════

class MonitorManager:
    """Singleton-style manager for live device monitors (one per IP)."""

    def __init__(self):
        self._monitors = {}   # ip -> LiveMonitor
        self._connectors = {} # ip -> MikroTikConnector (kept alive)
        self._lock = threading.Lock()

    def get_monitor(self, ip):
        """Return existing LiveMonitor or None."""
        with self._lock:
            return self._monitors.get(ip)

    def start_monitor(self, ip, username, password, port=22,
                      source_ip=None):
        """Connect and create a LiveMonitor for a device."""
        from mikrotik.connector import MikroTikConnector

        with self._lock:
            if ip in self._monitors:
                mon = self._monitors[ip]
                if mon.conn.connected:
                    return mon
                # Dead connection — clean up
                self._monitors.pop(ip, None)
                old_conn = self._connectors.pop(ip, None)
                if old_conn:
                    try:
                        old_conn.disconnect()
                    except Exception:
                        pass

        connector = MikroTikConnector(
            ip, username=username, password=password,
            port=port, source_ip=source_ip,
        )
        if not connector.connect():
            return None

        mon = LiveMonitor(connector)
        with self._lock:
            self._monitors[ip] = mon
            self._connectors[ip] = connector
        return mon

    def stop_monitor(self, ip):
        """Disconnect and remove a monitor."""
        with self._lock:
            mon = self._monitors.pop(ip, None)
            conn = self._connectors.pop(ip, None)
        if conn:
            try:
                conn.disconnect()
            except Exception:
                pass

    def stop_all(self):
        with self._lock:
            ips = list(self._monitors.keys())
        for ip in ips:
            self.stop_monitor(ip)

    def list_active(self):
        with self._lock:
            return list(self._monitors.keys())


# Module-level singleton
_manager = None

def get_monitor_manager():
    global _manager
    if _manager is None:
        _manager = MonitorManager()
    return _manager
