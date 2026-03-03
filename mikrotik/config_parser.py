"""
MikroTik Configuration Parser
Parses RouterOS export and command outputs into structured data.

Turns raw text config into analyzable Python dictionaries.
"""

import re
from collections import defaultdict


def parse_export(export_text):
    """
    Parse a RouterOS /export output into structured sections.
    
    Returns a dict of section_name -> list of entries (each entry is a dict).
    Example:
        {
            "/ip firewall filter": [
                {"chain": "input", "action": "accept", "protocol": "icmp", ...},
                ...
            ],
            "/ip address": [
                {"address": "192.168.1.1/24", "interface": "ether1", ...},
                ...
            ],
        }
    """
    if not export_text:
        return {}

    sections = {}
    current_section = None
    current_entries = []
    current_entry_lines = []

    for line in export_text.splitlines():
        stripped = line.strip()

        # Skip comments and empty lines
        if not stripped or stripped.startswith("#"):
            continue

        # New section (starts with /)
        if stripped.startswith("/"):
            # Save previous section
            if current_section is not None:
                if current_entry_lines:
                    entry = _parse_entry_lines(current_entry_lines)
                    if entry:
                        current_entries.append(entry)
                sections[current_section] = current_entries

            # Parse section header - may contain "add", "set", etc on same line
            parts = stripped.split(None, 1)
            section_path = parts[0]
            remainder = parts[1] if len(parts) > 1 else ""

            # Check if section has a command keyword
            # e.g., "/ip firewall filter add chain=input ..."
            # The section is "/ip firewall filter"
            cmd_keywords = ["add", "set", "enable", "disable", "remove"]
            tokens = stripped.split()
            section_tokens = []
            cmd_start = None
            for i, token in enumerate(tokens):
                if token in cmd_keywords:
                    cmd_start = i
                    break
                section_tokens.append(token)

            current_section = " ".join(section_tokens)
            current_entries = []
            current_entry_lines = []

            if cmd_start is not None:
                current_entry_lines = [" ".join(tokens[cmd_start:])]

        elif stripped.startswith("add ") or stripped.startswith("set "):
            # New entry in current section
            if current_entry_lines:
                entry = _parse_entry_lines(current_entry_lines)
                if entry:
                    current_entries.append(entry)
            current_entry_lines = [stripped]

        elif stripped.startswith("\\"):
            # Continuation line
            current_entry_lines.append(stripped[1:].strip())

        else:
            # Continuation of current entry
            current_entry_lines.append(stripped)

    # Save last section
    if current_section is not None:
        if current_entry_lines:
            entry = _parse_entry_lines(current_entry_lines)
            if entry:
                current_entries.append(entry)
        sections[current_section] = current_entries

    return sections


def _parse_entry_lines(lines):
    """Parse lines of a single entry into key=value dict."""
    full_line = " ".join(lines)
    entry = {}

    # Remove 'add' or 'set' prefix
    for prefix in ["add ", "set "]:
        if full_line.startswith(prefix):
            entry["_command"] = prefix.strip()
            full_line = full_line[len(prefix):]
            break

    # Parse key=value pairs (handling quoted values)
    # RouterOS uses key=value or key="value with spaces"
    i = 0
    while i < len(full_line):
        # Skip whitespace
        while i < len(full_line) and full_line[i] == " ":
            i += 1
        if i >= len(full_line):
            break

        # Find key
        key_start = i
        while i < len(full_line) and full_line[i] not in ("=", " "):
            i += 1

        if i >= len(full_line) or full_line[i] == " ":
            # Flag-style argument (no value)
            key = full_line[key_start:i]
            if key and not key.startswith("\\"):
                entry[key] = True
            continue

        key = full_line[key_start:i]
        i += 1  # skip '='

        if i >= len(full_line):
            entry[key] = ""
            break

        # Parse value
        if full_line[i] == '"':
            # Quoted value
            i += 1
            val_start = i
            while i < len(full_line) and full_line[i] != '"':
                if full_line[i] == "\\" and i + 1 < len(full_line):
                    i += 2
                else:
                    i += 1
            value = full_line[val_start:i]
            if i < len(full_line):
                i += 1  # skip closing quote
        else:
            # Unquoted value
            val_start = i
            while i < len(full_line) and full_line[i] != " ":
                i += 1
            value = full_line[val_start:i]

        entry[key] = value

    return entry


def parse_detail_output(text):
    """
    Parse RouterOS 'print detail' output into list of dicts.
    
    Format:
      Flags: ...
       0   name="ether1" ...
           key=value key=value
       1   name="ether2" ...
    """
    if not text:
        return []

    entries = []
    current_entry = {}
    
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("Flags:") or stripped.startswith("Columns:"):
            continue

        # Check if this is a new numbered entry (handles flags like X, D, I between number and data)
        num_match = re.match(r"^\s*(\d+)\s+([A-Z,; ]*)\s*(.*)", line)
        if num_match and num_match.group(3):
            if current_entry:
                entries.append(current_entry)
            flags_str = num_match.group(2).strip()
            current_entry = {"_index": int(num_match.group(1))}
            if "X" in flags_str or "D" in flags_str:
                current_entry["_flagged_disabled"] = True
            kvtext = num_match.group(3)
        else:
            kvtext = stripped

        # Parse key=value pairs from this line
        pairs = _extract_kv_pairs(kvtext)
        current_entry.update(pairs)

    if current_entry:
        entries.append(current_entry)

    return entries


def _extract_kv_pairs(text):
    """Extract key=value pairs from a RouterOS detail line."""
    pairs = {}
    i = 0
    while i < len(text):
        while i < len(text) and text[i] == " ":
            i += 1
        if i >= len(text):
            break

        key_start = i
        while i < len(text) and text[i] not in ("=", " "):
            i += 1

        if i >= len(text) or text[i] == " ":
            flag = text[key_start:i]
            if flag:
                pairs[flag] = True
            continue

        key = text[key_start:i]
        i += 1

        if i >= len(text):
            pairs[key] = ""
            break

        if text[i] == '"':
            i += 1
            val_start = i
            while i < len(text) and text[i] != '"':
                if text[i] == "\\" and i + 1 < len(text):
                    i += 2
                else:
                    i += 1
            pairs[key] = text[val_start:i]
            if i < len(text):
                i += 1
        else:
            val_start = i
            while i < len(text) and text[i] != " ":
                i += 1
            pairs[key] = text[val_start:i]

    return pairs


def parse_simple_print(text):
    """Parse simple key: value output (like /system resource print)."""
    result = {}
    if not text:
        return result
    for line in text.splitlines():
        match = re.match(r"\s*([a-zA-Z\-_ ]+):\s*(.*)", line)
        if match:
            key = match.group(1).strip().replace(" ", "_").replace("-", "_").lower()
            value = match.group(2).strip()
            result[key] = value
    return result


def extract_config_features(parsed_export, raw_data):
    """
    Extract numerical/categorical features from parsed config for ML model input.
    
    Returns a flat dict of features suitable for ML model consumption.
    """
    features = {}

    # Parse system resource
    sys_res = parse_simple_print(raw_data.get("system_resource", ""))
    features["cpu_count"] = _safe_int(sys_res.get("cpu_count", "1"))
    features["total_memory_mb"] = _parse_memory(sys_res.get("total_memory", "0"))
    features["free_memory_mb"] = _parse_memory(sys_res.get("free_memory", "0"))
    features["cpu_load_pct"] = _safe_int(sys_res.get("cpu_load", "0").replace("%", ""))
    features["uptime_seconds"] = _parse_uptime(sys_res.get("uptime", ""))
    features["routeros_version"] = sys_res.get("version", "unknown")

    # Firewall features
    fw_rules = parsed_export.get("/ip firewall filter", [])
    features["firewall_rule_count"] = len(fw_rules)
    features["has_input_chain"] = any(r.get("chain") == "input" for r in fw_rules)
    features["has_forward_chain"] = any(r.get("chain") == "forward" for r in fw_rules)
    features["has_drop_rule"] = any(r.get("action") == "drop" for r in fw_rules)
    features["has_reject_rule"] = any(r.get("action") == "reject" for r in fw_rules)
    features["input_accept_count"] = sum(
        1 for r in fw_rules if r.get("chain") == "input" and r.get("action") == "accept"
    )
    features["input_drop_count"] = sum(
        1 for r in fw_rules if r.get("chain") == "input" and r.get("action") == "drop"
    )
    features["forward_drop_count"] = sum(
        1 for r in fw_rules if r.get("chain") == "forward" and r.get("action") == "drop"
    )

    # NAT features
    nat_rules = parsed_export.get("/ip firewall nat", [])
    features["nat_rule_count"] = len(nat_rules)
    features["has_masquerade"] = any(r.get("action") == "masquerade" for r in nat_rules)
    features["has_dst_nat"] = any(r.get("action") == "dst-nat" for r in nat_rules)
    features["dst_nat_count"] = sum(1 for r in nat_rules if r.get("action") == "dst-nat")

    # Service features
    services_text = raw_data.get("ip_services", "")
    services = parse_detail_output(services_text)
    features["total_services"] = len(services)
    features["enabled_services"] = sum(
        1 for s in services
        if not _ros_bool(s.get("disabled", "no")) and not s.get("_flagged_disabled")
    )
    all_service_names = [s.get("name", "") for s in services]
    features["telnet_enabled"] = _is_service_enabled("telnet", services)
    features["ftp_enabled"] = _is_service_enabled("ftp", services)
    features["www_enabled"] = _is_service_enabled("www", services)
    features["api_enabled"] = _is_service_enabled("api", services)
    features["ssh_enabled"] = _is_service_enabled("ssh", services)
    features["winbox_enabled"] = _is_service_enabled("winbox", services)

    # User features
    users_text = raw_data.get("users", "")
    users = parse_detail_output(users_text)
    features["user_count"] = len(users)
    features["has_admin_user"] = any(u.get("name") == "admin" for u in users)
    features["admin_has_full_group"] = any(
        u.get("name") == "admin" and u.get("group") == "full" for u in users
    )

    # DNS features
    dns_text = raw_data.get("dns_settings", "")
    dns = parse_simple_print(dns_text)
    features["dns_allow_remote"] = dns.get("allow_remote_requests", "no").lower() in (
        "yes", "true"
    )
    features["has_dns_servers"] = bool(dns.get("servers", ""))

    # DHCP features
    dhcp_text = raw_data.get("dhcp_server", "")
    features["has_dhcp_server"] = bool(dhcp_text and "name=" in dhcp_text)

    # Interface count
    ifaces_text = raw_data.get("interfaces", "")
    ifaces = parse_detail_output(ifaces_text)
    features["interface_count"] = len(ifaces)
    features["running_interfaces"] = sum(1 for i in ifaces if "running" in str(i).lower())

    # SNMP features
    snmp_text = raw_data.get("snmp_settings", "")
    snmp = parse_simple_print(snmp_text)
    features["snmp_enabled"] = snmp.get("enabled", "no").lower() in ("yes", "true")

    # Bandwidth test server
    bw_text = raw_data.get("bandwidth_server", "")
    bw = parse_simple_print(bw_text)
    features["bandwidth_server_enabled"] = bw.get("enabled", "no").lower() in ("yes", "true")

    # Proxy
    proxy_text = raw_data.get("ip_proxy", "")
    proxy = parse_simple_print(proxy_text)
    features["proxy_enabled"] = proxy.get("enabled", "no").lower() in ("yes", "true")

    # SOCKS
    socks_text = raw_data.get("ip_socks", "")
    socks = parse_simple_print(socks_text)
    features["socks_enabled"] = socks.get("enabled", "no").lower() in ("yes", "true")

    # Wireless
    wireless_text = raw_data.get("wireless", "")
    features["has_wireless"] = bool(wireless_text and "name=" in wireless_text)

    # IP address count
    ip_text = raw_data.get("ip_addresses", "")
    ip_addrs = parse_detail_output(ip_text)
    features["ip_address_count"] = len(ip_addrs)

    # Route count
    routes_text = raw_data.get("ip_routes", "")
    routes = parse_detail_output(routes_text)
    features["route_count"] = len(routes)
    features["has_default_route"] = any(
        r.get("dst-address", "") == "0.0.0.0/0" for r in routes
    )

    # NTP configuration
    ntp_text = raw_data.get("system_ntp", "")
    ntp = parse_simple_print(ntp_text)
    features["ntp_enabled"] = ntp.get("enabled", "no").lower() in ("yes", "true")

    # Logging
    logging_text = raw_data.get("system_logging", "")
    logging_entries = parse_detail_output(logging_text)
    features["logging_rule_count"] = len(logging_entries)

    return features


def extract_features_from_export_only(export_text):
    """
    Extract ML features from a RouterOS /export text alone, without
    separate command outputs.  Used for offline config imports.
    
    Returns a flat dict of numeric features matching FEATURE_NAMES.
    """
    parsed = parse_export(export_text)
    features = {}

    # ── Firewall ──────────────────────────────────────────────────
    fw = parsed.get("/ip firewall filter", [])
    features["firewall_rule_count"] = len(fw)
    features["has_input_chain"] = int(any(r.get("chain") == "input" for r in fw))
    features["has_forward_chain"] = int(any(r.get("chain") == "forward" for r in fw))
    features["has_drop_rule"] = int(any(r.get("action") == "drop" for r in fw))
    features["has_reject_rule"] = int(any(r.get("action") == "reject" for r in fw))
    features["input_accept_count"] = sum(
        1 for r in fw if r.get("chain") == "input" and r.get("action") == "accept"
    )
    features["input_drop_count"] = sum(
        1 for r in fw if r.get("chain") == "input" and r.get("action") == "drop"
    )
    features["forward_drop_count"] = sum(
        1 for r in fw if r.get("chain") == "forward" and r.get("action") == "drop"
    )

    # ── NAT ───────────────────────────────────────────────────────
    nat = parsed.get("/ip firewall nat", [])
    features["nat_rule_count"] = len(nat)
    features["has_masquerade"] = int(any(r.get("action") == "masquerade" for r in nat))
    features["has_dst_nat"] = int(any(r.get("action") == "dst-nat" for r in nat))
    features["dst_nat_count"] = sum(1 for r in nat if r.get("action") == "dst-nat")

    # ── Services ──────────────────────────────────────────────────
    svc = parsed.get("/ip service", [])
    svc_names = {s.get("name", ""): s for s in svc}
    features["total_services"] = len(svc) if svc else 7
    disabled_count = sum(1 for s in svc if s.get("disabled") in ("yes", "true", True))
    features["enabled_services"] = features["total_services"] - disabled_count
    for sname in ("telnet", "ftp", "www", "api", "ssh", "winbox"):
        if sname in svc_names:
            features[f"{sname}_enabled"] = int(svc_names[sname].get("disabled", "no") not in ("yes", "true", True))
        else:
            features[f"{sname}_enabled"] = 1  # default enabled if not in export

    # ── Users ─────────────────────────────────────────────────────
    users = parsed.get("/user", [])
    features["user_count"] = max(len(users), 1)
    features["has_admin_user"] = int(any(u.get("name") == "admin" for u in users)) if users else 1

    # ── DNS ───────────────────────────────────────────────────────
    dns = parsed.get("/ip dns", [])
    if dns:
        d = dns[0] if isinstance(dns, list) else dns
        features["dns_allow_remote"] = int(d.get("allow-remote-requests", "no") in ("yes", "true", True))
    else:
        features["dns_allow_remote"] = 0

    # ── DHCP ──────────────────────────────────────────────────────
    dhcp = parsed.get("/ip dhcp-server", [])
    features["has_dhcp_server"] = int(bool(dhcp))

    # ── Interfaces ────────────────────────────────────────────────
    ifaces = set()
    for section_name, entries in parsed.items():
        if "interface" in section_name.lower():
            for e in entries:
                name = e.get("name", "")
                if name:
                    ifaces.add(name)
    features["interface_count"] = max(len(ifaces), 1)
    features["running_interfaces"] = features["interface_count"]

    # ── SNMP ──────────────────────────────────────────────────────
    snmp = parsed.get("/snmp", [])
    features["snmp_enabled"] = int(any(s.get("enabled") in ("yes", "true", True) for s in snmp)) if snmp else 0

    # ── Bandwidth server ──────────────────────────────────────────
    bw = parsed.get("/tool bandwidth-server", [])
    features["bandwidth_server_enabled"] = 1  # default
    if bw:
        features["bandwidth_server_enabled"] = int(bw[0].get("enabled", "yes") not in ("no", "false"))

    # ── Proxy & SOCKS ─────────────────────────────────────────────
    proxy = parsed.get("/ip proxy", [])
    features["proxy_enabled"] = int(any(p.get("enabled") in ("yes", "true", True) for p in proxy)) if proxy else 0
    socks = parsed.get("/ip socks", [])
    features["socks_enabled"] = int(any(s.get("enabled") in ("yes", "true", True) for s in socks)) if socks else 0

    # ── Wireless ──────────────────────────────────────────────────
    wl = parsed.get("/interface wireless", [])
    features["has_wireless"] = int(bool(wl))

    # ── IP addresses ──────────────────────────────────────────────
    ips = parsed.get("/ip address", [])
    features["ip_address_count"] = max(len(ips), 1)

    # ── Routes ────────────────────────────────────────────────────
    routes = parsed.get("/ip route", [])
    features["route_count"] = len(routes)
    features["has_default_route"] = int(any(r.get("dst-address") == "0.0.0.0/0" for r in routes))

    # ── NTP ───────────────────────────────────────────────────────
    ntp = parsed.get("/system ntp client", [])
    features["ntp_enabled"] = 0
    if ntp:
        features["ntp_enabled"] = int(ntp[0].get("enabled", "no") in ("yes", "true", True))

    # ── Logging ───────────────────────────────────────────────────
    logs = parsed.get("/system logging", [])
    features["logging_rule_count"] = len(logs)

    # ── System resources (unknown from export, use reasonable defaults)
    features["cpu_load_pct"] = 0
    features["total_memory_mb"] = 128
    features["free_memory_mb"] = 64

    return features


def _ros_bool(val, default=False):
    """Convert RouterOS boolean value (string or bool) to Python bool."""
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.lower() in ("yes", "true")
    return default


def _is_service_enabled(service_name, services_list):
    """Check if a specific service is enabled."""
    for s in services_list:
        if s.get("name", "").lower() == service_name.lower():
            if _ros_bool(s.get("disabled", "no")):
                return False
            if s.get("_flagged_disabled"):
                return False
            return True
    return False


def _safe_int(val):
    """Safely convert to int."""
    try:
        return int(re.sub(r"[^\d]", "", str(val)))
    except (ValueError, TypeError):
        return 0


def _parse_memory(val):
    """Parse memory string like '256.0MiB' to MB."""
    if not val:
        return 0
    match = re.search(r"([\d.]+)\s*(MiB|MB|GiB|GB|KiB|KB)?", str(val), re.IGNORECASE)
    if match:
        num = float(match.group(1))
        unit = (match.group(2) or "").upper()
        if "G" in unit:
            return int(num * 1024)
        elif "K" in unit:
            return int(num / 1024)
        return int(num)
    return 0


def _parse_uptime(val):
    """Parse uptime string like '5d23h45m10s' to seconds."""
    if not val:
        return 0
    total = 0
    weeks = re.search(r"(\d+)w", val)
    days = re.search(r"(\d+)d", val)
    hours = re.search(r"(\d+)h", val)
    minutes = re.search(r"(\d+)m", val)
    seconds = re.search(r"(\d+)s", val)
    if weeks:
        total += int(weeks.group(1)) * 7 * 86400
    if days:
        total += int(days.group(1)) * 86400
    if hours:
        total += int(hours.group(1)) * 3600
    if minutes:
        total += int(minutes.group(1)) * 60
    if seconds:
        total += int(seconds.group(1))
    return total
