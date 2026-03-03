"""
MikroTik Best-Practice Knowledge Base
Contains rules, recommendations, and documentation references for RouterOS configuration.

Each rule has:
- id: unique identifier
- category: security / performance / reliability / best-practice
- severity: critical / high / medium / low / info
- title: short description
- description: detailed explanation
- check: function that returns (is_issue, details_str)
- fix_commands: list of RouterOS commands to remedy the issue
- references: links to MikroTik documentation or best-practice guides
"""


def build_rules():
    """Return the complete list of MikroTik best-practice rules."""
    rules = []

    # =========================================================================
    # SECURITY RULES
    # =========================================================================

    rules.append({
        "id": "SEC-001",
        "category": "security",
        "severity": "critical",
        "title": "Default admin password is empty or weak",
        "description": (
            "The default 'admin' account on MikroTik devices ships with no password. "
            "Leaving it blank or using a trivially guessable password exposes the device "
            "to unauthorized access from anyone on the network or the internet."
        ),
        "check": _check_admin_password,
        "fix_commands": [],  # Cannot set password automatically - requires user input
        "fix_description": "Set a strong password: /user set admin password=YOUR_STRONG_PASSWORD",
        "references": ["https://help.mikrotik.com/docs/display/ROS/First+Time+Configuration"],
    })

    rules.append({
        "id": "SEC-002",
        "category": "security",
        "severity": "critical",
        "title": "No firewall input chain protection",
        "description": (
            "The device has no firewall rules in the 'input' chain, or the input chain "
            "does not end with a drop/reject rule. This means ALL traffic destined to the "
            "router itself is accepted, including management protocols from untrusted sources."
        ),
        "check": _check_input_chain,
        "fix_commands": [
            '/interface list add name=LAN comment="defconf"',
            '/interface list add name=WAN comment="defconf"',
            '/ip firewall filter add chain=input connection-state=established,related action=accept comment="defconf: accept established,related"',
            '/ip firewall filter add chain=input connection-state=invalid action=drop comment="defconf: drop invalid"',
            '/ip firewall filter add chain=input protocol=icmp action=accept comment="defconf: accept ICMP"',
            '/ip firewall filter add chain=input action=drop comment="defconf: drop all not from LAN" in-interface-list=!LAN',
        ],
        "fix_description": "Add standard input chain protection with established/related accept and final drop rule.",
        "references": ["https://help.mikrotik.com/docs/display/ROS/Building+Your+First+Firewall"],
    })

    rules.append({
        "id": "SEC-003",
        "category": "security",
        "severity": "critical",
        "title": "No firewall forward chain protection",
        "description": (
            "The forward chain has no drop/reject default policy. Without this, any device "
            "on the network can route traffic through the router without restriction."
        ),
        "check": _check_forward_chain,
        "fix_commands": [
            '/ip firewall filter add chain=forward connection-state=established,related action=accept comment="defconf: accept established,related"',
            '/ip firewall filter add chain=forward connection-state=invalid action=drop comment="defconf: drop invalid"',
            '/ip firewall filter add chain=forward action=drop connection-state=new connection-nat-state=!dstnat in-interface-list=WAN comment="defconf: drop all from WAN not DSTNATed"',
        ],
        "fix_description": "Add standard forward chain protection.",
        "references": ["https://help.mikrotik.com/docs/display/ROS/Building+Your+First+Firewall"],
    })

    rules.append({
        "id": "SEC-004",
        "category": "security",
        "severity": "high",
        "title": "DNS set as open resolver",
        "description": (
            "The router's DNS has 'allow-remote-requests=yes' enabled. If the router is "
            "reachable from the internet without firewall filtering, it can be abused for "
            "DNS amplification attacks."
        ),
        "check": _check_dns_open_resolver,
        "fix_commands": [],  # Fix depends on whether remote requests are needed for LAN
        "fix_description": (
            "If LAN clients don't need the router as DNS: /ip dns set allow-remote-requests=no\n"
            "If LAN clients DO use router DNS: ensure firewall blocks DNS (port 53) from WAN interface."
        ),
        "references": ["https://help.mikrotik.com/docs/display/ROS/DNS"],
    })

    rules.append({
        "id": "SEC-005",
        "category": "security",
        "severity": "high",
        "title": "Unnecessary services enabled (telnet, ftp, www, api)",
        "description": (
            "Services like Telnet, FTP, unencrypted HTTP, and API are enabled. These use "
            "plaintext protocols and increase the attack surface. Only SSH, Winbox, and "
            "HTTPS should be enabled in production."
        ),
        "check": _check_unnecessary_services,
        "fix_commands": [
            "/ip service disable telnet",
            "/ip service disable ftp",
            "/ip service disable www",
            "/ip service disable api",
            "/ip service disable api-ssl",
        ],
        "fix_description": "Disable telnet, ftp, www, api, api-ssl. Keep only ssh and winbox.",
        "references": ["https://help.mikrotik.com/docs/display/ROS/Services"],
    })

    rules.append({
        "id": "SEC-006",
        "category": "security",
        "severity": "high",
        "title": "Bandwidth-test server enabled",
        "description": (
            "The bandwidth-test server is enabled. This can be abused by attackers to "
            "consume bandwidth and CPU resources on the router."
        ),
        "check": _check_bandwidth_server,
        "fix_commands": ["/tool bandwidth-server set enabled=no"],
        "fix_description": "Disable the bandwidth-test server.",
        "references": ["https://help.mikrotik.com/docs/display/ROS/Bandwidth+Test"],
    })

    rules.append({
        "id": "SEC-007",
        "category": "security",
        "severity": "medium",
        "title": "SOCKS proxy enabled",
        "description": (
            "The SOCKS proxy is enabled. If not intentionally configured with access control, "
            "it can be used as an open proxy by attackers."
        ),
        "check": _check_socks_proxy,
        "fix_commands": ["/ip socks set enabled=no"],
        "fix_description": "Disable SOCKS proxy unless explicitly needed.",
        "references": ["https://help.mikrotik.com/docs/display/ROS/SOCKS"],
    })

    rules.append({
        "id": "SEC-008",
        "category": "security",
        "severity": "medium",
        "title": "Web proxy enabled",
        "description": (
            "The web proxy is enabled. If not carefully configured, it can allow unauthorized "
            "users to relay traffic through the router."
        ),
        "check": _check_web_proxy,
        "fix_commands": ["/ip proxy set enabled=no"],
        "fix_description": "Disable web proxy unless explicitly needed with proper ACLs.",
        "references": ["https://help.mikrotik.com/docs/display/ROS/Web+Proxy"],
    })

    rules.append({
        "id": "SEC-009",
        "category": "security",
        "severity": "medium",
        "title": "SNMP using default 'public' community string",
        "description": (
            "SNMP is enabled with the default 'public' community string. This allows "
            "anyone to read device information (and potentially write if configured)."
        ),
        "check": _check_snmp_community,
        "fix_commands": [],  # Requires user to set their own community name
        "fix_description": "Change SNMP community: /snmp community set public name=YOUR_SECRET_COMMUNITY",
        "references": ["https://help.mikrotik.com/docs/display/ROS/SNMP"],
    })

    rules.append({
        "id": "SEC-010",
        "category": "security",
        "severity": "medium",
        "title": "MAC-based access enabled on WAN interfaces",
        "description": (
            "MAC-Telnet and/or MAC-Winbox server is enabled. If active on WAN-facing "
            "interfaces, it allows discovery and management from Layer 2 neighbors."
        ),
        "check": _check_mac_server,
        "fix_commands": [
            '/tool mac-server set allowed-interface-list=LAN',
            '/tool mac-server mac-winbox set allowed-interface-list=LAN',
        ],
        "fix_description": "Restrict MAC server to LAN interface list only.",
        "references": ["https://help.mikrotik.com/docs/display/ROS/MAC+Server"],
    })

    rules.append({
        "id": "SEC-011",
        "category": "security",
        "severity": "medium",
        "title": "Neighbor discovery enabled on all interfaces",
        "description": (
            "MikroTik Neighbor Discovery Protocol (MNDP) and CDP are broadcasting device "
            "information on all interfaces, including WAN. This leaks device info to external networks."
        ),
        "check": _check_neighbor_discovery,
        "fix_commands": [
            '/ip neighbor discovery-settings set discover-interface-list=LAN',
        ],
        "fix_description": "Restrict neighbor discovery to LAN interfaces only.",
        "references": ["https://help.mikrotik.com/docs/display/ROS/Neighbor+Discovery"],
    })

    # =========================================================================
    # RELIABILITY / BEST PRACTICE RULES
    # =========================================================================

    rules.append({
        "id": "REL-001",
        "category": "reliability",
        "severity": "high",
        "title": "No NTP client configured",
        "description": (
            "The NTP client is not enabled. Without proper time synchronization, logs "
            "have inaccurate timestamps, certificates may fail validation, and scheduled "
            "tasks won't run at the correct time."
        ),
        "check": _check_ntp,
        "fix_commands": [
            '/system ntp client set enabled=yes servers=0.pool.ntp.org,1.pool.ntp.org',
        ],
        "fix_description": "Enable NTP client with public NTP servers.",
        "references": ["https://help.mikrotik.com/docs/display/ROS/NTP"],
    })

    rules.append({
        "id": "REL-002",
        "category": "reliability",
        "severity": "medium",
        "title": "Insufficient logging configuration",
        "description": (
            "The device has fewer than 3 logging rules configured. Proper logging is essential "
            "for troubleshooting and security monitoring."
        ),
        "check": _check_logging,
        "fix_commands": [],
        "fix_description": "Add logging rules for critical topics: /system logging add topics=error,critical action=memory",
        "references": ["https://help.mikrotik.com/docs/display/ROS/Log"],
    })

    rules.append({
        "id": "REL-003",
        "category": "reliability",
        "severity": "medium",
        "title": "No default route configured",
        "description": (
            "No default route (0.0.0.0/0) is present in the routing table. "
            "Without a default route, the device cannot reach the internet."
        ),
        "check": _check_default_route,
        "fix_commands": [],
        "fix_description": "Add a default route: /ip route add dst-address=0.0.0.0/0 gateway=YOUR_GATEWAY",
        "references": ["https://help.mikrotik.com/docs/display/ROS/IP+Routing"],
    })

    rules.append({
        "id": "REL-004",
        "category": "reliability",
        "severity": "low",
        "title": "High CPU load detected",
        "description": (
            "The CPU load is above 80%. This may indicate misconfiguration, "
            "attack traffic, or insufficient hardware for the current load."
        ),
        "check": _check_cpu_load,
        "fix_commands": [],
        "fix_description": "Investigate CPU-heavy processes with /tool profile. Consider offloading or upgrading.",
        "references": ["https://help.mikrotik.com/docs/display/ROS/Profiler"],
    })

    rules.append({
        "id": "REL-005",
        "category": "reliability",
        "severity": "low",
        "title": "Low free memory",
        "description": (
            "Free memory is below 20% of total memory. The router may become unstable "
            "or unable to handle traffic spikes."
        ),
        "check": _check_memory,
        "fix_commands": [],
        "fix_description": "Check for memory-hungry features (large firewall rules, extensive queues). Consider upgrading RAM.",
        "references": ["https://help.mikrotik.com/docs/display/ROS/Resource"],
    })

    # =========================================================================
    # PERFORMANCE RULES
    # =========================================================================

    rules.append({
        "id": "PERF-001",
        "category": "performance",
        "severity": "medium",
        "title": "Connection tracking not using fasttrack",
        "description": (
            "The firewall doesn't have a fasttrack rule for established/related connections. "
            "Fasttrack significantly improves throughput by bypassing firewall, NAT, "
            "and other packet processing for established connections."
        ),
        "check": _check_fasttrack,
        "fix_commands": [
            '/ip firewall filter add chain=forward action=fasttrack-connection connection-state=established,related comment="defconf: fasttrack"',
        ],
        "fix_description": "Add fasttrack rule before other forward chain rules.",
        "references": ["https://help.mikrotik.com/docs/display/ROS/IP+Fastpath"],
    })

    rules.append({
        "id": "PERF-002",
        "category": "performance",
        "severity": "low",
        "title": "No masquerade NAT rule for internet access",
        "description": (
            "No masquerade or src-nat rule found. LAN clients may not have internet access "
            "through this router if it's the gateway."
        ),
        "check": _check_masquerade,
        "fix_commands": [],
        "fix_description": "Add masquerade: /ip firewall nat add chain=srcnat action=masquerade out-interface=WAN_INTERFACE",
        "references": ["https://help.mikrotik.com/docs/display/ROS/NAT"],
    })

    # =========================================================================
    # WIRELESS-SPECIFIC RULES
    # =========================================================================

    rules.append({
        "id": "WIFI-001",
        "category": "security",
        "severity": "critical",
        "title": "Wireless security profile uses WEP or no encryption",
        "description": (
            "A wireless security profile is using WEP encryption or no encryption at all. "
            "WEP is trivially broken and provides no real security. Use WPA2 or WPA3."
        ),
        "check": _check_wireless_encryption,
        "fix_commands": [],
        "fix_description": "Update wireless security profile to WPA2/WPA3-PSK with AES.",
        "references": ["https://help.mikrotik.com/docs/display/ROS/Wireless+Interface"],
    })

    return rules


# =============================================================================
# CHECK FUNCTIONS
# Each returns (is_issue: bool, details: str)
# =============================================================================

def _check_admin_password(features, parsed_export, raw_data):
    """Check if admin password appears to be empty or default."""
    # We can't directly check the password, but we can check:
    # 1. If we connected with empty/default password (from connector data)
    # 2. If the user list shows admin without password
    users_text = raw_data.get("users", "")
    if "admin" in users_text.lower():
        # If we successfully connected with admin/"" or admin/admin, the password is weak
        creds = raw_data.get("_credentials_used", {})
        used_pass = creds.get("password", "UNKNOWN")
        if used_pass in ("", "admin", "password", "1234"):
            return True, f"Admin account accessible with trivial password: '{used_pass or '(empty)'}'"
    return False, "Admin password appears to be non-default (could not verify strength)"


def _check_input_chain(features, parsed_export, raw_data):
    fw = parsed_export.get("/ip firewall filter", [])
    input_rules = [r for r in fw if r.get("chain") == "input"]
    if not input_rules:
        return True, "No firewall rules in the input chain. The router accepts ALL inbound traffic."
    has_drop = any(r.get("action") in ("drop", "reject") for r in input_rules)
    if not has_drop:
        return True, f"Input chain has {len(input_rules)} rules but no drop/reject rule. Traffic not matching any rule is accepted."
    return False, f"Input chain has {len(input_rules)} rules with drop/reject policy."


def _check_forward_chain(features, parsed_export, raw_data):
    fw = parsed_export.get("/ip firewall filter", [])
    forward_rules = [r for r in fw if r.get("chain") == "forward"]
    if not forward_rules:
        return True, "No firewall rules in the forward chain."
    has_drop = any(r.get("action") in ("drop", "reject") for r in forward_rules)
    if not has_drop:
        return True, f"Forward chain has {len(forward_rules)} rules but no drop/reject rule."
    return False, f"Forward chain has {len(forward_rules)} rules with drop/reject policy."


def _check_dns_open_resolver(features, parsed_export, raw_data):
    if features.get("dns_allow_remote"):
        return True, "DNS allow-remote-requests is enabled. If accessible from WAN, this is an open resolver."
    return False, "DNS remote requests are disabled."


def _check_unnecessary_services(features, parsed_export, raw_data):
    insecure = []
    if features.get("telnet_enabled"):
        insecure.append("telnet")
    if features.get("ftp_enabled"):
        insecure.append("ftp")
    if features.get("www_enabled"):
        insecure.append("www (HTTP)")
    if features.get("api_enabled"):
        insecure.append("api (unencrypted)")
    if insecure:
        return True, f"Insecure services enabled: {', '.join(insecure)}"
    return False, "No unnecessary insecure services detected."


def _check_bandwidth_server(features, parsed_export, raw_data):
    if features.get("bandwidth_server_enabled"):
        return True, "Bandwidth-test server is enabled."
    return False, "Bandwidth-test server is disabled."


def _check_socks_proxy(features, parsed_export, raw_data):
    if features.get("socks_enabled"):
        return True, "SOCKS proxy is enabled."
    return False, "SOCKS proxy is disabled."


def _check_web_proxy(features, parsed_export, raw_data):
    if features.get("proxy_enabled"):
        return True, "Web proxy is enabled."
    return False, "Web proxy is disabled."


def _check_snmp_community(features, parsed_export, raw_data):
    snmp_text = raw_data.get("snmp_settings", "")
    if features.get("snmp_enabled"):
        if "public" in snmp_text.lower():
            return True, "SNMP is enabled with default 'public' community string."
        return False, "SNMP is enabled with a custom community string."
    return False, "SNMP is disabled."


def _check_mac_server(features, parsed_export, raw_data):
    mac_text = raw_data.get("mac_server", "")
    mac_winbox_text = raw_data.get("mac_server_winbox", "")
    combined = (mac_text + mac_winbox_text).lower()
    if "all" in combined:
        return True, "MAC server/MAC-Winbox is allowed on all interfaces (should be LAN only)."
    return False, "MAC server appears to be restricted."


def _check_neighbor_discovery(features, parsed_export, raw_data):
    nd_text = raw_data.get("neighbor_discovery", "")
    if "all" in nd_text.lower() or "discover-interface-list" not in nd_text.lower():
        return True, "Neighbor discovery may be broadcasting on all interfaces including WAN."
    return False, "Neighbor discovery appears to be restricted."


def _check_ntp(features, parsed_export, raw_data):
    if not features.get("ntp_enabled"):
        return True, "NTP client is not enabled. System time may be inaccurate."
    return False, "NTP client is enabled."


def _check_logging(features, parsed_export, raw_data):
    count = features.get("logging_rule_count", 0)
    if count < 3:
        return True, f"Only {count} logging rules configured. Consider adding rules for critical events."
    return False, f"{count} logging rules configured."


def _check_default_route(features, parsed_export, raw_data):
    if not features.get("has_default_route"):
        return True, "No default route (0.0.0.0/0) found in routing table."
    return False, "Default route is present."


def _check_cpu_load(features, parsed_export, raw_data):
    load = features.get("cpu_load_pct", 0)
    if load > 80:
        return True, f"CPU load is {load}% (threshold: 80%)."
    return False, f"CPU load is {load}%."


def _check_memory(features, parsed_export, raw_data):
    total = features.get("total_memory_mb", 0)
    free = features.get("free_memory_mb", 0)
    if total > 0:
        pct = (free / total) * 100
        if pct < 20:
            return True, f"Free memory: {free}MB / {total}MB ({pct:.0f}% free)."
        return False, f"Free memory: {free}MB / {total}MB ({pct:.0f}% free)."
    return False, "Could not determine memory usage."


def _check_fasttrack(features, parsed_export, raw_data):
    fw = parsed_export.get("/ip firewall filter", [])
    has_ft = any(r.get("action") == "fasttrack-connection" for r in fw)
    if not has_ft:
        return True, "No fasttrack rule found. Fasttrack significantly improves throughput for established connections."
    return False, "Fasttrack rule is configured."


def _check_masquerade(features, parsed_export, raw_data):
    nat = parsed_export.get("/ip firewall nat", [])
    has_masq = any(r.get("action") in ("masquerade", "src-nat") for r in nat)
    if not has_masq and features.get("has_default_route"):
        return True, "No masquerade/src-nat rule found but a default route exists. LAN may lack internet access."
    return False, "NAT masquerade/src-nat is configured."


def _check_wireless_encryption(features, parsed_export, raw_data):
    ws_text = raw_data.get("wireless_security", "")
    if not ws_text or not features.get("has_wireless"):
        return False, "No wireless interfaces detected."
    ws_lower = ws_text.lower()
    if "wep" in ws_lower:
        return True, "Wireless security profile uses WEP encryption (insecure)."
    if "mode=none" in ws_lower:
        return True, "Wireless security profile has no encryption (open network)."
    return False, "Wireless security appears adequate."


# =============================================================================
# INTENT INFERENCE RULES
# =============================================================================

SETUP_INTENT_PATTERNS = {
    "home_router": {
        "indicators": ["has_dhcp_server", "has_masquerade", "has_wireless"],
        "description": (
            "a home/small-office router providing internet access to local devices via "
            "NAT masquerade, DHCP address assignment, and possibly wireless connectivity"
        ),
    },
    "enterprise_gateway": {
        "indicators": ["firewall_rule_count_high", "multiple_subnets", "has_vpn"],
        "description": (
            "an enterprise gateway managing multiple network segments with advanced "
            "firewall policies, VPN connectivity, and traffic management"
        ),
    },
    "wireless_ap": {
        "indicators": ["has_wireless", "is_bridge", "no_nat"],
        "description": (
            "a wireless access point bridging wireless clients to a wired network "
            "without performing routing or NAT"
        ),
    },
    "switch": {
        "indicators": ["is_bridge", "many_bridge_ports", "no_ip_routing"],
        "description": (
            "a managed switch using bridge configuration to connect multiple ports, "
            "potentially with VLAN support"
        ),
    },
    "default_unconfigured": {
        "indicators": ["minimal_firewall", "no_custom_services", "default_identity"],
        "description": (
            "a device that appears to be in or near its default factory configuration "
            "with minimal customization"
        ),
    },
}


def infer_setup_intent(features, parsed_export, raw_data):
    """
    Infer what the network setup is trying to accomplish based on device configuration.
    Returns (intent_name, confidence_pct, description).
    """
    scores = {}

    # Home router detection
    score = 0
    if features.get("has_dhcp_server"):
        score += 30
    if features.get("has_masquerade") or features.get("nat_rule_count", 0) > 0:
        score += 30
    if features.get("has_wireless"):
        score += 20
    if features.get("has_default_route"):
        score += 10
    if features.get("firewall_rule_count", 0) < 20:
        score += 10
    scores["home_router"] = score

    # Enterprise gateway
    score = 0
    if features.get("firewall_rule_count", 0) > 20:
        score += 30
    if features.get("ip_address_count", 0) > 3:
        score += 25
    if features.get("route_count", 0) > 5:
        score += 20
    if features.get("user_count", 0) > 2:
        score += 15
    if features.get("ntp_enabled"):
        score += 10
    scores["enterprise_gateway"] = score

    # Wireless AP
    score = 0
    if features.get("has_wireless"):
        score += 40
    bridge_text = raw_data.get("bridge", "")
    if bridge_text and "name=" in bridge_text:
        score += 30
    if not features.get("has_masquerade") and features.get("nat_rule_count", 0) == 0:
        score += 20
    if features.get("ip_address_count", 0) <= 2:
        score += 10
    scores["wireless_ap"] = score

    # Switch
    score = 0
    bridge_ports = raw_data.get("bridge_ports", "")
    if bridge_text and "name=" in bridge_text:
        score += 30
    if bridge_ports and bridge_ports.count("interface=") > 3:
        score += 30
    if not features.get("has_masquerade"):
        score += 15
    if features.get("firewall_rule_count", 0) == 0:
        score += 15
    if not features.get("has_wireless"):
        score += 10
    scores["switch"] = score

    # Default unconfigured
    score = 0
    if features.get("firewall_rule_count", 0) == 0:
        score += 25
    if features.get("nat_rule_count", 0) == 0:
        score += 20
    if not features.get("has_dhcp_server"):
        score += 15
    identity = raw_data.get("system_identity", "").lower()
    if "mikrotik" in identity or not identity.strip():
        score += 20
    if features.get("user_count", 0) <= 1:
        score += 10
    if features.get("interface_count", 0) <= 5:
        score += 10
    scores["default_unconfigured"] = score

    # Pick the best match
    best = max(scores, key=scores.get)
    confidence = min(scores[best], 100)

    description = SETUP_INTENT_PATTERNS.get(best, {}).get("description", "unknown purpose")

    return best, confidence, description
