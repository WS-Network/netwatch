"""
MikroTik Chat Engine — Comprehensive Natural-Language Configuration Assistant
=============================================================================

Maps user messages to RouterOS commands.  Covers:
  • All 19 knowledge-base security / reliability / performance rules
  • Broad command categories: IP addressing, DHCP, DNS, routing, firewall,
    NAT, VPN (WireGuard, L2TP, IPSec, PPTP), VLAN, bridge, queues / QoS,
    wireless / CAPsMAN, system identity / clock / users / packages,
    interface management, SNMP, certificates, hotspot, and more.
  • "Describe my device" — infers the setup intent and explains configuration
  • Use-case setup profiles: home_router, enterprise_gateway, wireless_ap,
    managed_switch, vpn_server — generates a full set of configuration commands.

Public API consumed by webapp/app.py:
  process_chat_message(msg, device_analysis=None)
  build_commands_from_form(rule_id, values)
  describe_device(device_analysis)
  build_setup_profile(profile_name, params, device_analysis=None)
  list_setup_profiles()
"""

import re

# ═══════════════════════════════════════════════════════════════════════════
#  INTENT LIST — keyword patterns → handler actions
# ═══════════════════════════════════════════════════════════════════════════
# Each intent has:
#   keywords  : list of regex patterns (matched against lowered message)
#   rule_ids  : KB rule IDs to include in the plan (may be empty)
#   handler   : (optional) a function name to call for custom logic
#   message   : response preamble

INTENTS = [
    # ── KB Security rules ────────────────────────────────────────────────
    {
        "keywords": [r"\bpassword\b", r"\bcredential", r"\badmin pass"],
        "rule_ids": ["SEC-001"],
        "message": "I'll help you change the admin password.",
    },
    {
        "keywords": [r"\binput chain\b", r"\bprotect.*input\b", r"\bblock.*input"],
        "rule_ids": ["SEC-002"],
        "message": "I'll set up input chain firewall protection.",
    },
    {
        "keywords": [r"\bforward chain\b", r"\bprotect.*forward\b"],
        "rule_ids": ["SEC-003"],
        "message": "I'll set up forward chain firewall protection.",
    },
    {
        "keywords": [r"\bdns.*resolv", r"\bopen.*resolv", r"\bremote.*request"],
        "rule_ids": ["SEC-004"],
        "message": "I'll help configure DNS resolver settings.",
    },
    {
        "keywords": [
            r"\bdisable.*(telnet|ftp|www|api|service)",
            r"\b(telnet|ftp)\b.*\b(off|disable|stop|remove)\b",
            r"\bunnecessary.*service",
            r"\binsecure.*service",
        ],
        "rule_ids": ["SEC-005"],
        "message": "I'll disable unnecessary insecure services.",
    },
    {
        "keywords": [r"\bbandwidth.*(test|server)\b"],
        "rule_ids": ["SEC-006"],
        "message": "I'll disable the bandwidth-test server.",
    },
    {
        "keywords": [r"\bsocks\b"],
        "rule_ids": ["SEC-007"],
        "message": "I'll disable the SOCKS proxy.",
    },
    {
        "keywords": [r"\bweb.*proxy\b", r"\bhttp.*proxy\b"],
        "rule_ids": ["SEC-008"],
        "message": "I'll disable the web proxy.",
    },
    {
        "keywords": [r"\bsnmp\b.*\bcommunit", r"\bsnmp.*public", r"\bsnmp.*string"],
        "rule_ids": ["SEC-009"],
        "message": "I'll help change the SNMP community string.",
    },
    {
        "keywords": [r"\bmac.*(server|winbox|access)\b", r"\bmac.*(telnet|manage)"],
        "rule_ids": ["SEC-010"],
        "message": "I'll restrict MAC access to LAN only.",
    },
    {
        "keywords": [r"\bneighbor.*discover", r"\bmndp\b", r"\bcdp\b", r"\blldp\b"],
        "rule_ids": ["SEC-011"],
        "message": "I'll restrict neighbor discovery to LAN.",
    },
    # ── KB Reliability rules ─────────────────────────────────────────────
    {
        "keywords": [r"\bntp\b", r"\btime.*sync", r"\bclock.*server"],
        "rule_ids": ["REL-001"],
        "message": "I'll configure NTP time synchronization.",
    },
    {
        "keywords": [r"\blog(ging|s)?\b", r"\bsyslog\b"],
        "rule_ids": ["REL-002"],
        "message": "I'll help configure logging.",
    },
    {
        "keywords": [r"\bdefault.*route\b", r"\bgateway\b"],
        "rule_ids": ["REL-003"],
        "message": "I'll help set a default route / gateway.",
    },
    {
        "keywords": [r"\bcpu\b.*\b(load|high|usage)\b", r"\bprofil"],
        "rule_ids": ["REL-004"],
        "message": "Here's info about CPU load monitoring.",
    },
    {
        "keywords": [r"\bmemory\b.*\b(low|free|usage)\b", r"\bram\b"],
        "rule_ids": ["REL-005"],
        "message": "Here's info about memory usage.",
    },
    # ── KB Performance rules ─────────────────────────────────────────────
    {
        "keywords": [r"\bfasttrack\b", r"\bfast.*path\b"],
        "rule_ids": ["PERF-001"],
        "message": "I'll add a fasttrack rule for better throughput.",
    },
    {
        "keywords": [r"\bmasquerade\b", r"\bnat\b.*\binternet", r"\bsrc.*nat\b"],
        "rule_ids": ["PERF-002"],
        "message": "I'll help configure masquerade / source NAT.",
    },
    # ── KB Wireless rule ─────────────────────────────────────────────────
    {
        "keywords": [r"\bwireless.*encrypt", r"\bwep\b", r"\bwpa\b", r"\bwifi.*secur"],
        "rule_ids": ["WIFI-001"],
        "message": "I'll help configure wireless security.",
    },
    # ── Broad "secure" / "harden" / "fix all" ────────────────────────────
    {
        "keywords": [r"\bsecure\b.*\b(router|device|mikrotik)\b", r"\bharden\b"],
        "rule_ids": [
            "SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005",
            "SEC-006", "SEC-007", "SEC-008", "SEC-009", "SEC-010", "SEC-011",
        ],
        "message": "I'll prepare a full security hardening plan.",
    },
    {
        "keywords": [r"\bfix\s*(all|every)", r"\bapply\s*all", r"\bfix.*issue"],
        "rule_ids": "__ALL__",
        "message": "I'll generate a plan to fix all detected issues.",
    },

    # ═════════════════════════════════════════════════════════════════════
    #  EXTENDED COMMAND INTENTS — general RouterOS configuraiton
    # ═════════════════════════════════════════════════════════════════════

    # ── IP Addressing ────────────────────────────────────────────────────
    {
        "keywords": [r"\b(add|set|change|assign).*\bip\b.*\baddress", r"\bip address\b"],
        "rule_ids": [],
        "handler": "cmd_ip_address",
        "message": "I'll help configure IP addresses.",
    },
    {
        "keywords": [r"\bremove.*ip.*address", r"\bdelete.*ip.*address"],
        "rule_ids": [],
        "handler": "cmd_ip_address_remove",
        "message": "I'll help remove an IP address.",
    },

    # ── DHCP Server ──────────────────────────────────────────────────────
    {
        "keywords": [r"\bdhcp.*server\b", r"\bsetup.*dhcp\b", r"\bcreate.*dhcp\b", r"\benable.*dhcp\b"],
        "rule_ids": [],
        "handler": "cmd_dhcp_server",
        "message": "I'll help set up DHCP server.",
    },
    {
        "keywords": [r"\bdhcp.*client\b"],
        "rule_ids": [],
        "handler": "cmd_dhcp_client",
        "message": "I'll help configure DHCP client on an interface.",
    },
    {
        "keywords": [r"\bdhcp.*lease", r"\bstatic.*lease"],
        "rule_ids": [],
        "handler": "cmd_dhcp_lease",
        "message": "I'll help manage DHCP leases.",
    },

    # ── DNS ───────────────────────────────────────────────────────────────
    {
        "keywords": [r"\b(set|change|configure).*dns\b", r"\bdns.*server\b"],
        "rule_ids": [],
        "handler": "cmd_dns",
        "message": "I'll help configure DNS settings.",
    },
    {
        "keywords": [r"\bdns.*static\b", r"\bdns.*entry\b", r"\bhost.*entry\b"],
        "rule_ids": [],
        "handler": "cmd_dns_static",
        "message": "I'll help add a static DNS entry.",
    },

    # ── Routing ──────────────────────────────────────────────────────────
    {
        "keywords": [r"\bstatic.*route\b", r"\badd.*route\b", r"\broute.*add\b"],
        "rule_ids": [],
        "handler": "cmd_static_route",
        "message": "I'll help add a static route.",
    },
    {
        "keywords": [r"\bospf\b"],
        "rule_ids": [],
        "handler": "cmd_ospf",
        "message": "I'll help configure OSPF routing.",
    },
    {
        "keywords": [r"\bbgp\b"],
        "rule_ids": [],
        "handler": "cmd_bgp",
        "message": "I'll help configure BGP routing.",
    },

    # ── Firewall ─────────────────────────────────────────────────────────
    {
        "keywords": [
            r"\b(add|create).*firewall.*rule\b",
            r"\bfirewall.*filter\b",
            r"\bblock\b.*\b(ip|traffic|port)\b",
            r"\ballow\b.*\b(ip|traffic|port)\b",
        ],
        "rule_ids": [],
        "handler": "cmd_firewall_rule",
        "message": "I'll help add a firewall rule.",
    },
    {
        "keywords": [r"\bfirewall.*mangle\b", r"\bmark.*packet\b", r"\bmark.*connection\b"],
        "rule_ids": [],
        "handler": "cmd_firewall_mangle",
        "message": "I'll help configure firewall mangle rules.",
    },
    {
        "keywords": [r"\bport.*forward", r"\bdst.*nat\b", r"\bdnat\b", r"\bforward.*port"],
        "rule_ids": [],
        "handler": "cmd_port_forward",
        "message": "I'll help set up port forwarding (dst-nat).",
    },
    {
        "keywords": [r"\bnat\b.*\brule\b", r"\bsource.*nat\b"],
        "rule_ids": [],
        "handler": "cmd_nat_rule",
        "message": "I'll help configure a NAT rule.",
    },
    {
        "keywords": [r"\baddress.*list\b", r"\bfirewall.*list\b", r"\bblacklist\b", r"\bwhitelist\b"],
        "rule_ids": [],
        "handler": "cmd_address_list",
        "message": "I'll help manage firewall address lists.",
    },

    # ── VLAN ─────────────────────────────────────────────────────────────
    {
        "keywords": [r"\bvlan\b"],
        "rule_ids": [],
        "handler": "cmd_vlan",
        "message": "I'll help configure VLANs.",
    },

    # ── Bridge ───────────────────────────────────────────────────────────
    {
        "keywords": [r"\bbridge\b"],
        "rule_ids": [],
        "handler": "cmd_bridge",
        "message": "I'll help configure a bridge.",
    },

    # ── Queues / QoS ────────────────────────────────────────────────────
    {
        "keywords": [r"\bqueue\b", r"\bqos\b", r"\bbandwidth.*limit\b", r"\brate.*limit\b", r"\bthrottle\b"],
        "rule_ids": [],
        "handler": "cmd_queue",
        "message": "I'll help configure bandwidth queues.",
    },

    # ── VPN: WireGuard ───────────────────────────────────────────────────
    {
        "keywords": [r"\bwireguard\b", r"\bwg\b.*\bvpn\b"],
        "rule_ids": [],
        "handler": "cmd_wireguard",
        "message": "I'll help set up a WireGuard VPN.",
    },

    # ── VPN: L2TP / IPSec ────────────────────────────────────────────────
    {
        "keywords": [r"\bl2tp\b"],
        "rule_ids": [],
        "handler": "cmd_l2tp",
        "message": "I'll help configure an L2TP VPN server.",
    },
    {
        "keywords": [r"\bipsec\b", r"\bike\b.*\bpeer\b"],
        "rule_ids": [],
        "handler": "cmd_ipsec",
        "message": "I'll help configure IPSec.",
    },

    # ── VPN: PPTP ────────────────────────────────────────────────────────
    {
        "keywords": [r"\bpptp\b"],
        "rule_ids": [],
        "handler": "cmd_pptp",
        "message": "I'll help configure PPTP (note: PPTP is considered insecure).",
    },

    # ── VPN: SSTP ────────────────────────────────────────────────────────
    {
        "keywords": [r"\bsstp\b"],
        "rule_ids": [],
        "handler": "cmd_sstp",
        "message": "I'll help configure SSTP VPN.",
    },

    # ── VPN: OpenVPN / OVPN ──────────────────────────────────────────────
    {
        "keywords": [r"\bovpn\b", r"\bopenvpn\b"],
        "rule_ids": [],
        "handler": "cmd_ovpn",
        "message": "I'll help configure OpenVPN (OVPN) server.",
    },

    # ── VPN generic ──────────────────────────────────────────────────────
    {
        "keywords": [r"\bvpn\b"],
        "rule_ids": [],
        "handler": "cmd_vpn_generic",
        "message": "I can help set up a VPN. Which type would you like?",
    },

    # ── Hotspot ──────────────────────────────────────────────────────────
    {
        "keywords": [r"\bhotspot\b", r"\bcaptive.*portal\b"],
        "rule_ids": [],
        "handler": "cmd_hotspot",
        "message": "I'll help configure Hotspot / captive portal.",
    },

    # ── CAPsMAN / WiFi controller ────────────────────────────────────────
    {
        "keywords": [r"\bcapsman\b", r"\bcaps.*man\b", r"\bwifi.*controller\b"],
        "rule_ids": [],
        "handler": "cmd_capsman",
        "message": "I'll help configure CAPsMAN wireless controller.",
    },

    # ── Wireless info / capabilities ──────────────────────────────────────
    {
        "keywords": [
            r"wireless.*info", r"wifi.*info", r"wireless.*capabilit",
            r"supported.*channel", r"supported.*band", r"supported.*freq",
            r"wireless.*channel", r"show.*wireless", r"list.*wireless",
            r"wireless.*detail", r"wifi.*channel", r"wlan.*info",
        ],
        "rule_ids": [],
        "handler": "cmd_wireless_info",
        "message": "I'll show wireless interface details and supported channels.",
    },

    # ── Wireless generic ────────────────────────────────────────────────
    {
        "keywords": [r"\bwireless\b", r"\bwifi\b", r"\bwlan\b", r"\bssid\b"],
        "rule_ids": [],
        "handler": "cmd_wireless",
        "message": "I'll help configure wireless settings.",
    },

    # ── System identity ──────────────────────────────────────────────────
    {
        "keywords": [r"\bidentity\b", r"\bhostname\b", r"\bdevice.*name\b", r"\brouter.*name\b"],
        "rule_ids": [],
        "handler": "cmd_identity",
        "message": "I'll help set the system identity (hostname).",
    },

    # ── System clock / timezone ──────────────────────────────────────────
    {
        "keywords": [r"\bclock\b", r"\btimezone\b", r"\btime.*zone\b"],
        "rule_ids": [],
        "handler": "cmd_clock",
        "message": "I'll help configure system clock / timezone.",
    },

    # ── User management ──────────────────────────────────────────────────
    {
        "keywords": [r"\b(add|create|new).*user\b", r"\buser.*management\b"],
        "rule_ids": [],
        "handler": "cmd_user_add",
        "message": "I'll help add a new user.",
    },
    {
        "keywords": [r"\bremove.*user\b", r"\bdelete.*user\b"],
        "rule_ids": [],
        "handler": "cmd_user_remove",
        "message": "I'll help remove a user.",
    },

    # ── Interfaces: enable / disable / rename ────────────────────────────
    {
        "keywords": [r"\b(enable|disable|rename).*interface\b", r"\binterface.*(up|down)\b"],
        "rule_ids": [],
        "handler": "cmd_interface",
        "message": "I'll help manage interfaces.",
    },

    # ── Scheduler / Scripts ──────────────────────────────────────────────
    {
        "keywords": [r"\bscheduler\b", r"\bschedule\b", r"\bcron\b"],
        "rule_ids": [],
        "handler": "cmd_scheduler",
        "message": "I'll help configure a scheduled task.",
    },
    {
        "keywords": [r"\bscript\b"],
        "rule_ids": [],
        "handler": "cmd_script",
        "message": "I'll help manage scripts.",
    },

    # ── Backup / Export ──────────────────────────────────────────────────
    {
        "keywords": [r"\bbackup\b", r"\bexport\b.*\bconfig"],
        "rule_ids": [],
        "handler": "cmd_backup",
        "message": "I'll help create a backup / export.",
    },

    # ── Firmware / Packages ──────────────────────────────────────────────
    {
        "keywords": [r"\bupgrade\b", r"\bfirmware\b", r"\bupdate.*package\b", r"\brouteros.*update"],
        "rule_ids": [],
        "handler": "cmd_upgrade",
        "message": "I'll help check for firmware updates.",
    },

    # ── Reboot / Shutdown ────────────────────────────────────────────────
    {
        "keywords": [r"\breboot\b", r"\brestart\b.*\brouter\b"],
        "rule_ids": [],
        "handler": "cmd_reboot",
        "message": "I'll prepare a reboot command (confirmation required).",
    },

    # ── PPPoE client ─────────────────────────────────────────────────────
    {
        "keywords": [r"\bpppoe\b"],
        "rule_ids": [],
        "handler": "cmd_pppoe",
        "message": "I'll help configure a PPPoE client.",
    },

    # ── IP Pool ──────────────────────────────────────────────────────────
    {
        "keywords": [r"\bip.*pool\b", r"\baddress.*pool\b"],
        "rule_ids": [],
        "handler": "cmd_ip_pool",
        "message": "I'll help manage IP address pools.",
    },

    # ── RADIUS ───────────────────────────────────────────────────────────
    {
        "keywords": [r"\bradius\b"],
        "rule_ids": [],
        "handler": "cmd_radius",
        "message": "I'll help configure RADIUS client.",
    },

    # ── Certificates ─────────────────────────────────────────────────────
    {
        "keywords": [r"\bcertificate\b", r"\bssl\b.*\bcert\b", r"\btls\b"],
        "rule_ids": [],
        "handler": "cmd_certificate",
        "message": "I'll help manage certificates.",
    },

    # ── SNMP full config ─────────────────────────────────────────────────
    {
        "keywords": [r"\bsnmp\b.*\b(enable|config|setup)\b", r"\benable.*snmp\b"],
        "rule_ids": [],
        "handler": "cmd_snmp",
        "message": "I'll help configure SNMP.",
    },

    # ── Graphing / Traffic ───────────────────────────────────────────────
    {
        "keywords": [r"\bgraph\b", r"\btraffic.*monitor\b"],
        "rule_ids": [],
        "handler": "cmd_graphing",
        "message": "I'll help enable traffic graphing.",
    },

    # ── Netwatch ─────────────────────────────────────────────────────────
    {
        "keywords": [r"\bnetwatch\b", r"\bhost.*monitor\b", r"\bping.*monitor\b"],
        "rule_ids": [],
        "handler": "cmd_netwatch",
        "message": "I'll help configure Netwatch host monitoring.",
    },

    # ── E-mail ───────────────────────────────────────────────────────────
    {
        "keywords": [r"\bemail\b", r"\be-mail\b", r"\bsmtp\b"],
        "rule_ids": [],
        "handler": "cmd_email",
        "message": "I'll help configure the email tool.",
    },

    # ── IGMP Proxy / Multicast ───────────────────────────────────────────
    {
        "keywords": [r"\bigmp\b", r"\bmulticast\b", r"\biptv\b"],
        "rule_ids": [],
        "handler": "cmd_igmp",
        "message": "I'll help configure IGMP proxy for multicast / IPTV.",
    },

    # ── Connection tracking ──────────────────────────────────────────────
    {
        "keywords": [r"\bconnection.*track", r"\bconntrack\b"],
        "rule_ids": [],
        "handler": "cmd_conntrack",
        "message": "I'll help configure connection tracking.",
    },

    # ── Describe device ──────────────────────────────────────────────────
    {
        "keywords": [
            r"\bdescribe\b", r"\bwhat.*device.*do", r"\bwhat.*setup\b",
            r"\bwhat.*config", r"\bexplain.*config", r"\bdevice.*purpose",
            r"\bwhat.*router.*do", r"\banalyze.*setup", r"\bwhats.*my.*device",
            r"\btell.*about.*device", r"\bwhat is this\b",
        ],
        "rule_ids": [],
        "handler": "cmd_describe_device",
        "message": "",   # dynamic
    },

    # ── Setup device as a use-case ───────────────────────────────────────
    {
        "keywords": [
            r"\bsetup\b.*\b(as|like|for)\b",
            r"\bconfigure\b.*\b(as|like|for)\b",
            r"\bmake.*(home|enterprise|wireless|switch|vpn|ap)\b",
            r"\b(home|office|enterprise).*router\b",
            r"\b(wireless|wifi).*(access.*point|ap)\b",
            r"\bswitch\b.*\bconfig",
            r"\bvpn.*server\b.*\bsetup",
            r"\binitial.*setup\b",
            r"\bfull.*setup\b",
            r"\bset.*up.*device\b",
        ],
        "rule_ids": [],
        "handler": "cmd_setup_device",
        "message": "",   # dynamic
    },

    # ── Show interfaces / status ─────────────────────────────────────────
    {
        "keywords": [r"\bshow\b.*\binterface", r"\blist\b.*\binterface"],
        "rule_ids": [],
        "handler": "cmd_show_interfaces",
        "message": "I'll show the command to list interfaces.",
    },

    # ── Show IP addresses ────────────────────────────────────────────────
    {
        "keywords": [r"\bshow\b.*\bip\b", r"\blist\b.*\bip\b"],
        "rule_ids": [],
        "handler": "cmd_show_ips",
        "message": "I'll show the command to list IP addresses.",
    },

    # ── Show routes ──────────────────────────────────────────────────────
    {
        "keywords": [r"\bshow\b.*\broute", r"\blist\b.*\broute", r"\brouting.*table\b"],
        "rule_ids": [],
        "handler": "cmd_show_routes",
        "message": "I'll show the command to display routes.",
    },

    # ── Show firewall rules ──────────────────────────────────────────────
    {
        "keywords": [r"\bshow\b.*\b(firewall|fw)\b", r"\blist\b.*\b(firewall|fw)\b"],
        "rule_ids": [],
        "handler": "cmd_show_firewall",
        "message": "I'll show the command to list firewall rules.",
    },

    # ── Ping / Traceroute / Tools ────────────────────────────────────────
    {
        "keywords": [r"\bping\b", r"\btraceroute\b", r"\btorch\b", r"\bprofile\b"],
        "rule_ids": [],
        "handler": "cmd_tools",
        "message": "I'll show the troubleshooting command.",
    },

    # ── Reset / Factory ──────────────────────────────────────────────────
    {
        "keywords": [r"\bfactory.*reset\b", r"\breset.*config\b"],
        "rule_ids": [],
        "handler": "cmd_factory_reset",
        "message": "⚠️ Factory reset will erase all configuration!",
    },

    # ── Help ─────────────────────────────────────────────────────────────
    {
        "keywords": [r"\bhelp\b", r"\bwhat.*can.*you\b", r"\bcommand.*list\b"],
        "rule_ids": [],
        "handler": "cmd_help",
        "message": "",
    },
]


# ═══════════════════════════════════════════════════════════════════════════
#  MANUAL-INPUT TEMPLATES  (knowledge-base rules that need user values)
# ═══════════════════════════════════════════════════════════════════════════

MANUAL_TEMPLATES = {
    "SEC-001": {
        "prompt": "Enter a strong password for the admin account:",
        "fields": [
            {"name": "password", "type": "password", "label": "New Password",
             "placeholder": "Enter new admin password", "required": True},
        ],
        "command_template": '/user set admin password="{password}"',
    },
    "SEC-004": {
        "prompt": "Choose how to handle DNS remote requests:",
        "fields": [
            {"name": "action", "type": "select", "label": "Action",
             "options": [
                 {"value": "disable", "label": "Disable remote requests entirely"},
                 {"value": "firewall", "label": "Keep enabled but block from WAN via firewall"},
             ]},
        ],
        "command_template": None,   # resolved in build_commands_from_form
    },
    "SEC-009": {
        "prompt": "Enter a custom SNMP community string:\n\n"
                 "💡 This will rename the default 'public' community if it exists, "
                 "or create a new one.",
        "fields": [
            {"name": "community", "type": "text", "label": "Community String",
             "placeholder": "e.g. my_secret_community", "required": True},
        ],
    },
    "REL-002": {
        "prompt": "Choose logging topics to add:",
        "fields": [
            {"name": "topics", "type": "multiselect", "label": "Topics",
             "options": [
                 {"value": "critical", "label": "Critical"},
                 {"value": "error", "label": "Error"},
                 {"value": "warning", "label": "Warning"},
                 {"value": "info", "label": "Info"},
                 {"value": "firewall", "label": "Firewall"},
                 {"value": "system", "label": "System"},
             ]},
        ],
        "command_template": None,
    },
    "REL-003": {
        "prompt": "Enter the default gateway IP:",
        "fields": [
            {"name": "gateway", "type": "text", "label": "Gateway IP",
             "placeholder": "e.g. 192.168.1.1", "required": True},
        ],
        "command_template": '/ip route add dst-address=0.0.0.0/0 gateway={gateway}',
    },
    "REL-004": {
        "prompt": "CPU load is informational — use the profiler tool to investigate.",
        "fields": [],
        "command_template": None,
        "info_only": True,
    },
    "REL-005": {
        "prompt": "Memory usage is informational — check resource usage.",
        "fields": [],
        "command_template": None,
        "info_only": True,
    },
    "PERF-002": {
        "prompt": "Enter the WAN / outbound interface for masquerade:",
        "fields": [
            {"name": "interface", "type": "text", "label": "WAN Interface",
             "placeholder": "e.g. ether1 or pppoe-out1", "required": True},
        ],
        "command_template": '/ip firewall nat add chain=srcnat action=masquerade out-interface={interface}',
    },
    "WIFI-001": {
        "prompt": "Configure wireless security profile:\n\n"
                 "💡 Use **default** to update the existing default profile, "
                 "or enter a new name to create one.",
        "fields": [
            {"name": "profile_name", "type": "text", "label": "Profile Name",
             "placeholder": "default", "required": True, "default": "default"},
            {"name": "wpa_key", "type": "password", "label": "WPA2 Pre-Shared Key",
             "placeholder": "Minimum 8 characters", "required": True},
        ],
    },
}


# ═══════════════════════════════════════════════════════════════════════════
#  EXTENDED COMMAND TEMPLATES (for handler-based intents)
# ═══════════════════════════════════════════════════════════════════════════

EXTENDED_TEMPLATES = {
    "cmd_ip_address": {
        "prompt": "Configure an IP address on an interface:",
        "fields": [
            {"name": "address", "type": "text", "label": "IP/CIDR", "placeholder": "e.g. 192.168.1.1/24", "required": True},
            {"name": "interface", "type": "text", "label": "Interface", "placeholder": "e.g. ether1", "required": True},
            {"name": "comment", "type": "text", "label": "Comment (optional)", "placeholder": "LAN address"},
        ],
        "command_template": '/ip address add address={address} interface={interface} comment="{comment}"',
    },
    "cmd_ip_address_remove": {
        "prompt": "Remove an IP address (specify the address to remove):",
        "fields": [
            {"name": "address", "type": "text", "label": "IP/CIDR to remove", "placeholder": "e.g. 192.168.1.1/24", "required": True},
        ],
        "command_template": '/ip address remove [find address="{address}"]',
    },
    "cmd_dhcp_server": {
        "prompt": "Set up DHCP server:",
        "fields": [
            {"name": "pool_name", "type": "text", "label": "Pool Name", "placeholder": "dhcp_pool1", "required": True},
            {"name": "pool_range", "type": "text", "label": "Address Range", "placeholder": "192.168.1.100-192.168.1.200", "required": True},
            {"name": "network", "type": "text", "label": "Network", "placeholder": "192.168.1.0/24", "required": True},
            {"name": "gateway", "type": "text", "label": "Gateway", "placeholder": "192.168.1.1", "required": True},
            {"name": "dns", "type": "text", "label": "DNS Servers", "placeholder": "8.8.8.8,8.8.4.4"},
            {"name": "interface", "type": "text", "label": "Interface", "placeholder": "bridge or ether2", "required": True},
        ],
    },
    "cmd_dhcp_client": {
        "prompt": "Configure DHCP client:",
        "fields": [
            {"name": "interface", "type": "text", "label": "Interface", "placeholder": "ether1", "required": True},
            {"name": "add_default_route", "type": "select", "label": "Add Default Route",
             "options": [{"value": "yes", "label": "Yes"}, {"value": "no", "label": "No"}]},
        ],
        "command_template": '/ip dhcp-client add interface={interface} add-default-route={add_default_route} disabled=no',
    },
    "cmd_dhcp_lease": {
        "prompt": "Add a static DHCP lease:",
        "fields": [
            {"name": "mac", "type": "text", "label": "MAC Address", "placeholder": "AA:BB:CC:DD:EE:FF", "required": True},
            {"name": "address", "type": "text", "label": "IP Address", "placeholder": "192.168.1.50", "required": True},
            {"name": "server", "type": "text", "label": "DHCP Server", "placeholder": "dhcp1"},
            {"name": "comment", "type": "text", "label": "Comment", "placeholder": "Server PC"},
        ],
        "command_template": '/ip dhcp-server lease add mac-address={mac} address={address} server={server} comment="{comment}"',
    },
    "cmd_dns": {
        "prompt": "Configure DNS settings:",
        "fields": [
            {"name": "servers", "type": "text", "label": "DNS Servers", "placeholder": "8.8.8.8,1.1.1.1", "required": True},
            {"name": "allow_remote", "type": "select", "label": "Allow Remote Requests",
             "options": [{"value": "yes", "label": "Yes (for LAN clients)"}, {"value": "no", "label": "No"}]},
            {"name": "cache_size", "type": "text", "label": "Cache Size (KiB)", "placeholder": "2048"},
        ],
        "command_template": '/ip dns set servers={servers} allow-remote-requests={allow_remote} cache-size={cache_size}KiB',
    },
    "cmd_dns_static": {
        "prompt": "Add a static DNS entry:",
        "fields": [
            {"name": "name", "type": "text", "label": "Hostname", "placeholder": "myserver.lan", "required": True},
            {"name": "address", "type": "text", "label": "IP Address", "placeholder": "192.168.1.50", "required": True},
        ],
        "command_template": '/ip dns static add name={name} address={address}',
    },
    "cmd_static_route": {
        "prompt": "Add a static route:",
        "fields": [
            {"name": "dst", "type": "text", "label": "Destination", "placeholder": "10.0.0.0/8", "required": True},
            {"name": "gateway", "type": "text", "label": "Gateway", "placeholder": "192.168.1.1", "required": True},
            {"name": "distance", "type": "text", "label": "Distance", "placeholder": "1"},
            {"name": "comment", "type": "text", "label": "Comment", "placeholder": "VPN route"},
        ],
        "command_template": '/ip route add dst-address={dst} gateway={gateway} distance={distance} comment="{comment}"',
    },
    "cmd_ospf": {
        "prompt": "Configure OSPF:",
        "fields": [
            {"name": "instance_name", "type": "text", "label": "Instance Name", "placeholder": "default", "required": True},
            {"name": "router_id", "type": "text", "label": "Router ID", "placeholder": "1.1.1.1", "required": True},
            {"name": "network", "type": "text", "label": "Network to Advertise", "placeholder": "192.168.1.0/24", "required": True},
            {"name": "area", "type": "text", "label": "Area", "placeholder": "backbone"},
        ],
    },
    "cmd_bgp": {
        "prompt": "Configure BGP:",
        "fields": [
            {"name": "as_number", "type": "text", "label": "Local AS Number", "placeholder": "65001", "required": True},
            {"name": "router_id", "type": "text", "label": "Router ID", "placeholder": "1.1.1.1", "required": True},
            {"name": "peer_address", "type": "text", "label": "Peer Address", "placeholder": "10.0.0.2", "required": True},
            {"name": "remote_as", "type": "text", "label": "Remote AS", "placeholder": "65002", "required": True},
        ],
    },
    "cmd_firewall_rule": {
        "prompt": "Add a firewall filter rule:",
        "fields": [
            {"name": "chain", "type": "select", "label": "Chain",
             "options": [
                 {"value": "input", "label": "Input"},
                 {"value": "forward", "label": "Forward"},
                 {"value": "output", "label": "Output"},
             ]},
            {"name": "action", "type": "select", "label": "Action",
             "options": [
                 {"value": "accept", "label": "Accept"},
                 {"value": "drop", "label": "Drop"},
                 {"value": "reject", "label": "Reject"},
                 {"value": "log", "label": "Log"},
             ]},
            {"name": "protocol", "type": "select", "label": "Protocol",
             "options": [
                 {"value": "", "label": "Any"},
                 {"value": "tcp", "label": "TCP"},
                 {"value": "udp", "label": "UDP"},
                 {"value": "icmp", "label": "ICMP"},
             ]},
            {"name": "src_address", "type": "text", "label": "Source Address", "placeholder": "e.g. 192.168.1.0/24"},
            {"name": "dst_port", "type": "text", "label": "Destination Port(s)", "placeholder": "e.g. 80,443"},
            {"name": "comment", "type": "text", "label": "Comment", "placeholder": "Allow HTTP"},
        ],
    },
    "cmd_firewall_mangle": {
        "prompt": "Add a firewall mangle rule:",
        "fields": [
            {"name": "chain", "type": "select", "label": "Chain",
             "options": [
                 {"value": "prerouting", "label": "Prerouting"},
                 {"value": "postrouting", "label": "Postrouting"},
                 {"value": "forward", "label": "Forward"},
                 {"value": "input", "label": "Input"},
                 {"value": "output", "label": "Output"},
             ]},
            {"name": "action", "type": "select", "label": "Action",
             "options": [
                 {"value": "mark-connection", "label": "Mark Connection"},
                 {"value": "mark-packet", "label": "Mark Packet"},
                 {"value": "mark-routing", "label": "Mark Routing"},
                 {"value": "passthrough", "label": "Passthrough"},
             ]},
            {"name": "new_mark", "type": "text", "label": "New Mark Name", "placeholder": "my-mark", "required": True},
            {"name": "src_address", "type": "text", "label": "Source Address", "placeholder": "192.168.1.0/24"},
            {"name": "dst_port", "type": "text", "label": "Dst Port", "placeholder": "80,443"},
            {"name": "protocol", "type": "text", "label": "Protocol", "placeholder": "tcp"},
        ],
    },
    "cmd_port_forward": {
        "prompt": "Set up port forwarding (dst-nat):",
        "fields": [
            {"name": "dst_port", "type": "text", "label": "External Port", "placeholder": "8080", "required": True},
            {"name": "to_address", "type": "text", "label": "Internal IP", "placeholder": "192.168.1.100", "required": True},
            {"name": "to_port", "type": "text", "label": "Internal Port", "placeholder": "80", "required": True},
            {"name": "protocol", "type": "select", "label": "Protocol",
             "options": [{"value": "tcp", "label": "TCP"}, {"value": "udp", "label": "UDP"}, {"value": "tcp,udp", "label": "Both"}]},
            {"name": "in_interface", "type": "text", "label": "WAN Interface", "placeholder": "ether1"},
            {"name": "comment", "type": "text", "label": "Comment", "placeholder": "Forward to web server"},
        ],
        "command_template": '/ip firewall nat add chain=dstnat action=dst-nat protocol={protocol} dst-port={dst_port} to-addresses={to_address} to-ports={to_port} in-interface={in_interface} comment="{comment}"',
    },
    "cmd_nat_rule": {
        "prompt": "Add a NAT rule:",
        "fields": [
            {"name": "chain", "type": "select", "label": "Chain",
             "options": [{"value": "srcnat", "label": "srcnat"}, {"value": "dstnat", "label": "dstnat"}]},
            {"name": "action", "type": "select", "label": "Action",
             "options": [
                 {"value": "masquerade", "label": "Masquerade"},
                 {"value": "src-nat", "label": "Source NAT"},
                 {"value": "dst-nat", "label": "Destination NAT"},
                 {"value": "redirect", "label": "Redirect"},
             ]},
            {"name": "out_interface", "type": "text", "label": "Out Interface", "placeholder": "ether1"},
            {"name": "src_address", "type": "text", "label": "Source Address", "placeholder": "192.168.1.0/24"},
            {"name": "to_addresses", "type": "text", "label": "To Addresses", "placeholder": "Only for src-nat/dst-nat"},
            {"name": "comment", "type": "text", "label": "Comment", "placeholder": ""},
        ],
    },
    "cmd_address_list": {
        "prompt": "Add address to firewall address list:",
        "fields": [
            {"name": "list_name", "type": "text", "label": "List Name", "placeholder": "blacklist", "required": True},
            {"name": "address", "type": "text", "label": "IP/Subnet", "placeholder": "1.2.3.4", "required": True},
            {"name": "timeout", "type": "text", "label": "Timeout (optional)", "placeholder": "1d or leave empty"},
            {"name": "comment", "type": "text", "label": "Comment", "placeholder": "Blocked attacker"},
        ],
        "command_template": '/ip firewall address-list add list={list_name} address={address} timeout={timeout} comment="{comment}"',
    },
    "cmd_vlan": {
        "prompt": "Configure a VLAN:",
        "fields": [
            {"name": "vlan_id", "type": "text", "label": "VLAN ID", "placeholder": "100", "required": True},
            {"name": "interface", "type": "text", "label": "Parent Interface", "placeholder": "ether1", "required": True},
            {"name": "name", "type": "text", "label": "VLAN Name", "placeholder": "vlan100"},
        ],
    },
    "cmd_bridge": {
        "prompt": "Configure a bridge:",
        "fields": [
            {"name": "name", "type": "text", "label": "Bridge Name", "placeholder": "bridge1", "required": True},
            {"name": "ports", "type": "text", "label": "Ports (comma-separated)", "placeholder": "ether2,ether3,ether4", "required": True},
            {"name": "vlan_filtering", "type": "select", "label": "VLAN Filtering",
             "options": [{"value": "no", "label": "No"}, {"value": "yes", "label": "Yes"}]},
        ],
    },
    "cmd_queue": {
        "prompt": "Configure a simple queue (bandwidth limit):",
        "fields": [
            {"name": "name", "type": "text", "label": "Queue Name", "placeholder": "limit-client1", "required": True},
            {"name": "target", "type": "text", "label": "Target IP / Subnet", "placeholder": "192.168.1.100/32", "required": True},
            {"name": "max_limit", "type": "text", "label": "Max Limit (upload/download)", "placeholder": "10M/20M", "required": True},
            {"name": "burst_limit", "type": "text", "label": "Burst Limit (optional)", "placeholder": "15M/30M"},
            {"name": "burst_time", "type": "text", "label": "Burst Time (optional)", "placeholder": "10s/10s"},
        ],
    },
    "cmd_wireguard": {
        "prompt": "Set up WireGuard VPN:",
        "fields": [
            {"name": "interface_name", "type": "text", "label": "Interface Name", "placeholder": "wg0", "required": True},
            {"name": "listen_port", "type": "text", "label": "Listen Port", "placeholder": "13231", "required": True},
            {"name": "address", "type": "text", "label": "Tunnel Address", "placeholder": "10.0.0.1/24", "required": True},
            {"name": "peer_public_key", "type": "text", "label": "Peer Public Key", "placeholder": "Base64 public key"},
            {"name": "peer_allowed", "type": "text", "label": "Peer Allowed IPs", "placeholder": "10.0.0.2/32"},
            {"name": "peer_endpoint", "type": "text", "label": "Peer Endpoint (optional)", "placeholder": "1.2.3.4:13231"},
        ],
    },
    "cmd_l2tp": {
        "prompt": "Configure L2TP VPN server:",
        "fields": [
            {"name": "pool_range", "type": "text", "label": "VPN Pool Range", "placeholder": "10.0.1.100-10.0.1.200", "required": True},
            {"name": "ipsec_secret", "type": "password", "label": "IPSec Secret", "placeholder": "shared secret", "required": True},
            {"name": "user", "type": "text", "label": "VPN Username", "placeholder": "vpnuser", "required": True},
            {"name": "user_pass", "type": "password", "label": "VPN Password", "placeholder": "strong password", "required": True},
            {"name": "local_address", "type": "text", "label": "Server Local Address", "placeholder": "10.0.1.1"},
        ],
    },
    "cmd_ipsec": {
        "prompt": "Configure IPSec:",
        "fields": [
            {"name": "peer_address", "type": "text", "label": "Remote Peer Address", "placeholder": "203.0.113.1", "required": True},
            {"name": "secret", "type": "password", "label": "Pre-Shared Key", "placeholder": "secret", "required": True},
            {"name": "local_network", "type": "text", "label": "Local Network", "placeholder": "192.168.1.0/24", "required": True},
            {"name": "remote_network", "type": "text", "label": "Remote Network", "placeholder": "192.168.2.0/24", "required": True},
        ],
    },
    "cmd_pptp": {
        "prompt": "Configure PPTP server (⚠️ insecure, prefer WireGuard or L2TP/IPSec):",
        "fields": [
            {"name": "pool_range", "type": "text", "label": "Pool Range", "placeholder": "10.0.2.100-10.0.2.200", "required": True},
            {"name": "user", "type": "text", "label": "Username", "placeholder": "pptpuser", "required": True},
            {"name": "user_pass", "type": "password", "label": "Password", "placeholder": "password", "required": True},
        ],
    },
    "cmd_sstp": {
        "prompt": "Configure SSTP VPN server:",
        "fields": [
            {"name": "certificate", "type": "text", "label": "SSL Certificate Name", "placeholder": "sstp-cert", "required": True},
            {"name": "pool_range", "type": "text", "label": "Pool Range", "placeholder": "10.0.3.100-10.0.3.200", "required": True},
            {"name": "user", "type": "text", "label": "Username", "placeholder": "sstpuser", "required": True},
            {"name": "user_pass", "type": "password", "label": "Password", "placeholder": "password", "required": True},
        ],
    },
    "cmd_ovpn": {
        "prompt": "Configure OpenVPN (OVPN) server:",
        "fields": [
            {"name": "certificate", "type": "text", "label": "Server Certificate Name", "placeholder": "ovpn-cert", "required": True},
            {"name": "pool_range", "type": "text", "label": "Pool Range", "placeholder": "10.0.4.100-10.0.4.200", "required": True},
            {"name": "port", "type": "text", "label": "Listen Port", "placeholder": "1194"},
            {"name": "user", "type": "text", "label": "Username", "placeholder": "ovpnuser", "required": True},
            {"name": "user_pass", "type": "password", "label": "Password", "placeholder": "password", "required": True},
        ],
    },
    "cmd_vpn_generic": {
        "prompt": "Select the VPN type you'd like to configure:",
        "fields": [
            {"name": "vpn_type", "type": "select", "label": "VPN Type",
             "options": [
                 {"value": "wireguard", "label": "WireGuard (recommended)"},
                 {"value": "l2tp", "label": "L2TP/IPSec"},
                 {"value": "ipsec", "label": "IPSec Site-to-Site"},
                 {"value": "sstp", "label": "SSTP"},
                 {"value": "ovpn", "label": "OpenVPN"},
                 {"value": "pptp", "label": "PPTP (insecure)"},
             ]},
        ],
        "info_only": True,
    },
    "cmd_hotspot": {
        "prompt": "Configure Hotspot (captive portal):",
        "fields": [
            {"name": "interface", "type": "text", "label": "Interface", "placeholder": "bridge or ether2", "required": True},
            {"name": "address_pool", "type": "text", "label": "Address Pool", "placeholder": "192.168.2.100-192.168.2.200", "required": True},
            {"name": "dns_name", "type": "text", "label": "DNS Name", "placeholder": "hotspot.local"},
            {"name": "profile_name", "type": "text", "label": "Server Profile", "placeholder": "hsprof1"},
        ],
    },
    "cmd_capsman": {
        "prompt": "Configure CAPsMAN wireless controller:",
        "fields": [
            {"name": "ssid", "type": "text", "label": "SSID", "placeholder": "MyNetwork", "required": True},
            {"name": "passphrase", "type": "password", "label": "WPA2 Passphrase", "placeholder": "min 8 characters", "required": True},
            {"name": "channel_freq", "type": "text", "label": "Channel Frequency", "placeholder": "2412 or auto"},
            {"name": "datapath_bridge", "type": "text", "label": "Datapath Bridge", "placeholder": "bridge1"},
        ],
    },
    "cmd_wireless": {
        "prompt": "Configure wireless interface.\n\n"
                 "💡 **Tip:** Run \"wireless info\" first to see which bands, "
                 "frequencies, and interface names your device supports.",
        "fields": [
            {"name": "interface", "type": "text", "label": "Wireless Interface", "placeholder": "wlan1 (run 'wireless info' to check)", "required": True, "default": "wlan1"},
            {"name": "ssid", "type": "text", "label": "SSID", "placeholder": "MyWiFi", "required": True},
            {"name": "passphrase", "type": "password", "label": "WPA2 Passphrase", "placeholder": "min 8 characters", "required": True},
            {"name": "mode", "type": "select", "label": "Mode",
             "options": [
                 {"value": "ap-bridge", "label": "AP Bridge (default)"},
                 {"value": "station", "label": "Station (client)"},
                 {"value": "bridge", "label": "Bridge"},
             ]},
            {"name": "band", "type": "select", "label": "Band (leave auto if unsure)",
             "options": [
                 {"value": "auto", "label": "Auto (keep current)"},
                 {"value": "2ghz-b/g/n", "label": "2.4 GHz B/G/N"},
                 {"value": "2ghz-g/n", "label": "2.4 GHz G/N"},
                 {"value": "2ghz-onlyn", "label": "2.4 GHz N only"},
                 {"value": "5ghz-a", "label": "5 GHz A"},
                 {"value": "5ghz-a/n", "label": "5 GHz A/N"},
                 {"value": "5ghz-a/n/ac", "label": "5 GHz A/N/AC"},
                 {"value": "5ghz-onlyac", "label": "5 GHz AC only"},
             ]},
            {"name": "frequency", "type": "text", "label": "Frequency (optional)", "placeholder": "leave empty for auto, or e.g. 2412"},
        ],
    },
    "cmd_identity": {
        "prompt": "Set the system identity (hostname):",
        "fields": [
            {"name": "identity", "type": "text", "label": "Identity", "placeholder": "my-router", "required": True},
        ],
        "command_template": '/system identity set name="{identity}"',
    },
    "cmd_clock": {
        "prompt": "Configure system clock / timezone:",
        "fields": [
            {"name": "timezone", "type": "text", "label": "Timezone", "placeholder": "Asia/Beirut or America/New_York", "required": True},
        ],
        "command_template": '/system clock set time-zone-name={timezone}',
    },
    "cmd_user_add": {
        "prompt": "Add a new user:",
        "fields": [
            {"name": "name", "type": "text", "label": "Username", "placeholder": "newadmin", "required": True},
            {"name": "password", "type": "password", "label": "Password", "placeholder": "strong password", "required": True},
            {"name": "group", "type": "select", "label": "Group",
             "options": [
                 {"value": "full", "label": "Full (admin)"},
                 {"value": "read", "label": "Read Only"},
                 {"value": "write", "label": "Write"},
             ]},
        ],
        "command_template": '/user add name={name} password="{password}" group={group}',
    },
    "cmd_user_remove": {
        "prompt": "Remove a user:",
        "fields": [
            {"name": "name", "type": "text", "label": "Username to Remove", "placeholder": "username", "required": True},
        ],
        "command_template": '/user remove {name}',
    },
    "cmd_interface": {
        "prompt": "Manage an interface:",
        "fields": [
            {"name": "action", "type": "select", "label": "Action",
             "options": [
                 {"value": "enable", "label": "Enable"},
                 {"value": "disable", "label": "Disable"},
                 {"value": "comment", "label": "Set Comment"},
             ]},
            {"name": "name", "type": "text", "label": "Interface Name", "placeholder": "ether1", "required": True},
            {"name": "comment", "type": "text", "label": "Comment (if setting comment)", "placeholder": "WAN interface"},
        ],
    },
    "cmd_scheduler": {
        "prompt": "Create a scheduled task:",
        "fields": [
            {"name": "name", "type": "text", "label": "Task Name", "placeholder": "daily-backup", "required": True},
            {"name": "interval", "type": "text", "label": "Interval", "placeholder": "1d or 1h or 30m", "required": True},
            {"name": "on_event", "type": "text", "label": "Script / Command", "placeholder": "/system backup save name=auto", "required": True},
            {"name": "start_time", "type": "text", "label": "Start Time", "placeholder": "02:00:00"},
        ],
        "command_template": '/system scheduler add name="{name}" interval={interval} on-event="{on_event}" start-time={start_time}',
    },
    "cmd_script": {
        "prompt": "Add a script:",
        "fields": [
            {"name": "name", "type": "text", "label": "Script Name", "placeholder": "my-script", "required": True},
            {"name": "source", "type": "text", "label": "Script Source", "placeholder": ":log info \"hello\"", "required": True},
        ],
        "command_template": '/system script add name="{name}" source="{source}"',
    },
    "cmd_pppoe": {
        "prompt": "Configure PPPoE client:",
        "fields": [
            {"name": "interface", "type": "text", "label": "Interface", "placeholder": "ether1", "required": True},
            {"name": "user", "type": "text", "label": "PPPoE Username", "placeholder": "user@isp", "required": True},
            {"name": "password", "type": "password", "label": "PPPoE Password", "placeholder": "password", "required": True},
            {"name": "service_name", "type": "text", "label": "Service Name (optional)", "placeholder": ""},
        ],
        "command_template": '/interface pppoe-client add interface={interface} user="{user}" password="{password}" service-name="{service_name}" add-default-route=yes disabled=no',
    },
    "cmd_ip_pool": {
        "prompt": "Add an IP address pool:",
        "fields": [
            {"name": "name", "type": "text", "label": "Pool Name", "placeholder": "dhcp-pool", "required": True},
            {"name": "ranges", "type": "text", "label": "Ranges", "placeholder": "192.168.1.100-192.168.1.200", "required": True},
        ],
        "command_template": '/ip pool add name={name} ranges={ranges}',
    },
    "cmd_radius": {
        "prompt": "Configure RADIUS client:",
        "fields": [
            {"name": "address", "type": "text", "label": "RADIUS Server IP", "placeholder": "10.0.0.10", "required": True},
            {"name": "secret", "type": "password", "label": "Shared Secret", "placeholder": "secret", "required": True},
            {"name": "service", "type": "multiselect", "label": "Services",
             "options": [
                 {"value": "hotspot", "label": "Hotspot"},
                 {"value": "login", "label": "Login"},
                 {"value": "ppp", "label": "PPP"},
                 {"value": "wireless", "label": "Wireless"},
                 {"value": "dhcp", "label": "DHCP"},
             ]},
        ],
    },
    "cmd_certificate": {
        "prompt": "Generate a self-signed certificate:",
        "fields": [
            {"name": "name", "type": "text", "label": "Certificate Name", "placeholder": "my-cert", "required": True},
            {"name": "common_name", "type": "text", "label": "Common Name (CN)", "placeholder": "router.local", "required": True},
            {"name": "days_valid", "type": "text", "label": "Valid Days", "placeholder": "3650"},
            {"name": "key_size", "type": "select", "label": "Key Size",
             "options": [
                 {"value": "2048", "label": "2048"},
                 {"value": "4096", "label": "4096"},
             ]},
        ],
    },
    "cmd_snmp": {
        "prompt": "Configure SNMP:",
        "fields": [
            {"name": "community", "type": "text", "label": "Community String", "placeholder": "my_community", "required": True},
            {"name": "contact", "type": "text", "label": "Contact", "placeholder": "admin@example.com"},
            {"name": "location", "type": "text", "label": "Location", "placeholder": "Server Room"},
            {"name": "trap_target", "type": "text", "label": "Trap Target IP", "placeholder": "10.0.0.10"},
        ],
    },
    "cmd_graphing": {
        "prompt": "Enable traffic graphing:",
        "fields": [
            {"name": "interface", "type": "text", "label": "Interface (or 'all')", "placeholder": "all", "required": True},
            {"name": "store_on_disk", "type": "select", "label": "Store on Disk",
             "options": [{"value": "yes", "label": "Yes"}, {"value": "no", "label": "No"}]},
        ],
    },
    "cmd_netwatch": {
        "prompt": "Configure Netwatch host monitor:",
        "fields": [
            {"name": "host", "type": "text", "label": "Host to Monitor", "placeholder": "8.8.8.8", "required": True},
            {"name": "interval", "type": "text", "label": "Interval", "placeholder": "30s"},
            {"name": "up_script", "type": "text", "label": "Up Script", "placeholder": ':log info "host up"'},
            {"name": "down_script", "type": "text", "label": "Down Script", "placeholder": ':log warning "host down"'},
        ],
        "command_template": '/tool netwatch add host={host} interval={interval} up-script="{up_script}" down-script="{down_script}"',
    },
    "cmd_email": {
        "prompt": "Configure email tool:",
        "fields": [
            {"name": "server", "type": "text", "label": "SMTP Server", "placeholder": "smtp.gmail.com", "required": True},
            {"name": "port", "type": "text", "label": "Port", "placeholder": "587"},
            {"name": "from", "type": "text", "label": "From Address", "placeholder": "router@example.com", "required": True},
            {"name": "user", "type": "text", "label": "SMTP Username", "placeholder": "user@example.com"},
            {"name": "password", "type": "password", "label": "SMTP Password", "placeholder": "password"},
            {"name": "tls", "type": "select", "label": "Start TLS",
             "options": [{"value": "yes", "label": "Yes"}, {"value": "no", "label": "No"}]},
        ],
        "command_template": '/tool e-mail set server={server} port={port} from="{from}" user="{user}" password="{password}" start-tls={tls}',
    },
    "cmd_igmp": {
        "prompt": "Configure IGMP proxy for multicast/IPTV:",
        "fields": [
            {"name": "upstream", "type": "text", "label": "Upstream Interface (WAN)", "placeholder": "ether1", "required": True},
            {"name": "downstream", "type": "text", "label": "Downstream Interface (LAN)", "placeholder": "bridge", "required": True},
        ],
    },
    "cmd_conntrack": {
        "prompt": "Configure connection tracking:",
        "fields": [
            {"name": "max_entries", "type": "text", "label": "Max Entries", "placeholder": "16384"},
            {"name": "tcp_established", "type": "text", "label": "TCP Established Timeout", "placeholder": "1d"},
            {"name": "udp_timeout", "type": "text", "label": "UDP Timeout", "placeholder": "30s"},
        ],
    },
}


# ═══════════════════════════════════════════════════════════════════════════
#  SETUP PROFILES — complete device configurations for common use cases
# ═══════════════════════════════════════════════════════════════════════════

SETUP_PROFILES = {
    "home_router": {
        "name": "Home Router",
        "description": (
            "Full home/SOHO router setup: WAN via DHCP on ether1, LAN bridge on remaining "
            "ports, DHCP server, DNS, NAT masquerade, basic firewall, NTP, disable insecure "
            "services, and optional WiFi."
        ),
        "params": [
            {"name": "wan_interface", "type": "text", "label": "WAN Interface", "placeholder": "ether1", "default": "ether1"},
            {"name": "lan_bridge", "type": "text", "label": "LAN Bridge Name", "placeholder": "bridge", "default": "bridge"},
            {"name": "lan_ports", "type": "text", "label": "LAN Ports (comma-sep)", "placeholder": "ether2,ether3,ether4,ether5", "default": "ether2,ether3,ether4,ether5"},
            {"name": "lan_address", "type": "text", "label": "LAN IP Address", "placeholder": "192.168.88.1/24", "default": "192.168.88.1/24"},
            {"name": "dhcp_range", "type": "text", "label": "DHCP Range", "placeholder": "192.168.88.100-192.168.88.200", "default": "192.168.88.100-192.168.88.200"},
            {"name": "dns_servers", "type": "text", "label": "DNS Servers", "placeholder": "8.8.8.8,8.8.4.4", "default": "8.8.8.8,8.8.4.4"},
            {"name": "admin_password", "type": "password", "label": "Admin Password", "placeholder": "strong password", "required": True},
            {"name": "identity", "type": "text", "label": "Device Name", "placeholder": "Home-Router", "default": "Home-Router"},
            {"name": "wifi_ssid", "type": "text", "label": "WiFi SSID (leave empty to skip)", "placeholder": "MyWiFi"},
            {"name": "wifi_password", "type": "password", "label": "WiFi Password", "placeholder": "min 8 chars"},
        ],
    },
    "enterprise_gateway": {
        "name": "Enterprise Gateway",
        "description": (
            "Enterprise edge router: static or DHCP WAN, multiple LAN segments, advanced "
            "firewall with input/forward chains, connection tracking, NTP, logging, SNMP "
            "monitoring, disabled insecure services, VPN-ready configuration."
        ),
        "params": [
            {"name": "wan_interface", "type": "text", "label": "WAN Interface", "placeholder": "ether1", "default": "ether1"},
            {"name": "wan_type", "type": "select", "label": "WAN Type",
             "options": [{"value": "dhcp", "label": "DHCP"}, {"value": "static", "label": "Static IP"}]},
            {"name": "wan_address", "type": "text", "label": "WAN Static IP (if static)", "placeholder": "203.0.113.2/30"},
            {"name": "wan_gateway", "type": "text", "label": "WAN Gateway (if static)", "placeholder": "203.0.113.1"},
            {"name": "lan_bridge", "type": "text", "label": "LAN Bridge", "placeholder": "bridge", "default": "bridge"},
            {"name": "lan_ports", "type": "text", "label": "LAN Ports", "placeholder": "ether2,ether3,ether4,ether5", "default": "ether2,ether3,ether4,ether5"},
            {"name": "lan_address", "type": "text", "label": "LAN IP", "placeholder": "10.0.1.1/24", "default": "10.0.1.1/24"},
            {"name": "dhcp_range", "type": "text", "label": "DHCP Range", "placeholder": "10.0.1.100-10.0.1.250", "default": "10.0.1.100-10.0.1.250"},
            {"name": "dns_servers", "type": "text", "label": "DNS Servers", "placeholder": "8.8.8.8,1.1.1.1", "default": "8.8.8.8,1.1.1.1"},
            {"name": "admin_password", "type": "password", "label": "Admin Password", "placeholder": "strong password", "required": True},
            {"name": "identity", "type": "text", "label": "Device Name", "placeholder": "GW-Main", "default": "GW-Main"},
            {"name": "snmp_community", "type": "text", "label": "SNMP Community", "placeholder": "my_snmp_str", "default": "private"},
            {"name": "ntp_servers", "type": "text", "label": "NTP Servers", "placeholder": "0.pool.ntp.org", "default": "0.pool.ntp.org,1.pool.ntp.org"},
        ],
    },
    "wireless_ap": {
        "name": "Wireless Access Point",
        "description": (
            "Dedicated wireless AP: bridge all ports + wireless, get IP from upstream DHCP, "
            "no NAT, no DHCP server. WiFi configured with WPA2."
        ),
        "params": [
            {"name": "bridge_name", "type": "text", "label": "Bridge Name", "placeholder": "bridge", "default": "bridge"},
            {"name": "bridge_ports", "type": "text", "label": "Bridge Ports", "placeholder": "ether1,ether2,wlan1", "default": "ether1,ether2,wlan1"},
            {"name": "mgmt_address", "type": "text", "label": "Management IP (optional)", "placeholder": "192.168.88.2/24"},
            {"name": "ssid", "type": "text", "label": "WiFi SSID", "placeholder": "Office-WiFi", "required": True},
            {"name": "passphrase", "type": "password", "label": "WiFi Password", "placeholder": "min 8 chars", "required": True},
            {"name": "band", "type": "select", "label": "Band",
             "options": [
                 {"value": "2ghz-b/g/n", "label": "2.4 GHz"},
                 {"value": "5ghz-a/n/ac", "label": "5 GHz"},
             ]},
            {"name": "identity", "type": "text", "label": "Device Name", "placeholder": "AP-Floor1", "default": "AP-Floor1"},
            {"name": "admin_password", "type": "password", "label": "Admin Password", "placeholder": "strong password", "required": True},
        ],
    },
    "managed_switch": {
        "name": "Managed Switch",
        "description": (
            "Managed Layer-2 switch: bridge all ports, optional VLAN filtering, "
            "management IP, disable routing."
        ),
        "params": [
            {"name": "bridge_name", "type": "text", "label": "Bridge Name", "placeholder": "bridge", "default": "bridge"},
            {"name": "bridge_ports", "type": "text", "label": "Bridge Ports", "placeholder": "ether1,ether2,ether3,ether4,ether5", "default": "ether1,ether2,ether3,ether4,ether5"},
            {"name": "vlan_filtering", "type": "select", "label": "VLAN Filtering",
             "options": [{"value": "no", "label": "No"}, {"value": "yes", "label": "Yes"}]},
            {"name": "mgmt_address", "type": "text", "label": "Management IP", "placeholder": "192.168.88.3/24", "default": "192.168.88.3/24"},
            {"name": "mgmt_gateway", "type": "text", "label": "Management Gateway", "placeholder": "192.168.88.1", "default": "192.168.88.1"},
            {"name": "identity", "type": "text", "label": "Device Name", "placeholder": "SW-Floor1", "default": "SW-Floor1"},
            {"name": "admin_password", "type": "password", "label": "Admin Password", "placeholder": "strong password", "required": True},
        ],
    },
    "vpn_server": {
        "name": "VPN Server (WireGuard)",
        "description": (
            "WireGuard VPN server with LAN access, firewall rules for VPN traffic, "
            "DNS forwarding, and masquerade for VPN clients."
        ),
        "params": [
            {"name": "wan_interface", "type": "text", "label": "WAN Interface", "placeholder": "ether1", "default": "ether1"},
            {"name": "wg_port", "type": "text", "label": "WireGuard Port", "placeholder": "13231", "default": "13231"},
            {"name": "wg_address", "type": "text", "label": "WG Tunnel Address", "placeholder": "10.10.10.1/24", "default": "10.10.10.1/24"},
            {"name": "lan_subnet", "type": "text", "label": "LAN Subnet to Access", "placeholder": "192.168.88.0/24", "default": "192.168.88.0/24"},
            {"name": "peer_public_key", "type": "text", "label": "First Peer Public Key", "placeholder": "Base64 key (optional)"},
            {"name": "peer_allowed", "type": "text", "label": "Peer Allowed IPs", "placeholder": "10.10.10.2/32", "default": "10.10.10.2/32"},
            {"name": "identity", "type": "text", "label": "Device Name", "placeholder": "VPN-Server", "default": "VPN-Server"},
            {"name": "admin_password", "type": "password", "label": "Admin Password", "placeholder": "", "required": True},
        ],
    },
}


# ═══════════════════════════════════════════════════════════════════════════
#  COMMAND BUILDERS for extended templates
# ═══════════════════════════════════════════════════════════════════════════

def _build_extended_commands(handler_name, values):
    """Build RouterOS commands from an extended template + user values."""
    tpl = EXTENDED_TEMPLATES.get(handler_name)
    if not tpl:
        raise ValueError(f"Unknown handler: {handler_name}")

    # Simple command_template path
    if "command_template" in tpl and tpl["command_template"]:
        cmd = tpl["command_template"]
        for k, v in values.items():
            val = v if isinstance(v, str) else ",".join(v) if isinstance(v, list) else str(v)
            cmd = cmd.replace("{" + k + "}", val)
        # Remove empty optional params
        cmd = re.sub(r'\s+\S+=\s*""', "", cmd)
        cmd = re.sub(r'\s+\S+=""', "", cmd)
        cmd = re.sub(r"\s+\S+=\s*$", "", cmd)
        return [cmd.strip()]

    # Complex multi-command builders
    return _build_complex_commands(handler_name, values)


def _build_complex_commands(handler_name, values):
    """Build multi-step command sequences for complex configurations."""
    cmds = []

    if handler_name == "cmd_dhcp_server":
        pool = values.get("pool_name", "dhcp_pool1")
        rng = values.get("pool_range", "")
        net = values.get("network", "")
        gw = values.get("gateway", "")
        dns = values.get("dns", "8.8.8.8")
        iface = values.get("interface", "bridge")
        cmds.append(f'/ip pool add name={pool} ranges={rng}')
        cmds.append(f'/ip dhcp-server network add address={net} gateway={gw} dns-server={dns}')
        cmds.append(f'/ip dhcp-server add name=dhcp1 address-pool={pool} interface={iface} disabled=no')

    elif handler_name == "cmd_ospf":
        inst = values.get("instance_name", "default")
        rid = values.get("router_id", "")
        net = values.get("network", "")
        area = values.get("area", "backbone")
        # RouterOS 7 OSPF syntax
        cmds.append(f'/routing ospf instance add name={inst} router-id={rid}')
        cmds.append(f'/routing ospf area add name={area} instance={inst}')
        cmds.append(f'/routing ospf interface-template add networks={net} area={area}')

    elif handler_name == "cmd_bgp":
        asn = values.get("as_number", "")
        rid = values.get("router_id", "")
        peer = values.get("peer_address", "")
        ras = values.get("remote_as", "")
        cmds.append(f'/routing bgp template add name=default as={asn} router-id={rid}')
        cmds.append(f'/routing bgp connection add name=peer1 remote.address={peer} remote.as={ras} template=default')

    elif handler_name == "cmd_firewall_rule":
        chain = values.get("chain", "input")
        action = values.get("action", "drop")
        proto = values.get("protocol", "")
        src = values.get("src_address", "")
        port = values.get("dst_port", "")
        comment = values.get("comment", "")
        cmd = f'/ip firewall filter add chain={chain} action={action}'
        if proto:
            cmd += f' protocol={proto}'
        if src:
            cmd += f' src-address={src}'
        if port:
            cmd += f' dst-port={port}'
        if comment:
            cmd += f' comment="{comment}"'
        cmds.append(cmd)

    elif handler_name == "cmd_firewall_mangle":
        chain = values.get("chain", "prerouting")
        action = values.get("action", "mark-connection")
        mark = values.get("new_mark", "")
        src = values.get("src_address", "")
        port = values.get("dst_port", "")
        proto = values.get("protocol", "")
        cmd = f'/ip firewall mangle add chain={chain} action={action}'
        if action == "mark-connection":
            cmd += f' new-connection-mark={mark}'
        elif action == "mark-packet":
            cmd += f' new-packet-mark={mark}'
        elif action == "mark-routing":
            cmd += f' new-routing-mark={mark}'
        if proto:
            cmd += f' protocol={proto}'
        if src:
            cmd += f' src-address={src}'
        if port:
            cmd += f' dst-port={port}'
        cmds.append(cmd)

    elif handler_name == "cmd_vlan":
        vid = values.get("vlan_id", "")
        iface = values.get("interface", "")
        name = values.get("name", f"vlan{vid}")
        cmds.append(f'/interface vlan add name={name} vlan-id={vid} interface={iface}')

    elif handler_name == "cmd_bridge":
        name = values.get("name", "bridge1")
        ports = [p.strip() for p in values.get("ports", "").split(",") if p.strip()]
        vf = values.get("vlan_filtering", "no")
        cmds.append(f'/interface bridge add name={name} vlan-filtering={vf}')
        for port in ports:
            cmds.append(f'/interface bridge port add bridge={name} interface={port}')

    elif handler_name == "cmd_queue":
        name = values.get("name", "")
        target = values.get("target", "")
        ml = values.get("max_limit", "")
        bl = values.get("burst_limit", "")
        bt = values.get("burst_time", "")
        cmd = f'/queue simple add name="{name}" target={target} max-limit={ml}'
        if bl:
            cmd += f' burst-limit={bl}'
        if bt:
            cmd += f' burst-time={bt}'
        cmds.append(cmd)

    elif handler_name == "cmd_wireguard":
        iname = values.get("interface_name", "wg0")
        port = values.get("listen_port", "13231")
        addr = values.get("address", "")
        pk = values.get("peer_public_key", "")
        pa = values.get("peer_allowed", "")
        pe = values.get("peer_endpoint", "")
        cmds.append(f'/interface wireguard add name={iname} listen-port={port}')
        cmds.append(f'/ip address add address={addr} interface={iname}')
        if pk:
            peer_cmd = f'/interface wireguard peers add interface={iname} public-key="{pk}" allowed-address={pa}'
            if pe:
                peer_cmd += f' endpoint-address={pe.split(":")[0]} endpoint-port={pe.split(":")[-1]}'
            cmds.append(peer_cmd)

    elif handler_name == "cmd_l2tp":
        pool = values.get("pool_range", "")
        secret = values.get("ipsec_secret", "")
        user = values.get("user", "")
        upass = values.get("user_pass", "")
        la = values.get("local_address", "10.0.1.1")
        cmds.append(f'/ip pool add name=l2tp-pool ranges={pool}')
        cmds.append(f'/ppp profile add name=l2tp-profile local-address={la} remote-address=l2tp-pool dns-server=8.8.8.8')
        cmds.append(f'/interface l2tp-server server set enabled=yes default-profile=l2tp-profile use-ipsec=required ipsec-secret="{secret}"')
        cmds.append(f'/ppp secret add name="{user}" password="{upass}" service=l2tp profile=l2tp-profile')

    elif handler_name == "cmd_ipsec":
        peer = values.get("peer_address", "")
        secret = values.get("secret", "")
        local_net = values.get("local_network", "")
        remote_net = values.get("remote_network", "")
        cmds.append(f'/ip ipsec profile add name=ike-profile hash-algorithm=sha256 enc-algorithm=aes-256 dh-group=modp2048')
        cmds.append(f'/ip ipsec peer add address={peer}/32 profile=ike-profile exchange-mode=ike2')
        cmds.append(f'/ip ipsec identity add peer="{peer}" auth-method=pre-shared-key secret="{secret}"')
        cmds.append(f'/ip ipsec proposal add name=ipsec-prop auth-algorithms=sha256 enc-algorithms=aes-256-cbc pfs-group=modp2048')
        cmds.append(f'/ip ipsec policy add src-address={local_net} dst-address={remote_net} tunnel=yes sa-src-address=0.0.0.0 sa-dst-address={peer} proposal=ipsec-prop')

    elif handler_name == "cmd_pptp":
        pool = values.get("pool_range", "")
        user = values.get("user", "")
        upass = values.get("user_pass", "")
        cmds.append(f'/ip pool add name=pptp-pool ranges={pool}')
        cmds.append('/ppp profile add name=pptp-profile local-address=10.0.2.1 remote-address=pptp-pool')
        cmds.append('/interface pptp-server server set enabled=yes default-profile=pptp-profile')
        cmds.append(f'/ppp secret add name="{user}" password="{upass}" service=pptp profile=pptp-profile')

    elif handler_name == "cmd_sstp":
        cert = values.get("certificate", "")
        pool = values.get("pool_range", "")
        user = values.get("user", "")
        upass = values.get("user_pass", "")
        cmds.append(f'/ip pool add name=sstp-pool ranges={pool}')
        cmds.append('/ppp profile add name=sstp-profile local-address=10.0.3.1 remote-address=sstp-pool')
        cmds.append(f'/interface sstp-server server set enabled=yes certificate={cert} default-profile=sstp-profile')
        cmds.append(f'/ppp secret add name="{user}" password="{upass}" service=sstp profile=sstp-profile')

    elif handler_name == "cmd_ovpn":
        cert = values.get("certificate", "")
        pool = values.get("pool_range", "")
        port = values.get("port", "1194")
        user = values.get("user", "")
        upass = values.get("user_pass", "")
        cmds.append(f'/ip pool add name=ovpn-pool ranges={pool}')
        cmds.append('/ppp profile add name=ovpn-profile local-address=10.0.4.1 remote-address=ovpn-pool')
        cmds.append(f'/interface ovpn-server server set enabled=yes certificate={cert} port={port} default-profile=ovpn-profile')
        cmds.append(f'/ppp secret add name="{user}" password="{upass}" service=ovpn profile=ovpn-profile')

    elif handler_name == "cmd_hotspot":
        iface = values.get("interface", "bridge")
        pool = values.get("address_pool", "")
        dns_name = values.get("dns_name", "hotspot.local")
        profile = values.get("profile_name", "hsprof1")
        cmds.append(f'/ip pool add name=hs-pool ranges={pool}')
        cmds.append(f'/ip dhcp-server network add address={pool.rsplit(".", 1)[0]}.0/24 gateway={pool.split("-")[0]} dns-server={pool.split("-")[0]}')
        cmds.append(f'/ip hotspot profile add name={profile} dns-name={dns_name} hotspot-address={pool.split("-")[0]}')
        cmds.append(f'/ip hotspot add name=hotspot1 interface={iface} address-pool=hs-pool profile={profile} disabled=no')

    elif handler_name == "cmd_capsman":
        ssid = values.get("ssid", "")
        pw = values.get("passphrase", "")
        freq = values.get("channel_freq", "")
        dp_br = values.get("datapath_bridge", "bridge1")
        cmds.append(f'/caps-man security add name=security1 authentication-types=wpa2-psk passphrase="{pw}"')
        if freq:
            cmds.append(f'/caps-man channel add name=channel1 frequency={freq}')
        cmds.append(f'/caps-man datapath add name=datapath1 bridge={dp_br}')
        cfg_cmd = f'/caps-man configuration add name=cfg1 ssid="{ssid}" security=security1 datapath=datapath1'
        if freq:
            cfg_cmd += ' channel=channel1'
        cmds.append(cfg_cmd)
        cmds.append('/caps-man provisioning add action=create-dynamic-enabled master-configuration=cfg1')
        cmds.append('/caps-man manager set enabled=yes')

    elif handler_name == "cmd_wireless":
        iface = values.get("interface", "wlan1").strip() or "wlan1"
        ssid = values.get("ssid", "")
        pw = values.get("passphrase", "")
        mode = values.get("mode", "ap-bridge")
        freq = values.get("frequency", "").strip()
        band = values.get("band", "auto")
        cmds.append(f'/interface wireless security-profiles set default mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key="{pw}"')
        cmd = f'/interface wireless set {iface} mode={mode} ssid="{ssid}" security-profile=default disabled=no'
        # Only set band if user explicitly chose one (not "auto")
        if band and band != "auto":
            cmd += f' band={band}'
        if freq:
            cmd += f' frequency={freq}'
        cmds.append(cmd)

    elif handler_name == "cmd_interface":
        action = values.get("action", "enable")
        name = values.get("name", "")
        comment = values.get("comment", "")
        if action == "enable":
            cmds.append(f'/interface enable {name}')
        elif action == "disable":
            cmds.append(f'/interface disable {name}')
        elif action == "comment":
            cmds.append(f'/interface set {name} comment="{comment}"')

    elif handler_name == "cmd_nat_rule":
        chain = values.get("chain", "srcnat")
        action = values.get("action", "masquerade")
        out_iface = values.get("out_interface", "")
        src = values.get("src_address", "")
        to_addr = values.get("to_addresses", "")
        comment = values.get("comment", "")
        cmd = f'/ip firewall nat add chain={chain} action={action}'
        if out_iface:
            cmd += f' out-interface={out_iface}'
        if src:
            cmd += f' src-address={src}'
        if to_addr:
            cmd += f' to-addresses={to_addr}'
        if comment:
            cmd += f' comment="{comment}"'
        cmds.append(cmd)

    elif handler_name == "cmd_radius":
        addr = values.get("address", "")
        secret = values.get("secret", "")
        services = values.get("service", [])
        svc_str = ",".join(services) if isinstance(services, list) else services
        cmds.append(f'/radius add address={addr} secret="{secret}" service={svc_str}')

    elif handler_name == "cmd_certificate":
        name = values.get("name", "")
        cn = values.get("common_name", "")
        days = values.get("days_valid", "3650")
        ks = values.get("key_size", "2048")
        cmds.append(f'/certificate add name={name} common-name={cn} days-valid={days} key-size={ks}')
        cmds.append(f'/certificate sign {name}')

    elif handler_name == "cmd_snmp":
        comm = values.get("community", "")
        contact = values.get("contact", "")
        loc = values.get("location", "")
        trap = values.get("trap_target", "")
        cmds.append(f'/snmp set enabled=yes contact="{contact}" location="{loc}"')
        cmds.append(f'/snmp community set public name="{comm}"')
        if trap:
            cmds.append(f'/snmp set trap-target={trap} trap-version=2')

    elif handler_name == "cmd_graphing":
        iface = values.get("interface", "all")
        store = values.get("store_on_disk", "yes")
        cmds.append(f'/tool graphing interface add interface={iface} store-on-disk={store}')
        cmds.append(f'/tool graphing resource add store-on-disk={store}')

    elif handler_name == "cmd_igmp":
        up = values.get("upstream", "")
        down = values.get("downstream", "")
        cmds.append(f'/routing igmp-proxy interface add interface={up} upstream=yes')
        cmds.append(f'/routing igmp-proxy interface add interface={down} upstream=no')

    elif handler_name == "cmd_conntrack":
        maxe = values.get("max_entries", "")
        tcp_est = values.get("tcp_established", "")
        udp_to = values.get("udp_timeout", "")
        cmd = '/ip firewall connection tracking set'
        if maxe:
            cmd += f' max-entries={maxe}'
        if tcp_est:
            cmd += f' tcp-established-timeout={tcp_est}'
        if udp_to:
            cmd += f' udp-timeout={udp_to}'
        cmds.append(cmd)

    else:
        raise ValueError(f"No complex builder for {handler_name}")

    return cmds


# ═══════════════════════════════════════════════════════════════════════════
#  SETUP PROFILE COMMAND BUILDERS
# ═══════════════════════════════════════════════════════════════════════════

def _build_setup_commands(profile_name, values):
    """Generate full RouterOS command list for a setup profile."""
    cmds = []

    if profile_name == "home_router":
        wan = values.get("wan_interface", "ether1")
        br = values.get("lan_bridge", "bridge")
        ports = [p.strip() for p in values.get("lan_ports", "ether2,ether3,ether4,ether5").split(",")]
        lan_ip = values.get("lan_address", "192.168.88.1/24")
        dhcp_rng = values.get("dhcp_range", "192.168.88.100-192.168.88.200")
        dns = values.get("dns_servers", "8.8.8.8,8.8.4.4")
        pw = values.get("admin_password", "")
        identity = values.get("identity", "Home-Router")
        ssid = values.get("wifi_ssid", "")
        wifi_pw = values.get("wifi_password", "")

        # parse network from lan_ip
        net_addr = lan_ip.rsplit(".", 1)[0] + ".0" + "/" + lan_ip.split("/")[1]
        gw_ip = lan_ip.split("/")[0]

        cmds.append(f'# ── Home Router Setup ──')
        cmds.append(f'/system identity set name="{identity}"')
        if pw:
            cmds.append(f'/user set admin password="{pw}"')
        # Bridge
        cmds.append(f'/interface bridge add name={br}')
        for p in ports:
            cmds.append(f'/interface bridge port add bridge={br} interface={p}')
        # WAN
        cmds.append(f'/ip dhcp-client add interface={wan} add-default-route=yes disabled=no')
        # LAN IP
        cmds.append(f'/ip address add address={lan_ip} interface={br}')
        # DNS
        cmds.append(f'/ip dns set servers={dns} allow-remote-requests=yes')
        # DHCP Server
        cmds.append(f'/ip pool add name=dhcp-pool ranges={dhcp_rng}')
        cmds.append(f'/ip dhcp-server network add address={net_addr} gateway={gw_ip} dns-server={gw_ip}')
        cmds.append(f'/ip dhcp-server add name=dhcp1 address-pool=dhcp-pool interface={br} disabled=no')
        # NAT
        cmds.append(f'/ip firewall nat add chain=srcnat action=masquerade out-interface={wan} comment="defconf: masquerade"')
        # Firewall input
        cmds.append(f'/ip firewall filter add chain=input connection-state=established,related action=accept comment="defconf: accept established,related"')
        cmds.append(f'/ip firewall filter add chain=input connection-state=invalid action=drop comment="defconf: drop invalid"')
        cmds.append(f'/ip firewall filter add chain=input protocol=icmp action=accept comment="defconf: accept ICMP"')
        cmds.append(f'/ip firewall filter add chain=input action=drop in-interface={wan} comment="defconf: drop all from WAN"')
        # Firewall forward
        cmds.append(f'/ip firewall filter add chain=forward connection-state=established,related action=accept comment="defconf: accept established,related"')
        cmds.append(f'/ip firewall filter add chain=forward connection-state=invalid action=drop comment="defconf: drop invalid"')
        cmds.append(f'/ip firewall filter add chain=forward action=fasttrack-connection connection-state=established,related comment="defconf: fasttrack"')
        cmds.append(f'/ip firewall filter add chain=forward action=drop connection-state=new connection-nat-state=!dstnat in-interface={wan} comment="defconf: drop from WAN not DSTNATed"')
        # Security
        cmds.append('/ip service disable telnet')
        cmds.append('/ip service disable ftp')
        cmds.append('/ip service disable www')
        cmds.append('/ip service disable api')
        cmds.append('/ip service disable api-ssl')
        cmds.append('/tool bandwidth-server set enabled=no')
        cmds.append('/ip socks set enabled=no')
        cmds.append('/ip proxy set enabled=no')
        cmds.append(f'/tool mac-server set allowed-interface-list=LAN')
        cmds.append(f'/tool mac-server mac-winbox set allowed-interface-list=LAN')
        cmds.append(f'/ip neighbor discovery-settings set discover-interface-list=LAN')
        # NTP
        cmds.append('/system ntp client set enabled=yes servers=0.pool.ntp.org,1.pool.ntp.org')
        # WiFi (optional)
        if ssid and wifi_pw:
            cmds.append(f'/interface wireless security-profiles set default mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key="{wifi_pw}"')
            cmds.append(f'/interface wireless set wlan1 mode=ap-bridge ssid="{ssid}" security-profile=default disabled=no')
            cmds.append(f'/interface bridge port add bridge={br} interface=wlan1')

    elif profile_name == "enterprise_gateway":
        wan = values.get("wan_interface", "ether1")
        wan_type = values.get("wan_type", "dhcp")
        wan_addr = values.get("wan_address", "")
        wan_gw = values.get("wan_gateway", "")
        br = values.get("lan_bridge", "bridge")
        ports = [p.strip() for p in values.get("lan_ports", "ether2,ether3,ether4,ether5").split(",")]
        lan_ip = values.get("lan_address", "10.0.1.1/24")
        dhcp_rng = values.get("dhcp_range", "10.0.1.100-10.0.1.250")
        dns = values.get("dns_servers", "8.8.8.8,1.1.1.1")
        pw = values.get("admin_password", "")
        identity = values.get("identity", "GW-Main")
        snmp_comm = values.get("snmp_community", "private")
        ntp = values.get("ntp_servers", "0.pool.ntp.org,1.pool.ntp.org")

        net_addr = lan_ip.rsplit(".", 1)[0] + ".0" + "/" + lan_ip.split("/")[1]
        gw_ip = lan_ip.split("/")[0]

        cmds.append('# ── Enterprise Gateway Setup ──')
        cmds.append(f'/system identity set name="{identity}"')
        if pw:
            cmds.append(f'/user set admin password="{pw}"')
        # Bridge
        cmds.append(f'/interface bridge add name={br}')
        for p in ports:
            cmds.append(f'/interface bridge port add bridge={br} interface={p}')
        # Interface lists
        cmds.append(f'/interface list add name=WAN')
        cmds.append(f'/interface list add name=LAN')
        cmds.append(f'/interface list member add interface={wan} list=WAN')
        cmds.append(f'/interface list member add interface={br} list=LAN')
        # WAN
        if wan_type == "dhcp":
            cmds.append(f'/ip dhcp-client add interface={wan} add-default-route=yes disabled=no')
        else:
            cmds.append(f'/ip address add address={wan_addr} interface={wan}')
            cmds.append(f'/ip route add dst-address=0.0.0.0/0 gateway={wan_gw}')
        # LAN
        cmds.append(f'/ip address add address={lan_ip} interface={br}')
        cmds.append(f'/ip dns set servers={dns} allow-remote-requests=yes')
        # DHCP
        cmds.append(f'/ip pool add name=dhcp-pool ranges={dhcp_rng}')
        cmds.append(f'/ip dhcp-server network add address={net_addr} gateway={gw_ip} dns-server={gw_ip}')
        cmds.append(f'/ip dhcp-server add name=dhcp1 address-pool=dhcp-pool interface={br} disabled=no')
        # NAT
        cmds.append(f'/ip firewall nat add chain=srcnat action=masquerade out-interface-list=WAN comment="masquerade"')
        # Firewall input
        cmds.append('/ip firewall filter add chain=input connection-state=established,related action=accept comment="accept established"')
        cmds.append('/ip firewall filter add chain=input connection-state=invalid action=drop comment="drop invalid"')
        cmds.append('/ip firewall filter add chain=input protocol=icmp action=accept comment="accept ICMP"')
        cmds.append('/ip firewall filter add chain=input in-interface-list=LAN action=accept comment="accept from LAN"')
        cmds.append('/ip firewall filter add chain=input action=drop comment="drop all else"')
        # Firewall forward
        cmds.append('/ip firewall filter add chain=forward connection-state=established,related action=accept comment="accept established"')
        cmds.append('/ip firewall filter add chain=forward connection-state=invalid action=drop comment="drop invalid"')
        cmds.append('/ip firewall filter add chain=forward action=fasttrack-connection connection-state=established,related comment="fasttrack"')
        cmds.append('/ip firewall filter add chain=forward in-interface-list=LAN action=accept comment="accept from LAN"')
        cmds.append('/ip firewall filter add chain=forward action=drop connection-state=new connection-nat-state=!dstnat in-interface-list=WAN comment="drop from WAN not DSTNATed"')
        # Security
        cmds.append('/ip service disable telnet')
        cmds.append('/ip service disable ftp')
        cmds.append('/ip service disable www')
        cmds.append('/ip service disable api')
        cmds.append('/ip service disable api-ssl')
        cmds.append('/tool bandwidth-server set enabled=no')
        cmds.append('/ip socks set enabled=no')
        cmds.append('/ip proxy set enabled=no')
        cmds.append('/tool mac-server set allowed-interface-list=LAN')
        cmds.append('/tool mac-server mac-winbox set allowed-interface-list=LAN')
        cmds.append('/ip neighbor discovery-settings set discover-interface-list=LAN')
        # NTP
        cmds.append(f'/system ntp client set enabled=yes servers={ntp}')
        # Logging
        cmds.append('/system logging add topics=critical action=memory')
        cmds.append('/system logging add topics=error action=memory')
        cmds.append('/system logging add topics=warning action=memory')
        cmds.append('/system logging add topics=firewall action=memory')
        # SNMP
        cmds.append(f'/snmp set enabled=yes')
        cmds.append(f'/snmp community set public name="{snmp_comm}"')

    elif profile_name == "wireless_ap":
        br = values.get("bridge_name", "bridge")
        ports = [p.strip() for p in values.get("bridge_ports", "ether1,ether2,wlan1").split(",")]
        mgmt = values.get("mgmt_address", "")
        ssid = values.get("ssid", "AP-WiFi")
        pw = values.get("passphrase", "")
        band = values.get("band", "2ghz-b/g/n")
        identity = values.get("identity", "AP-Floor1")
        admin_pw = values.get("admin_password", "")

        cmds.append('# ── Wireless Access Point Setup ──')
        cmds.append(f'/system identity set name="{identity}"')
        if admin_pw:
            cmds.append(f'/user set admin password="{admin_pw}"')
        # Bridge
        cmds.append(f'/interface bridge add name={br}')
        for p in ports:
            if p.lower() != 'wlan1':
                cmds.append(f'/interface bridge port add bridge={br} interface={p}')
        # WiFi
        cmds.append(f'/interface wireless security-profiles set default mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key="{pw}"')
        cmds.append(f'/interface wireless set wlan1 mode=ap-bridge ssid="{ssid}" band={band} security-profile=default disabled=no')
        cmds.append(f'/interface bridge port add bridge={br} interface=wlan1')
        # Management IP (optional - may come from DHCP upstream)
        if mgmt:
            cmds.append(f'/ip address add address={mgmt} interface={br}')
        else:
            cmds.append(f'/ip dhcp-client add interface={br} add-default-route=yes disabled=no')
        # Security
        cmds.append('/ip service disable telnet')
        cmds.append('/ip service disable ftp')
        cmds.append('/ip service disable www')
        cmds.append('/ip service disable api')
        cmds.append('/ip service disable api-ssl')
        cmds.append('/tool bandwidth-server set enabled=no')

    elif profile_name == "managed_switch":
        br = values.get("bridge_name", "bridge")
        ports = [p.strip() for p in values.get("bridge_ports", "ether1,ether2,ether3,ether4,ether5").split(",")]
        vf = values.get("vlan_filtering", "no")
        mgmt_ip = values.get("mgmt_address", "192.168.88.3/24")
        mgmt_gw = values.get("mgmt_gateway", "192.168.88.1")
        identity = values.get("identity", "SW-Floor1")
        admin_pw = values.get("admin_password", "")

        cmds.append('# ── Managed Switch Setup ──')
        cmds.append(f'/system identity set name="{identity}"')
        if admin_pw:
            cmds.append(f'/user set admin password="{admin_pw}"')
        cmds.append(f'/interface bridge add name={br} vlan-filtering={vf}')
        for p in ports:
            cmds.append(f'/interface bridge port add bridge={br} interface={p}')
        if mgmt_ip:
            cmds.append(f'/ip address add address={mgmt_ip} interface={br}')
        if mgmt_gw:
            cmds.append(f'/ip route add dst-address=0.0.0.0/0 gateway={mgmt_gw}')
        # DNS for management
        cmds.append('/ip dns set servers=8.8.8.8')
        # Security
        cmds.append('/ip service disable telnet')
        cmds.append('/ip service disable ftp')
        cmds.append('/ip service disable www')
        cmds.append('/ip service disable api')
        cmds.append('/ip service disable api-ssl')
        cmds.append('/tool bandwidth-server set enabled=no')
        cmds.append('/ip firewall filter add chain=input connection-state=established,related action=accept')
        cmds.append('/ip firewall filter add chain=input protocol=icmp action=accept')
        cmds.append(f'/ip firewall filter add chain=input src-address={mgmt_ip.rsplit(".", 1)[0]}.0/{mgmt_ip.split("/")[1]} action=accept comment="allow management subnet"')
        cmds.append('/ip firewall filter add chain=input action=drop')

    elif profile_name == "vpn_server":
        wan = values.get("wan_interface", "ether1")
        wg_port = values.get("wg_port", "13231")
        wg_addr = values.get("wg_address", "10.10.10.1/24")
        lan_sub = values.get("lan_subnet", "192.168.88.0/24")
        pk = values.get("peer_public_key", "")
        pa = values.get("peer_allowed", "10.10.10.2/32")
        identity = values.get("identity", "VPN-Server")
        admin_pw = values.get("admin_password", "")

        cmds.append('# ── VPN Server (WireGuard) Setup ──')
        cmds.append(f'/system identity set name="{identity}"')
        if admin_pw:
            cmds.append(f'/user set admin password="{admin_pw}"')
        # WireGuard
        cmds.append(f'/interface wireguard add name=wg0 listen-port={wg_port}')
        cmds.append(f'/ip address add address={wg_addr} interface=wg0')
        if pk:
            cmds.append(f'/interface wireguard peers add interface=wg0 public-key="{pk}" allowed-address={pa}')
        # Firewall: allow WG port
        cmds.append(f'/ip firewall filter add chain=input protocol=udp dst-port={wg_port} action=accept comment="allow WireGuard"')
        # NAT for VPN clients to reach LAN
        wg_net = wg_addr.rsplit(".", 1)[0] + ".0/" + wg_addr.split("/")[1]
        cmds.append(f'/ip firewall nat add chain=srcnat src-address={wg_net} dst-address={lan_sub} action=masquerade comment="VPN to LAN"')
        # Forward rules
        cmds.append(f'/ip firewall filter add chain=forward src-address={wg_net} dst-address={lan_sub} action=accept comment="VPN → LAN"')
        cmds.append(f'/ip firewall filter add chain=forward src-address={lan_sub} dst-address={wg_net} action=accept comment="LAN → VPN"')
        # Security
        cmds.append('/ip service disable telnet')
        cmds.append('/ip service disable ftp')
        cmds.append('/ip service disable www')
        cmds.append('/ip service disable api')
        cmds.append('/tool bandwidth-server set enabled=no')

    return cmds


# ═══════════════════════════════════════════════════════════════════════════
#  DESCRIBE DEVICE
# ═══════════════════════════════════════════════════════════════════════════

def describe_device(device_analysis):
    """
    Analyse a device's config and return a human-readable description of
    what the device is configured to do, what's missing, and suggestions.
    """
    if not device_analysis:
        return {
            "understood": True,
            "message": "No device analysis available. Please connect and analyse a device first.",
            "description": None,
        }

    from mikrotik.knowledge_base import infer_setup_intent

    features = device_analysis.get("features", {})
    issues = device_analysis.get("issues", [])
    score = device_analysis.get("overall_score", 0)
    identity = device_analysis.get("identity", "Unknown")
    raw_data = device_analysis.get("raw_data", {})

    # Infer intent
    # We need parsed_export but don't have it in the analysis dict.
    # Use what we can from features + raw_data.
    intent, confidence, intent_desc = infer_setup_intent(features, {}, raw_data)

    # Build description
    lines = []
    lines.append(f"**Device:** {identity}")
    lines.append(f"**Security Score:** {score}/100")
    lines.append(f"**Detected Purpose:** This device appears to be configured as {intent_desc} "
                 f"(matched: *{intent.replace('_', ' ')}* with {confidence}% confidence).")
    lines.append("")

    # Configuration summary
    lines.append("**Current Configuration Summary:**")
    if features.get("has_dhcp_server"):
        lines.append("• DHCP Server: Enabled")
    else:
        lines.append("• DHCP Server: Not configured")

    if features.get("has_masquerade") or features.get("nat_rule_count", 0) > 0:
        lines.append(f"• NAT: {features.get('nat_rule_count', 0)} rules (masquerade active)")
    else:
        lines.append("• NAT: Not configured")

    fw_count = features.get("firewall_rule_count", 0)
    lines.append(f"• Firewall: {fw_count} rules")

    if features.get("has_wireless"):
        lines.append("• Wireless: Active")
    else:
        lines.append("• Wireless: Not detected")

    lines.append(f"• Interfaces: {features.get('interface_count', 0)} detected")
    lines.append(f"• IP Addresses: {features.get('ip_address_count', 0)} configured")
    lines.append(f"• Routes: {features.get('route_count', 0)} (default route: {'yes' if features.get('has_default_route') else 'no'})")
    lines.append(f"• NTP: {'Enabled' if features.get('ntp_enabled') else 'Not configured'}")
    lines.append(f"• Users: {features.get('user_count', 0)}")

    svc_enabled = []
    for svc in ("telnet", "ftp", "www", "api", "ssh", "winbox"):
        if features.get(f"{svc}_enabled"):
            svc_enabled.append(svc)
    lines.append(f"• Enabled Services: {', '.join(svc_enabled) if svc_enabled else 'unknown'}")

    lines.append("")

    # Issues
    if issues:
        lines.append(f"**Issues Found ({len(issues)}):**")
        for iss in issues[:10]:
            sev = iss.get("severity", "medium").upper()
            lines.append(f"• [{sev}] {iss.get('title', iss.get('rule_id', '?'))}")
        if len(issues) > 10:
            lines.append(f"  ... and {len(issues) - 10} more")
    else:
        lines.append("**No issues detected!** The device appears well-configured.")

    lines.append("")

    # Suggestions based on intent
    suggestions = []
    if intent == "default_unconfigured":
        suggestions.append("This device appears unconfigured. You can say **\"set up as home router\"** or "
                          "**\"configure as enterprise gateway\"** to get started.")
    elif intent == "home_router":
        if not features.get("ntp_enabled"):
            suggestions.append("Consider enabling NTP for accurate timestamps.")
        if fw_count < 3:
            suggestions.append("Firewall rules are minimal. Say **\"secure my router\"** to harden it.")
    elif intent == "enterprise_gateway":
        if features.get("snmp_enabled") and "public" in str(raw_data.get("snmp_settings", "")).lower():
            suggestions.append("SNMP uses default 'public' community — change it for security.")
    elif intent == "wireless_ap":
        if not features.get("has_wireless"):
            suggestions.append("Wireless interface not detected but configuration looks like an AP.")

    if score < 50:
        suggestions.append(f"Score is only {score}/100. Say **\"fix all issues\"** to apply recommended fixes.")

    if suggestions:
        lines.append("**Suggestions:**")
        for s in suggestions:
            lines.append(f"• {s}")

    return {
        "understood": True,
        "type": "description",
        "message": "\n".join(lines),
        "intent": intent,
        "confidence": confidence,
        "score": score,
        "issues_count": len(issues),
        "description": "\n".join(lines),
    }


# ═══════════════════════════════════════════════════════════════════════════
#  READ-ONLY COMMAND HANDLERS (no apply needed)
# ═══════════════════════════════════════════════════════════════════════════

READ_ONLY_COMMANDS = {
    "cmd_show_interfaces": {
        "message": "Run this command to list all interfaces:",
        "commands": ["/interface print"],
    },
    "cmd_show_ips": {
        "message": "Run this command to list IP addresses:",
        "commands": ["/ip address print"],
    },
    "cmd_show_routes": {
        "message": "Run these commands to view the routing table:",
        "commands": ["/ip route print"],
    },
    "cmd_show_firewall": {
        "message": "Run these commands to view firewall rules:",
        "commands": ["/ip firewall filter print", "/ip firewall nat print"],
    },
    "cmd_wireless_info": {
        "message": "Run these commands to view wireless capabilities and supported channels.\n"
                  "Use this information when configuring WiFi to pick the correct band and frequency.",
        "commands": [
            "/interface wireless print detail",
            "/interface wireless info hw-info wlan1",
            "/interface wireless info allowed-channels wlan1",
        ],
    },
    "cmd_backup": {
        "message": "Run these commands to create a backup:",
        "commands": [
            '/system backup save name=backup-manual',
            '/export file=export-manual',
        ],
    },
    "cmd_upgrade": {
        "message": "Run these commands to check for firmware updates:",
        "commands": [
            '/system package update check-for-updates',
            '/system routerboard print',
        ],
    },
    "cmd_reboot": {
        "message": "⚠️ This will reboot the router! Run only if you're sure:",
        "commands": ['/system reboot'],
    },
    "cmd_factory_reset": {
        "message": "⚠️ DANGER: This will erase ALL configuration!",
        "commands": ['/system reset-configuration no-defaults=yes'],
    },
    "cmd_tools": {
        "message": "Troubleshooting commands:",
        "commands": [
            '/ping 8.8.8.8 count=4',
            '/tool traceroute 8.8.8.8',
            '/tool torch interface=ether1',
            '/tool profile',
        ],
    },
}

HELP_TEXT = """I can help you with a wide range of MikroTik RouterOS tasks:

**Security & Hardening:**
"Secure my router" · "Change admin password" · "Disable telnet and FTP" · "Fix all issues"

**Network Configuration:**
"Add IP address" · "Set up DHCP server" · "Configure DNS" · "Add a static route"
"Set up masquerade" · "Port forward 8080 to 192.168.1.100:80"

**Firewall:**
"Add firewall rule" · "Block an IP" · "Add address list entry" · "Configure mangle"

**VPN:**
"Set up WireGuard" · "Configure L2TP" · "IPSec site-to-site" · "SSTP" · "OpenVPN"

**Wireless:**
"Configure WiFi" · "Set up CAPsMAN" · "Change wireless security"

**Routing:**
"Add static route" · "Configure OSPF" · "Set up BGP"

**Advanced:**
"Configure VLANs" · "Set up bridge" · "QoS / bandwidth limit" · "PPPoE client"
"Hotspot setup" · "RADIUS" · "Scheduler" · "SNMP" · "Certificates"

**Device Management:**
"Describe my device" · "Set up as home router" · "Configure as enterprise gateway"
"Set up as wireless AP" · "Configure as managed switch" · "VPN server setup"

**Information:**
"Show interfaces" · "Show IP addresses" · "Show routes" · "Show firewall" · "Wireless info"
"Backup config" · "Check firmware updates" · "Reboot"

Just describe what you want in natural language!"""


# ═══════════════════════════════════════════════════════════════════════════
#  PUBLIC API
# ═══════════════════════════════════════════════════════════════════════════

def process_chat_message(message, device_analysis=None):
    """
    Process a user chat message and return an action plan.

    Returns dict:
      understood: bool
      message: str
      actions: list of action dicts (for the frontend to render)
      type: 'plan' | 'description' | 'info' | 'setup'
    """
    msg_lower = message.strip().lower()
    if not msg_lower:
        return {"understood": False, "message": "Please type a message."}

    # Try to match intents
    matched_intent = None
    for intent in INTENTS:
        for pattern in intent["keywords"]:
            if re.search(pattern, msg_lower):
                matched_intent = intent
                break
        if matched_intent:
            break

    if not matched_intent:
        return {
            "understood": False,
            "message": (
                "I'm not sure what you'd like to do. Try describing the task "
                "in different words, or type **help** to see what I can do.\n\n"
                "Examples: \"secure my router\", \"add IP address\", \"set up DHCP\", "
                "\"configure WireGuard VPN\", \"describe my device\""
            ),
        }

    handler = matched_intent.get("handler")
    rule_ids = matched_intent.get("rule_ids", [])
    resp_message = matched_intent.get("message", "")

    # ── Special handlers ──────────────────────────────────────────────
    if handler == "cmd_help":
        return {"understood": True, "message": HELP_TEXT, "type": "info", "actions": []}

    if handler == "cmd_describe_device":
        return describe_device(device_analysis)

    if handler == "cmd_setup_device":
        return _handle_setup_intent(msg_lower, device_analysis)

    # ── Read-only commands ────────────────────────────────────────────
    if handler in READ_ONLY_COMMANDS:
        ro = READ_ONLY_COMMANDS[handler]
        return {
            "understood": True,
            "type": "info",
            "message": ro["message"],
            "actions": [{
                "rule_id": handler,
                "title": ro["message"],
                "commands": ro["commands"],
                "auto": True,
                "severity": "info",
                "fix_description": "Read-only / diagnostic command",
                "is_detected": False,
                "info_only": handler in ("cmd_reboot", "cmd_factory_reset", "cmd_upgrade"),
                "suggestion": "\n".join(ro["commands"]),
            }],
        }

    # ── Extended command templates (form-based) ───────────────────────
    if handler and handler in EXTENDED_TEMPLATES:
        tpl = EXTENDED_TEMPLATES[handler]
        if tpl.get("info_only"):
            return {
                "understood": True,
                "type": "info",
                "message": resp_message + "\n" + tpl["prompt"],
                "actions": [{
                    "rule_id": handler,
                    "title": resp_message,
                    "severity": "info",
                    "fix_description": tpl["prompt"],
                    "info_only": True,
                    "suggestion": tpl["prompt"],
                    "auto": False,
                    "form": {"prompt": tpl["prompt"], "fields": tpl["fields"]},
                }],
            }
        return {
            "understood": True,
            "type": "plan",
            "message": resp_message,
            "actions": [{
                "rule_id": handler,
                "title": resp_message,
                "severity": "medium",
                "fix_description": tpl["prompt"],
                "is_detected": False,
                "auto": False,
                "form": {
                    "prompt": tpl["prompt"],
                    "fields": tpl["fields"],
                },
            }],
        }

    # ── Knowledge-base rule-driven plan ───────────────────────────────
    from mikrotik.knowledge_base import build_rules
    all_rules = {r["id"]: r for r in build_rules()}
    detected_ids = set()
    if device_analysis:
        for iss in device_analysis.get("issues", []):
            detected_ids.add(iss.get("rule_id", ""))

    if rule_ids == "__ALL__":
        # "fix all" — include everything detected
        if device_analysis:
            target_ids = list(detected_ids) if detected_ids else list(all_rules.keys())
        else:
            target_ids = list(all_rules.keys())
        resp_message = f"I'll prepare a plan for {len(target_ids)} {'detected issues' if detected_ids else 'rules'}."
    else:
        target_ids = rule_ids

    actions = []
    for rid in target_ids:
        rule = all_rules.get(rid)
        if not rule:
            continue
        is_detected = rid in detected_ids
        manual = MANUAL_TEMPLATES.get(rid)

        if manual:
            if manual.get("info_only"):
                actions.append({
                    "rule_id": rid,
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "fix_description": rule.get("fix_description", ""),
                    "is_detected": is_detected,
                    "auto": False,
                    "info_only": True,
                    "suggestion": manual["prompt"],
                })
            else:
                actions.append({
                    "rule_id": rid,
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "fix_description": rule.get("fix_description", ""),
                    "is_detected": is_detected,
                    "auto": False,
                    "form": {
                        "prompt": manual["prompt"],
                        "fields": manual["fields"],
                    },
                })
        elif rule["fix_commands"]:
            actions.append({
                "rule_id": rid,
                "title": rule["title"],
                "severity": rule["severity"],
                "fix_description": rule.get("fix_description", ""),
                "is_detected": is_detected,
                "auto": True,
                "commands": rule["fix_commands"],
            })

    return {
        "understood": True,
        "type": "plan",
        "message": resp_message,
        "actions": actions,
    }


def _handle_setup_intent(msg_lower, device_analysis):
    """Handle 'setup as ...' messages."""
    # Try to detect which profile the user wants
    profile_match = None
    if re.search(r"home|soho|basic.*router", msg_lower):
        profile_match = "home_router"
    elif re.search(r"enterprise|edge|corporate|gateway", msg_lower):
        profile_match = "enterprise_gateway"
    elif re.search(r"(wireless|wifi).*(ap|access.*point)|access.*point", msg_lower):
        profile_match = "wireless_ap"
    elif re.search(r"switch|layer.*2|l2\b", msg_lower):
        profile_match = "managed_switch"
    elif re.search(r"vpn.*server|vpn.*setup", msg_lower):
        profile_match = "vpn_server"

    if not profile_match:
        # If device is analysed and unconfigured, suggest based on intent
        if device_analysis:
            from mikrotik.knowledge_base import infer_setup_intent
            features = device_analysis.get("features", {})
            raw_data = device_analysis.get("raw_data", {})
            intent, confidence, desc = infer_setup_intent(features, {}, raw_data)
            if intent == "default_unconfigured" or confidence < 30:
                return {
                    "understood": True,
                    "type": "setup_select",
                    "message": (
                        "This device appears to be mostly unconfigured. "
                        "Which setup profile would you like to apply?"
                    ),
                    "profiles": list_setup_profiles(),
                    "actions": [],
                }

        return {
            "understood": True,
            "type": "setup_select",
            "message": (
                "I can set this device up for a specific purpose. "
                "Which profile would you like?"
            ),
            "profiles": list_setup_profiles(),
            "actions": [],
        }

    # Return profile details for the user to fill in
    profile = SETUP_PROFILES[profile_match]
    return {
        "understood": True,
        "type": "setup",
        "message": f"I'll set up this device as a **{profile['name']}**.\n\n{profile['description']}",
        "profile_id": profile_match,
        "actions": [{
            "rule_id": f"SETUP-{profile_match}",
            "title": f"Setup: {profile['name']}",
            "severity": "high",
            "fix_description": profile["description"],
            "is_detected": False,
            "auto": False,
            "form": {
                "prompt": f"Configure {profile['name']} parameters:",
                "fields": profile["params"],
            },
        }],
    }


def build_commands_from_form(rule_id, values):
    """
    Build RouterOS commands from a form submission.

    Works for:
      - KB manual rules (SEC-001, SEC-004, etc.)
      - Extended commands (cmd_ip_address, cmd_dhcp_server, etc.)
      - Setup profiles (SETUP-home_router, etc.)
    """
    # ── Setup profiles ────────────────────────────────────────────────
    if rule_id.startswith("SETUP-"):
        profile_name = rule_id[6:]  # strip "SETUP-"
        return _build_setup_commands(profile_name, values)

    # ── Extended command handlers ─────────────────────────────────────
    if rule_id.startswith("cmd_"):
        return _build_extended_commands(rule_id, values)

    # ── KB manual templates ───────────────────────────────────────────
    template = MANUAL_TEMPLATES.get(rule_id)
    if not template:
        raise ValueError(f"No template for rule '{rule_id}'")

    # Validate required fields
    for field in template.get("fields", []):
        if field.get("required") and not values.get(field["name"]):
            raise ValueError(f"Field '{field['label']}' is required")

    # Special cases
    if rule_id == "SEC-004":
        action = values.get("action", "disable")
        if action == "disable":
            return ["/ip dns set allow-remote-requests=no"]
        else:
            return [
                '/ip firewall filter add chain=input protocol=udp dst-port=53 in-interface-list=WAN action=drop comment="block DNS from WAN"',
                '/ip firewall filter add chain=input protocol=tcp dst-port=53 in-interface-list=WAN action=drop comment="block DNS from WAN"',
            ]

    if rule_id == "REL-002":
        topics = values.get("topics", [])
        if isinstance(topics, str):
            topics = [topics]
        cmds = []
        for t in topics:
            cmds.append(f'/system logging add topics={t} action=memory')
        return cmds if cmds else ['/system logging add topics=error,critical action=memory']

    if rule_id == "SEC-009":
        community = values.get("community", "")
        # Remove the insecure default 'public' community and add a proper one.
        # The remove may fail if 'public' doesn't exist — that's fine (benign).
        # The add may fail if the name already exists — also fine (benign).
        return [
            '/snmp community remove [find name=public]',
            f'/snmp community add name="{community}" read-access=yes write-access=no',
            '/snmp set enabled=yes',
        ]

    if rule_id == "WIFI-001":
        profile = values.get("profile_name", "default").strip() or "default"
        wpa_key = values.get("wpa_key", "")
        if profile.lower() == "default":
            # Update the existing default profile
            return [
                f'/interface wireless security-profiles set default mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key="{wpa_key}"',
            ]
        else:
            # Create a new profile and assign it to wlan1
            return [
                f'/interface wireless security-profiles add name="{profile}" mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key="{wpa_key}"',
                f'/interface wireless set wlan1 security-profile="{profile}"',
            ]

    # Generic template substitution
    if template.get("command_template"):
        cmd = template["command_template"]
        for k, v in values.items():
            val = v if isinstance(v, str) else ",".join(v) if isinstance(v, list) else str(v)
            cmd = cmd.replace("{" + k + "}", val)
        return [cmd]

    raise ValueError(f"Cannot build commands for {rule_id}")


def list_setup_profiles():
    """Return list of available setup profiles for the UI."""
    return [
        {
            "id": pid,
            "name": p["name"],
            "description": p["description"],
        }
        for pid, p in SETUP_PROFILES.items()
    ]


def build_setup_profile(profile_name, params, device_analysis=None):
    """
    Build complete setup commands for a profile.
    Returns dict with commands list and description.
    """
    if profile_name not in SETUP_PROFILES:
        raise ValueError(f"Unknown profile: {profile_name}")

    profile = SETUP_PROFILES[profile_name]

    # Fill defaults
    filled = {}
    for p in profile["params"]:
        val = params.get(p["name"], p.get("default", ""))
        filled[p["name"]] = val

    cmds = _build_setup_commands(profile_name, filled)
    return {
        "profile": profile_name,
        "name": profile["name"],
        "description": profile["description"],
        "commands": cmds,
        "command_count": len(cmds),
    }
