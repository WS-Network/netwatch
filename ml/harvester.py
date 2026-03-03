"""
NetWatch GitHub Config Harvester
=================================
Fetches real-world MikroTik RouterOS configuration files from public
GitHub repositories and converts them into ML training samples.

Sources:
  - eworm-de/routeros-scripts        (community scripts & configs)
  - floeff/routeros-configuration     (personal RouterOS configs)
  - KrystianD/mikrotik_configurator   (.rsc Jinja2 templates)
  - Raw .rsc / .txt files from GitHub search results

All configs are parsed through our config_parser to extract the same 39
numeric features used by the autoencoder.
"""

import os
import re
import json
import time
import urllib.request
import urllib.error
from datetime import datetime


# ---------------------------------------------------------------------------
# GitHub API helpers
# ---------------------------------------------------------------------------

GITHUB_API = "https://api.github.com"
RAW_BASE = "https://raw.githubusercontent.com"
USER_AGENT = "NetWatch-Config-Harvester/1.0"

# Known repos with MikroTik configs
KNOWN_REPOS = [
    {
        "owner": "eworm-de",
        "repo": "routeros-scripts",
        "description": "Community RouterOS scripts & config snippets",
        "paths": [""],  # search whole repo
        "extensions": [".rsc"],
    },
    {
        "owner": "floeff",
        "repo": "routeros-configuration",
        "description": "Personal RouterOS config files for various devices",
        "paths": [""],
        "extensions": [".rsc", ".txt", ".conf", ""],
    },
    {
        "owner": "KrystianD",
        "repo": "mikrotik_configurator",
        "description": "MikroTik config templates using Jinja2",
        "paths": ["templates", ""],
        "extensions": [".rsc", ".jinja2", ".j2", ".txt"],
    },
]


def _request(url, token=None):
    """Make an HTTP GET request with optional GitHub token."""
    headers = {"User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = f"token {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            # 401 = bad/missing token, 403 = rate limit — return empty
            print(f"[!] GitHub API {e.code} for {url[:80]}...")
            return None
        raise


def _fetch_raw(url, token=None):
    """Fetch raw file content from a URL."""
    headers = {"User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = f"token {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            print(f"[!] GitHub {e.code} fetching {url[:80]}...")
        return None
    except Exception:
        return None


def _is_routeros_config(text):
    """
    Heuristic: does this text look like RouterOS config / script?
    Checks for common RouterOS command patterns.
    """
    if not text or len(text) < 40:
        return False
    ros_patterns = [
        r"^/ip\s", r"^/interface\s", r"^/system\s", r"^/tool\s",
        r"^/routing\s", r"^/user\s", r"^/snmp\s", r"^/queue\s",
        r"^\s*add\s+.*=", r"^\s*set\s+.*=",
        r"/ip firewall", r"/ip address", r"/ip route",
        r"/ip service", r"/ip dns",
    ]
    lines = text.splitlines()
    matches = 0
    for line in lines[:80]:
        for pat in ros_patterns:
            if re.search(pat, line.strip(), re.IGNORECASE):
                matches += 1
                break
    # Need at least a few RouterOS-like lines
    return matches >= 2


# ---------------------------------------------------------------------------
# Repo-level harvester
# ---------------------------------------------------------------------------

def list_repo_files(owner, repo, path="", extensions=None, token=None):
    """
    List files in a GitHub repo directory via the Trees API.
    Returns list of dicts with {path, download_url, size}.
    """
    url = f"{GITHUB_API}/repos/{owner}/{repo}/git/trees/HEAD?recursive=1"
    data = _request(url, token)
    if not data or "tree" not in data:
        return []

    results = []
    ext_set = set(extensions or [])

    for item in data["tree"]:
        if item.get("type") != "blob":
            continue
        fpath = item["path"]

        # Filter by path prefix
        if path and not fpath.startswith(path):
            continue

        # Filter by extension
        if ext_set:
            _, ext = os.path.splitext(fpath)
            if ext not in ext_set and "" not in ext_set:
                continue

        # Skip obviously non-config files
        skip_exts = {".md", ".py", ".png", ".jpg", ".svg", ".yml", ".yaml",
                     ".json", ".toml", ".lock", ".gitignore", ".license"}
        _, fext = os.path.splitext(fpath.lower())
        if fext in skip_exts:
            continue

        results.append({
            "path": fpath,
            "download_url": f"{RAW_BASE}/{owner}/{repo}/HEAD/{fpath}",
            "size": item.get("size", 0),
        })

    return results


def harvest_repo(owner, repo, extensions=None, token=None, max_files=50,
                 progress_callback=None):
    """
    Download and parse config files from a GitHub repo.
    Returns list of dicts: {path, source, features, text_preview}.
    """
    from mikrotik.config_parser import extract_features_from_export_only

    files = list_repo_files(owner, repo, extensions=extensions, token=token)
    # Limit to avoid rate-limiting
    files = files[:max_files]

    results = []
    for i, f in enumerate(files):
        if progress_callback:
            progress_callback(i + 1, len(files), f["path"])

        text = _fetch_raw(f["download_url"], token)
        if not text:
            continue

        if not _is_routeros_config(text):
            continue

        try:
            features = extract_features_from_export_only(text)
            # Check that we got meaningful features (not all zeros)
            nonzero = sum(1 for v in features.values() if v and v != 0)
            if nonzero < 3:
                continue

            results.append({
                "path": f["path"],
                "source": f"{owner}/{repo}",
                "features": features,
                "text_preview": text[:300],
                "lines": len(text.splitlines()),
            })
        except Exception:
            continue

        # Polite delay to avoid rate limiting
        time.sleep(0.3)

    return results


# ---------------------------------------------------------------------------
# Search GitHub for more MikroTik configs
# ---------------------------------------------------------------------------

def search_github_configs(query="mikrotik routeros extension:rsc", token=None,
                          max_results=30, progress_callback=None):
    """
    Use GitHub code search API to find .rsc files across all repos.
    Requires a GitHub personal access token (the search API mandates auth).
    Returns list of {path, source, features, text_preview}.
    """
    if not token:
        raise ValueError(
            "GitHub Code Search requires a personal access token. "
            "Create one at https://github.com/settings/tokens (no special scopes needed) "
            "and paste it in the Token field."
        )

    from mikrotik.config_parser import extract_features_from_export_only

    url = (f"{GITHUB_API}/search/code?"
           f"q={urllib.request.quote(query)}"
           f"&per_page={min(max_results, 100)}")

    data = _request(url, token)
    if not data or "items" not in data:
        return []

    results = []
    items = data["items"][:max_results]

    for i, item in enumerate(items):
        if progress_callback:
            progress_callback(i + 1, len(items), item.get("name", ""))

        repo_full = item.get("repository", {}).get("full_name", "")
        path = item.get("path", "")
        raw_url = f"{RAW_BASE}/{repo_full}/HEAD/{path}"

        text = _fetch_raw(raw_url, token)
        if not text or not _is_routeros_config(text):
            continue

        try:
            features = extract_features_from_export_only(text)
            nonzero = sum(1 for v in features.values() if v and v != 0)
            if nonzero < 3:
                continue

            results.append({
                "path": path,
                "source": repo_full,
                "features": features,
                "text_preview": text[:300],
                "lines": len(text.splitlines()),
            })
        except Exception:
            continue

        time.sleep(0.5)  # Respect rate limit

    return results


# ---------------------------------------------------------------------------
# Built-in RouterOS config templates (no network needed)
# ---------------------------------------------------------------------------

def generate_builtin_configs():
    """
    Hand-crafted RouterOS /export snippets representing common real-world
    setups. These are NOT synthetic random data — they mimic actual configs
    you'd find on deployed MikroTik devices.
    """
    configs = []

    # ── 1. Small office / SOHO router ────────────────────────────────
    configs.append(("soho_router", """\
/interface bridge add name=bridge1
/ip address add address=192.168.1.1/24 interface=bridge1
/ip address add address=10.0.0.2/30 interface=ether1
/ip dhcp-server add address-pool=dhcp_pool disabled=no interface=bridge1 name=dhcp1
/ip pool add name=dhcp_pool ranges=192.168.1.100-192.168.1.200
/ip dhcp-server network add address=192.168.1.0/24 gateway=192.168.1.1 dns-server=8.8.8.8,8.8.4.4
/ip dns set allow-remote-requests=yes servers=8.8.8.8,8.8.4.4
/ip firewall filter add chain=input action=accept protocol=icmp
/ip firewall filter add chain=input action=accept connection-state=established,related
/ip firewall filter add chain=input action=accept src-address=192.168.1.0/24
/ip firewall filter add chain=input action=drop
/ip firewall filter add chain=forward action=accept connection-state=established,related
/ip firewall filter add chain=forward action=accept src-address=192.168.1.0/24
/ip firewall filter add chain=forward action=drop
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1
/ip route add dst-address=0.0.0.0/0 gateway=10.0.0.1
/ip service set telnet disabled=yes
/ip service set ftp disabled=yes
/ip service set api disabled=yes
/system ntp client set enabled=yes
/system clock set time-zone-name=Europe/Berlin
/tool bandwidth-server set enabled=no
"""))

    # ── 2. ISP CPE / access point ────────────────────────────────────
    configs.append(("isp_cpe", """\
/interface wireless set wlan1 mode=ap-bridge ssid=ISP-Client-AP band=2ghz-b/g/n frequency=auto
/interface bridge add name=LAN
/interface bridge port add bridge=LAN interface=ether2
/interface bridge port add bridge=LAN interface=wlan1
/ip address add address=10.10.10.1/24 interface=LAN
/ip address add address=172.16.0.55/30 interface=ether1
/ip dhcp-server add address-pool=pool1 disabled=no interface=LAN name=dhcp
/ip pool add name=pool1 ranges=10.10.10.100-10.10.10.200
/ip dhcp-server network add address=10.10.10.0/24 gateway=10.10.10.1
/ip dns set allow-remote-requests=yes servers=1.1.1.1,1.0.0.1
/ip firewall filter add chain=input action=accept connection-state=established,related
/ip firewall filter add chain=input action=accept protocol=icmp
/ip firewall filter add chain=input action=drop in-interface=ether1
/ip firewall filter add chain=forward action=accept connection-state=established,related
/ip firewall filter add chain=forward action=drop connection-state=invalid
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1
/ip route add dst-address=0.0.0.0/0 gateway=172.16.0.54
/ip service set telnet disabled=yes
/ip service set ftp disabled=yes
/ip service set www disabled=yes
/ip service set api disabled=yes
/system ntp client set enabled=yes
"""))

    # ── 3. Enterprise edge router (hardened) ─────────────────────────
    configs.append(("enterprise_edge", """\
/user add name=netadmin group=full password=REDACTED
/user set admin disabled=yes
/ip firewall filter add chain=input action=accept connection-state=established,related
/ip firewall filter add chain=input action=accept protocol=icmp limit=10/5s,5:packet
/ip firewall filter add chain=input action=accept src-address=10.0.0.0/8 dst-port=22 protocol=tcp
/ip firewall filter add chain=input action=accept src-address=10.0.0.0/8 dst-port=8291 protocol=tcp
/ip firewall filter add chain=input action=drop
/ip firewall filter add chain=forward action=accept connection-state=established,related
/ip firewall filter add chain=forward action=drop connection-state=invalid
/ip firewall filter add chain=forward action=accept src-address=10.0.0.0/8
/ip firewall filter add chain=forward action=accept src-address=172.16.0.0/12
/ip firewall filter add chain=forward action=drop
/ip firewall filter add chain=output action=accept
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1
/ip firewall nat add chain=dstnat action=dst-nat dst-port=443 protocol=tcp to-addresses=10.0.1.10 to-ports=443
/ip firewall nat add chain=dstnat action=dst-nat dst-port=80 protocol=tcp to-addresses=10.0.1.10 to-ports=80
/ip service set telnet disabled=yes
/ip service set ftp disabled=yes
/ip service set www disabled=yes
/ip service set api disabled=yes
/ip service set api-ssl disabled=yes
/ip address add address=203.0.113.2/30 interface=ether1
/ip address add address=10.0.0.1/24 interface=bridge-lan
/ip address add address=10.0.1.1/24 interface=bridge-dmz
/ip address add address=172.16.0.1/24 interface=bridge-mgmt
/ip route add dst-address=0.0.0.0/0 gateway=203.0.113.1
/ip dns set allow-remote-requests=no
/system ntp client set enabled=yes primary-ntp=pool.ntp.org
/system logging add topics=firewall action=disk
/system logging add topics=error action=disk
/system logging add topics=critical action=disk
/snmp set enabled=no
/tool bandwidth-server set enabled=no
/ip proxy set enabled=no
/ip socks set enabled=no
"""))

    # ── 4. VPN concentrator / hub ────────────────────────────────────
    configs.append(("vpn_hub", """\
/interface l2tp-server server set enabled=yes default-profile=vpn-profile
/ppp profile add name=vpn-profile local-address=10.99.0.1 remote-address=vpn-pool dns-server=10.99.0.1
/ip pool add name=vpn-pool ranges=10.99.0.10-10.99.0.250
/ppp secret add name=user1 password=REDACTED service=l2tp profile=vpn-profile
/ppp secret add name=user2 password=REDACTED service=l2tp profile=vpn-profile
/ip ipsec proposal set default enc-algorithms=aes-256-cbc,aes-128-cbc pfs-group=modp2048
/ip firewall filter add chain=input action=accept protocol=udp dst-port=500,4500
/ip firewall filter add chain=input action=accept protocol=udp dst-port=1701
/ip firewall filter add chain=input action=accept connection-state=established,related
/ip firewall filter add chain=input action=accept protocol=icmp
/ip firewall filter add chain=input action=drop
/ip firewall filter add chain=forward action=accept connection-state=established,related
/ip firewall filter add chain=forward action=accept src-address=10.99.0.0/24
/ip firewall filter add chain=forward action=drop
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1 src-address=10.99.0.0/24
/ip address add address=198.51.100.5/29 interface=ether1
/ip address add address=10.99.0.1/24 interface=bridge-vpn
/ip route add dst-address=0.0.0.0/0 gateway=198.51.100.1
/ip service set telnet disabled=yes
/ip service set ftp disabled=yes
/ip service set api disabled=yes
/ip service set www disabled=yes
/system ntp client set enabled=yes
/tool bandwidth-server set enabled=no
"""))

    # ── 5. WISP / wireless ISP tower ─────────────────────────────────
    configs.append(("wisp_tower", """\
/interface wireless set wlan1 mode=ap-bridge ssid=WISP-Sector1 band=5ghz-a/n/ac frequency=5180 channel-width=20/40mhz-Ce
/interface wireless set wlan2 mode=ap-bridge ssid=WISP-Sector2 band=5ghz-a/n/ac frequency=5260 channel-width=20/40mhz-Ce
/interface bridge add name=bridge-clients
/interface bridge port add bridge=bridge-clients interface=wlan1
/interface bridge port add bridge=bridge-clients interface=wlan2
/ip address add address=10.20.0.1/22 interface=bridge-clients
/ip address add address=172.31.0.2/30 interface=ether1
/ip pool add name=client-pool ranges=10.20.0.10-10.20.3.250
/ip dhcp-server add address-pool=client-pool disabled=no interface=bridge-clients name=dhcp-clients
/ip dhcp-server network add address=10.20.0.0/22 gateway=10.20.0.1 dns-server=10.20.0.1
/ip dns set allow-remote-requests=yes servers=8.8.8.8,1.1.1.1
/queue simple add name=client-shaper target=10.20.0.0/22 max-limit=100M/100M
/ip firewall filter add chain=input action=accept connection-state=established,related
/ip firewall filter add chain=input action=accept protocol=icmp
/ip firewall filter add chain=input action=accept src-address=10.20.0.0/22 dst-port=8291 protocol=tcp
/ip firewall filter add chain=input action=drop in-interface=ether1
/ip firewall filter add chain=forward action=fasttrack-connection connection-state=established,related
/ip firewall filter add chain=forward action=accept connection-state=established,related
/ip firewall filter add chain=forward action=drop connection-state=invalid
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1
/ip route add dst-address=0.0.0.0/0 gateway=172.31.0.1
/ip service set telnet disabled=yes
/ip service set ftp disabled=yes
/ip service set api disabled=yes
/system ntp client set enabled=yes
/snmp set enabled=yes community=public
/tool bandwidth-server set enabled=no
"""))

    # ── 6. Home router (minimal config) ──────────────────────────────
    configs.append(("home_basic", """\
/interface bridge add name=bridge
/interface bridge port add bridge=bridge interface=ether2
/interface bridge port add bridge=bridge interface=ether3
/interface bridge port add bridge=bridge interface=ether4
/interface wireless set wlan1 mode=ap-bridge ssid=Home-WiFi band=2ghz-b/g/n
/interface bridge port add bridge=bridge interface=wlan1
/ip address add address=192.168.88.1/24 interface=bridge
/ip dhcp-client add interface=ether1 disabled=no
/ip dhcp-server add address-pool=default-dhcp disabled=no interface=bridge name=defconf
/ip pool add name=default-dhcp ranges=192.168.88.10-192.168.88.254
/ip dhcp-server network add address=192.168.88.0/24 gateway=192.168.88.1 dns-server=192.168.88.1
/ip dns set allow-remote-requests=yes
/ip firewall filter add chain=input action=accept connection-state=established,related
/ip firewall filter add chain=input action=drop in-interface=ether1
/ip firewall filter add chain=forward action=accept connection-state=established,related
/ip firewall filter add chain=forward action=drop connection-state=invalid
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1
/system ntp client set enabled=yes
"""))

    # ── 7. Hotspot gateway ───────────────────────────────────────────
    configs.append(("hotspot_gw", """\
/interface bridge add name=bridge-hotspot
/interface bridge port add bridge=bridge-hotspot interface=wlan1
/interface bridge port add bridge=bridge-hotspot interface=ether2
/ip address add address=10.5.50.1/24 interface=bridge-hotspot
/ip address add address=192.168.1.2/24 interface=ether1
/ip pool add name=hs-pool ranges=10.5.50.10-10.5.50.250
/ip dhcp-server add address-pool=hs-pool disabled=no interface=bridge-hotspot name=hs-dhcp
/ip dhcp-server network add address=10.5.50.0/24 gateway=10.5.50.1 dns-server=10.5.50.1
/ip hotspot profile add name=hsprof hotspot-address=10.5.50.1 html-directory=flash/hotspot dns-name=hotspot.local
/ip hotspot add name=hs1 interface=bridge-hotspot address-pool=hs-pool profile=hsprof
/ip hotspot user profile add name=default rate-limit=2M/2M shared-users=1
/ip hotspot user add name=guest password=guest profile=default
/ip dns set allow-remote-requests=yes servers=8.8.8.8,1.1.1.1
/ip firewall filter add chain=input action=accept connection-state=established,related
/ip firewall filter add chain=input action=accept protocol=icmp
/ip firewall filter add chain=input action=drop in-interface=ether1
/ip firewall filter add chain=forward action=accept connection-state=established,related
/ip firewall filter add chain=forward action=drop connection-state=invalid
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1
/ip route add dst-address=0.0.0.0/0 gateway=192.168.1.1
/ip service set telnet disabled=yes
/ip service set ftp disabled=yes
/tool bandwidth-server set enabled=no
/system ntp client set enabled=yes
"""))

    # ── 8. Misconfigured / insecure device ───────────────────────────
    configs.append(("insecure_device", """\
/ip address add address=192.168.88.1/24 interface=ether1
/ip dns set allow-remote-requests=yes
/ip service set telnet disabled=no
/ip service set ftp disabled=no
/ip service set www disabled=no
/ip service set api disabled=no
/ip service set ssh disabled=no
/ip service set winbox disabled=no
/tool bandwidth-server set enabled=yes
/ip socks set enabled=yes
/ip proxy set enabled=yes
/snmp set enabled=yes community=public
"""))

    # ── 9. RouterOS v7 default config ────────────────────────────────
    configs.append(("ros7_default", """\
/interface bridge add name=bridge
/interface list add name=WAN
/interface list add name=LAN
/interface list member add interface=ether1 list=WAN
/interface list member add interface=bridge list=LAN
/interface bridge port add bridge=bridge interface=ether2
/interface bridge port add bridge=bridge interface=ether3
/interface bridge port add bridge=bridge interface=ether4
/interface bridge port add bridge=bridge interface=ether5
/interface wireless set wlan1 mode=ap-bridge ssid=MikroTik band=2ghz-b/g/n disabled=no
/interface bridge port add bridge=bridge interface=wlan1
/ip address add address=192.168.88.1/24 interface=bridge
/ip dhcp-client add interface=ether1 disabled=no
/ip dhcp-server add address-pool=default-dhcp disabled=no interface=bridge name=defconf
/ip pool add name=default-dhcp ranges=192.168.88.10-192.168.88.254
/ip dhcp-server network add address=192.168.88.0/24 gateway=192.168.88.1 dns-server=192.168.88.1
/ip dns set allow-remote-requests=yes
/ip firewall filter add chain=input action=accept connection-state=established,related,untracked
/ip firewall filter add chain=input action=drop in-interface-list=!LAN
/ip firewall filter add chain=forward action=accept connection-state=established,related,untracked
/ip firewall filter add chain=forward action=accept in-interface-list=LAN
/ip firewall filter add chain=forward action=drop
/ip firewall nat add chain=srcnat action=masquerade out-interface-list=WAN
/system ntp client set enabled=yes
/tool mac-server set allowed-interface-list=LAN
/tool bandwidth-server set enabled=no
"""))

    # ── 10. CAPsMAN controller ───────────────────────────────────────
    configs.append(("capsman_controller", """\
/caps-man manager set enabled=yes
/caps-man configuration add name=cfg1 ssid=Office-WiFi mode=ap channel.frequency=2412 datapath.bridge=bridge-lan
/caps-man provisioning add action=create-dynamic-enabled master-configuration=cfg1
/interface bridge add name=bridge-lan
/ip address add address=10.0.0.1/24 interface=bridge-lan
/ip address add address=192.168.1.2/30 interface=ether1
/ip dhcp-server add address-pool=lan-pool disabled=no interface=bridge-lan name=dhcp-lan
/ip pool add name=lan-pool ranges=10.0.0.100-10.0.0.250
/ip dhcp-server network add address=10.0.0.0/24 gateway=10.0.0.1 dns-server=10.0.0.1
/ip dns set allow-remote-requests=yes servers=8.8.8.8,1.1.1.1
/ip firewall filter add chain=input action=accept connection-state=established,related
/ip firewall filter add chain=input action=accept protocol=icmp
/ip firewall filter add chain=input action=accept protocol=udp dst-port=5246,5247 comment="CAPsMAN"
/ip firewall filter add chain=input action=accept src-address=10.0.0.0/24 dst-port=8291 protocol=tcp comment="Winbox from LAN"
/ip firewall filter add chain=input action=drop in-interface=ether1
/ip firewall filter add chain=forward action=accept connection-state=established,related
/ip firewall filter add chain=forward action=drop connection-state=invalid
/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1
/ip route add dst-address=0.0.0.0/0 gateway=192.168.1.1
/ip service set telnet disabled=yes
/ip service set ftp disabled=yes
/ip service set api disabled=yes
/ip service set www disabled=yes
/system ntp client set enabled=yes
/system logging add topics=caps-man action=memory
/tool bandwidth-server set enabled=no
"""))

    return configs


# ---------------------------------------------------------------------------
# High-level harvest orchestrator
# ---------------------------------------------------------------------------

class ConfigHarvester:
    """Orchestrates config harvesting from multiple sources."""

    def __init__(self, pipeline, github_token=None):
        self.pipeline = pipeline
        self.github_token = github_token
        self.log = []

    def harvest_builtin(self):
        """Import all built-in config templates. No network needed."""
        configs = generate_builtin_configs()
        imported = 0
        for label, text in configs:
            try:
                self.pipeline.import_config_text(text, label=f"builtin:{label}")
                imported += 1
                self.log.append({"source": f"builtin:{label}", "status": "ok"})
            except Exception as e:
                self.log.append({"source": f"builtin:{label}", "status": "error", "error": str(e)})
        return {
            "source": "builtin_templates",
            "total": len(configs),
            "imported": imported,
        }

    def harvest_repo(self, owner, repo, extensions=None, max_files=50,
                     progress_callback=None):
        """Harvest configs from a single GitHub repo."""
        results = harvest_repo(owner, repo, extensions=extensions,
                               token=self.github_token, max_files=max_files,
                               progress_callback=progress_callback)
        imported = 0
        for r in results:
            try:
                self.pipeline.import_config_text(
                    r["text_preview"],  # We use full text from features
                    label=f"github:{r['source']}/{r['path']}",
                )
                # Actually we already parsed features, add directly
                self.pipeline.add_real_sample(r["features"],
                                             device_ip=f"github:{r['source']}")
                imported += 1
                self.log.append({
                    "source": f"github:{r['source']}/{r['path']}",
                    "status": "ok",
                    "features_found": sum(1 for v in r["features"].values() if v),
                })
            except Exception as e:
                self.log.append({
                    "source": f"github:{r['source']}/{r['path']}",
                    "status": "error",
                    "error": str(e),
                })
        return {
            "source": f"github:{owner}/{repo}",
            "files_found": len(results),
            "imported": imported,
        }

    def harvest_known_repos(self, max_per_repo=30, progress_callback=None):
        """Harvest from all known MikroTik config repositories."""
        total_imported = 0
        repo_results = []

        for repo_info in KNOWN_REPOS:
            try:
                result = self.harvest_repo(
                    repo_info["owner"],
                    repo_info["repo"],
                    extensions=repo_info.get("extensions"),
                    max_files=max_per_repo,
                    progress_callback=progress_callback,
                )
                total_imported += result["imported"]
                repo_results.append(result)
            except Exception as e:
                repo_results.append({
                    "source": f"github:{repo_info['owner']}/{repo_info['repo']}",
                    "error": str(e),
                    "imported": 0,
                })

        return {
            "total_imported": total_imported,
            "repos": repo_results,
        }

    def harvest_search(self, query="mikrotik routeros extension:rsc",
                       max_results=30, progress_callback=None):
        """Search GitHub for MikroTik configs."""
        results = search_github_configs(
            query=query, token=self.github_token,
            max_results=max_results, progress_callback=progress_callback,
        )
        imported = 0
        for r in results:
            try:
                self.pipeline.add_real_sample(r["features"],
                                             device_ip=f"search:{r['source']}")
                imported += 1
            except Exception:
                pass

        return {
            "source": "github_search",
            "query": query,
            "files_found": len(results),
            "imported": imported,
        }

    def harvest_all(self, progress_callback=None):
        """
        Run full harvest: builtin templates + known repos + GitHub search.
        Returns comprehensive result dict.
        """
        results = {}

        # 1. Built-in (instant, no network)
        if progress_callback:
            progress_callback(0, 3, "Loading built-in config templates...")
        results["builtin"] = self.harvest_builtin()

        # 2. Known repos
        if progress_callback:
            progress_callback(1, 3, "Fetching configs from known GitHub repos...")
        try:
            results["known_repos"] = self.harvest_known_repos(
                progress_callback=progress_callback)
        except Exception as e:
            results["known_repos"] = {"error": str(e), "total_imported": 0}

        # 3. GitHub search
        if progress_callback:
            progress_callback(2, 3, "Searching GitHub for more configs...")
        try:
            results["search"] = self.harvest_search(
                progress_callback=progress_callback)
        except Exception as e:
            results["search"] = {"error": str(e), "imported": 0}

        total = (results["builtin"].get("imported", 0) +
                 results.get("known_repos", {}).get("total_imported", 0) +
                 results.get("search", {}).get("imported", 0))

        results["total_imported"] = total
        results["total_real_samples"] = len(self.pipeline.real_samples)

        return results
