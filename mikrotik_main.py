#!/usr/bin/env python3
"""
MikroTik Network Analyzer — Main Entry Point

Interactive CLI workflow:
1. Scan the local network for MikroTik devices
2. Connect via SSH and collect configuration data
3. Analyze configurations against best-practice rules + ML model
4. Present a human-readable report of findings and intent
5. If user approves, apply fixes automatically

Usage:
    python mikrotik_main.py                  # Full interactive workflow
    python mikrotik_main.py --scan-only      # Only scan, don't connect
    python mikrotik_main.py --ip 192.168.1.1 # Target a specific device
    python mikrotik_main.py --subnet 10.0.0.0/24  # Scan a specific subnet
"""

import sys
import os
import json
import argparse
import getpass
from datetime import datetime

# Add project root to path
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_ROOT)

from mikrotik.scanner import discover_mikrotik_devices, save_scan_results
from mikrotik.connector import MikroTikConnector, save_device_data
from mikrotik.analyzer import analyze_device, save_analysis
from mikrotik.report_generator import (
    generate_network_paragraph,
    generate_fix_summary,
    generate_detailed_report,
    save_report,
)
from mikrotik.fix_applier import FixApplier

# Output directories
OUTPUT_DIR = os.path.join(PROJECT_ROOT, "output")
SCANS_DIR = os.path.join(OUTPUT_DIR, "scans")
DATA_DIR = os.path.join(OUTPUT_DIR, "device_data")
ANALYSIS_DIR = os.path.join(OUTPUT_DIR, "analysis")
REPORTS_DIR = os.path.join(OUTPUT_DIR, "reports")
FIXES_DIR = os.path.join(OUTPUT_DIR, "fixes")

for d in [OUTPUT_DIR, SCANS_DIR, DATA_DIR, ANALYSIS_DIR, REPORTS_DIR, FIXES_DIR]:
    os.makedirs(d, exist_ok=True)


def print_banner():
    print()
    print("=" * 70)
    print(r"""
    _   _      _  __        __    _       _     
   | \ | | ___| |_\ \      / /_ _| |_ ___| |__  
   |  \| |/ _ \ __|\ \ /\ / / _` | __/ __| '_ \ 
   | |\  |  __/ |_  \ V  V / (_| | || (__| | | |
   |_| \_|\___|\__|  \_/\_/ \__,_|\__\___|_| |_|
                                                  
    MikroTik Network Configuration Analyzer
    """)
    print("=" * 70)
    print("  Scan → Analyze → Report → Fix")
    print("  Focused on MikroTik RouterOS devices")
    print("=" * 70)
    print()


def step_scan(args):
    """Step 1: Scan the network for MikroTik devices."""
    print("\n" + "=" * 70)
    print("  STEP 1: Network Discovery")
    print("=" * 70)

    if args.ip:
        # Direct IP mode - skip scanning
        print(f"[*] Direct mode: targeting {args.ip}")
        devices = [{
            "ip": args.ip,
            "mac": "",
            "is_mikrotik": True,
            "mikrotik_confidence": 100,
            "open_ports": {22: "SSH"},
            "identification_methods": ["User-specified"],
            "routeros_version": "",
        }]
        return devices, []

    subnet = args.subnet if hasattr(args, 'subnet') and args.subnet else None
    workers = args.workers if hasattr(args, 'workers') and args.workers else 50

    mikrotik_devices, all_devices = discover_mikrotik_devices(
        subnet=subnet, max_workers=workers
    )
    
    # Save scan results
    save_scan_results(mikrotik_devices, all_devices, SCANS_DIR)

    if not mikrotik_devices:
        print("\n[!] No MikroTik devices found on the network.")
        print("[*] Tips:")
        print("    - Make sure MikroTik devices are powered on and connected")
        print("    - Check if you're on the same subnet")
        print("    - Try specifying the subnet: --subnet 192.168.88.0/24")
        print("    - Try direct IP: --ip 192.168.88.1")
        
        # Ask if user wants to try a specific IP
        try:
            response = input("\n[?] Enter a MikroTik IP manually (or press Enter to exit): ").strip()
            if response:
                devices = [{
                    "ip": response,
                    "mac": "",
                    "is_mikrotik": True,
                    "mikrotik_confidence": 50,
                    "open_ports": {},
                    "identification_methods": ["Manual entry"],
                    "routeros_version": "",
                }]
                return devices, all_devices
        except (KeyboardInterrupt, EOFError):
            pass
        return [], all_devices

    print(f"\n[+] Found {len(mikrotik_devices)} MikroTik device(s)")
    for i, dev in enumerate(mikrotik_devices, 1):
        print(f"    {i}. {dev['ip']} "
              f"(confidence: {dev['mikrotik_confidence']}%, "
              f"version: {dev.get('routeros_version') or 'unknown'})")

    return mikrotik_devices, all_devices


def step_connect_and_collect(mikrotik_devices, args):
    """Step 2: Connect to each device and collect configuration data."""
    print("\n" + "=" * 70)
    print("  STEP 2: Connect & Collect Configuration")
    print("=" * 70)

    all_device_data = []
    credentials_map = {}

    for device in mikrotik_devices:
        ip = device["ip"]
        print(f"\n[*] Connecting to {ip}...")

        # Determine credentials
        username = args.username if hasattr(args, 'username') and args.username else None
        password = args.password if hasattr(args, 'password') and args.password else None

        source_ip = args.source_ip if hasattr(args, 'source_ip') else None

        if username is None:
            # Try default credentials first
            connector = MikroTikConnector(ip, source_ip=source_ip)
            if not connector.connect():
                # Ask user for credentials
                print(f"\n[?] Default credentials failed for {ip}.")
                try:
                    username = input(f"    Username for {ip} [admin]: ").strip() or "admin"
                    password = getpass.getpass(f"    Password for {ip}: ")
                except (KeyboardInterrupt, EOFError):
                    print(f"\n[!] Skipping {ip}")
                    continue
                
                connector = MikroTikConnector(ip, username=username, password=password, source_ip=source_ip)
                if not connector.connect():
                    print(f"[-] Could not connect to {ip}. Skipping.")
                    continue
        else:
            connector = MikroTikConnector(ip, username=username, password=password, source_ip=source_ip)
            if not connector.connect():
                print(f"[-] Could not connect to {ip}. Skipping.")
                continue

        # Collect all data
        try:
            data = connector.collect_all_data()
            
            # Save device data
            save_device_data(data, DATA_DIR)
            
            all_device_data.append(data)
            credentials_map[ip] = {
                "username": connector.username,
                "password": connector.password,
            }
            
        except Exception as e:
            print(f"[!] Error collecting data from {ip}: {e}")
        finally:
            connector.disconnect()

    return all_device_data, credentials_map


def step_analyze(all_device_data, credentials_map):
    """Step 3: Analyze all collected configurations."""
    print("\n" + "=" * 70)
    print("  STEP 3: Configuration Analysis")
    print("=" * 70)

    all_analyses = []
    for device_data in all_device_data:
        ip = device_data.get("ip", "unknown")
        creds = credentials_map.get(ip)
        analysis = analyze_device(device_data, creds)
        save_analysis(analysis, ANALYSIS_DIR)
        all_analyses.append(analysis)

    return all_analyses


def step_report(all_analyses, mikrotik_devices, all_network_devices):
    """Step 4: Generate and display the report."""
    print("\n" + "=" * 70)
    print("  STEP 4: Network Assessment Report")
    print("=" * 70)

    # Generate human-readable paragraph
    paragraph = generate_network_paragraph(
        all_analyses,
        mikrotik_devices_info=mikrotik_devices,
        all_network_devices=all_network_devices,
    )

    # Print it
    print(paragraph)

    # Generate detailed report
    report = generate_detailed_report(
        all_analyses,
        mikrotik_devices_info=mikrotik_devices,
        all_network_devices=all_network_devices,
    )

    # Save report
    save_report(report, REPORTS_DIR, paragraph=paragraph)

    return paragraph, report


def step_fix(all_analyses, credentials_map, report, source_ip=None):
    """Step 5: Offer and apply fixes if user consents."""
    print("\n" + "=" * 70)
    print("  STEP 5: Apply Fixes")
    print("=" * 70)

    # Get fixable issues
    fix_list = generate_fix_summary(all_analyses)

    if not fix_list:
        print("\n[*] No automatically fixable issues found. No action needed.")
        return

    # Display fixes
    print(f"\n[*] {len(fix_list)} issue(s) can be automatically fixed:\n")
    for i, fix in enumerate(fix_list, 1):
        print(f"  {i}. [{fix['severity'].upper()}] {fix['device_ip']} — {fix['title']}")
        print(f"     Commands:")
        for cmd in fix['commands']:
            print(f"       {cmd}")
        print()

    # Ask for consent
    print("=" * 70)
    print("  WARNING: Applying fixes will modify device configurations.")
    print("  A backup will be created on each device before changes are applied.")
    print("=" * 70)

    try:
        response = input("\n[?] Do you want to apply these fixes? (yes/no): ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        print("\n[*] Fix application cancelled.")
        return

    if response not in ("yes", "y"):
        print("[*] Fix application declined. No changes were made.")
        return

    # Apply fixes per device
    device_ips = set(f["device_ip"] for f in fix_list)
    for ip in device_ips:
        creds = credentials_map.get(ip)
        if not creds:
            print(f"[!] No credentials for {ip}, skipping fixes.")
            continue

        source_ip = source_ip
        connector = MikroTikConnector(
            ip, username=creds["username"], password=creds["password"], source_ip=source_ip
        )
        if not connector.connect():
            print(f"[!] Could not reconnect to {ip}, skipping fixes.")
            continue

        try:
            applier = FixApplier(connector, FIXES_DIR)
            result = applier.apply_fixes(fix_list, create_backup=True)

            # Verify
            if result["succeeded"] > 0:
                applier.verify_fixes()

        except Exception as e:
            print(f"[!] Error applying fixes to {ip}: {e}")
        finally:
            connector.disconnect()

    print("\n[+] Fix application process complete.")
    print(f"[*] Fix logs saved to {FIXES_DIR}")


def main():
    parser = argparse.ArgumentParser(
        description="MikroTik Network Configuration Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python mikrotik_main.py                      # Full interactive scan + analyze + fix
  python mikrotik_main.py --ip 192.168.88.1    # Analyze a specific device
  python mikrotik_main.py --scan-only          # Only discover devices, don't connect
  python mikrotik_main.py --subnet 10.0.0.0/24 # Scan a specific subnet
  python mikrotik_main.py --username admin --password secret --ip 192.168.1.1
        """
    )
    parser.add_argument("--ip", help="Target a specific MikroTik device IP")
    parser.add_argument("--subnet", help="Subnet to scan (e.g., 192.168.1.0/24)")
    parser.add_argument("--username", "-u", help="SSH username")
    parser.add_argument("--password", "-p", help="SSH password")
    parser.add_argument("--scan-only", action="store_true", help="Only scan, don't connect")
    parser.add_argument("--no-fix", action="store_true", help="Skip the fix step")
    parser.add_argument("--workers", type=int, default=50, help="Number of parallel scan workers")
    parser.add_argument("--source-ip", help="Bind SSH connections to this local IP (routing workaround)")
    parser.add_argument("--output", "-o", help="Custom output directory")

    args = parser.parse_args()

    # Custom output directory
    if args.output:
        global OUTPUT_DIR, SCANS_DIR, DATA_DIR, ANALYSIS_DIR, REPORTS_DIR, FIXES_DIR
        OUTPUT_DIR = args.output
        SCANS_DIR = os.path.join(OUTPUT_DIR, "scans")
        DATA_DIR = os.path.join(OUTPUT_DIR, "device_data")
        ANALYSIS_DIR = os.path.join(OUTPUT_DIR, "analysis")
        REPORTS_DIR = os.path.join(OUTPUT_DIR, "reports")
        FIXES_DIR = os.path.join(OUTPUT_DIR, "fixes")
        for d in [OUTPUT_DIR, SCANS_DIR, DATA_DIR, ANALYSIS_DIR, REPORTS_DIR, FIXES_DIR]:
            os.makedirs(d, exist_ok=True)

    print_banner()

    # Step 1: Scan
    mikrotik_devices, all_network_devices = step_scan(args)
    if not mikrotik_devices:
        print("\n[*] Exiting — no devices to analyze.")
        return

    if args.scan_only:
        print("\n[*] Scan-only mode. Exiting.")
        return

    # Step 2: Connect and collect
    all_device_data, credentials_map = step_connect_and_collect(mikrotik_devices, args)
    if not all_device_data:
        print("\n[*] No device data collected. Exiting.")
        return

    # Step 3: Analyze
    all_analyses = step_analyze(all_device_data, credentials_map)

    # Step 4: Report
    paragraph, report = step_report(all_analyses, mikrotik_devices, all_network_devices)

    # Step 5: Fix (if not disabled)
    if not args.no_fix:
        step_fix(all_analyses, credentials_map, report, source_ip=getattr(args, 'source_ip', None))
    else:
        print("\n[*] Fix step skipped (--no-fix flag).")

    print("\n" + "=" * 70)
    print("  Analysis complete!")
    print(f"  Reports: {REPORTS_DIR}")
    print(f"  Device data: {DATA_DIR}")
    print(f"  Analysis: {ANALYSIS_DIR}")
    print("=" * 70 + "\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[*] Interrupted by user. Exiting.")
        sys.exit(0)
