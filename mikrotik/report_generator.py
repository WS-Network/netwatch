"""
MikroTik Network Report Generator
Generates human-readable network assessment reports including:
- What devices were found on the network
- What the setup appears to be trying to do
- What issues were detected
- Recommended approach for best configuration
- List of fixes that can be applied

Produces both a text paragraph for console output and a detailed JSON report.
"""

import json
import os
from datetime import datetime


def generate_network_paragraph(all_analyses, mikrotik_devices_info=None, all_network_devices=None):
    """
    Generate a human-readable paragraph describing the network, its intent,
    issues found, and recommended approach.
    
    Args:
        all_analyses: list of DeviceAnalysis objects
        mikrotik_devices_info: list of scanner results (from scanner.py)
        all_network_devices: list of all devices found on network
    
    Returns:
        str: A multi-paragraph text report
    """
    if not all_analyses:
        return (
            "No MikroTik devices were analyzed. Either no MikroTik devices were found on the "
            "network, or the scanner could not connect to them. Please check that MikroTik "
            "devices are powered on and accessible via SSH (port 22)."
        )

    # Count totals
    total_network_devices = len(all_network_devices) if all_network_devices else 0
    total_mikrotik = len(all_analyses)
    total_issues = sum(len(a.issues) for a in all_analyses)
    total_critical = sum(len(a.critical_issues) for a in all_analyses)
    total_high = sum(len(a.high_issues) for a in all_analyses)
    total_medium = sum(len(a.medium_issues) for a in all_analyses)
    avg_score = sum(a.overall_score for a in all_analyses) / len(all_analyses) if all_analyses else 0

    # Build the paragraph
    paragraphs = []

    # --- Paragraph 1: What we see on the network ---
    p1 = "NETWORK OVERVIEW\n"
    if total_network_devices > 0:
        p1 += (
            f"We scanned the local network and discovered {total_network_devices} active device(s). "
            f"Of these, {total_mikrotik} device(s) were identified as MikroTik RouterOS devices. "
        )
    else:
        p1 += f"We identified and connected to {total_mikrotik} MikroTik RouterOS device(s). "

    # List each device
    for analysis in all_analyses:
        name = analysis.device_name or "unnamed"
        version = analysis.routeros_version or "unknown version"
        p1 += f"Device at {analysis.device_ip} ('{name}', RouterOS {version}). "

    paragraphs.append(p1)

    # --- Paragraph 2: What we think each device is for ---
    p2 = "SETUP INTENT ANALYSIS\n"
    for analysis in all_analyses:
        name = analysis.device_name or analysis.device_ip
        intent = analysis.setup_intent_description
        confidence = analysis.setup_intent_confidence
        p2 += (
            f"The device '{name}' at {analysis.device_ip} appears to be configured as "
            f"{intent} (confidence: {confidence}%). "
        )

        # Add specific observations
        features = analysis.features
        observations = []
        if features.get("has_dhcp_server"):
            observations.append("it provides DHCP services to the network")
        if features.get("has_masquerade") or features.get("nat_rule_count", 0) > 0:
            observations.append("it performs NAT/masquerade for internet access")
        if features.get("has_wireless"):
            observations.append("it provides wireless connectivity")
        if features.get("firewall_rule_count", 0) > 0:
            observations.append(f"it has {features['firewall_rule_count']} firewall rules")
        if features.get("interface_count", 0) > 0:
            observations.append(f"it manages {features['interface_count']} interfaces")

        if observations:
            p2 += "Specifically, " + ", ".join(observations) + ". "

    paragraphs.append(p2)

    # --- Paragraph 3: Issues found ---
    p3 = "ISSUES DETECTED\n"
    if total_issues == 0:
        p3 += (
            "Our analysis found no significant configuration issues across the scanned devices. "
            "The MikroTik configuration appears to follow best practices."
        )
    else:
        p3 += (
            f"Our analysis detected {total_issues} configuration issue(s) across "
            f"{total_mikrotik} device(s): {total_critical} critical, {total_high} high, "
            f"{total_medium} medium severity. "
            f"The average configuration health score is {avg_score:.0f}/100. "
        )

        # List critical and high issues
        for analysis in all_analyses:
            severe = analysis.critical_issues + analysis.high_issues
            if severe:
                p3 += f"\n\nDevice {analysis.device_ip} ({analysis.device_name or 'unnamed'}) "
                p3 += f"— Score: {analysis.overall_score}/100:\n"
                for issue in severe:
                    p3 += f"  [{issue.severity.upper()}] {issue.title}: {issue.details}\n"

                # Also list medium issues briefly
                if analysis.medium_issues:
                    p3 += f"  Plus {len(analysis.medium_issues)} medium-severity issue(s): "
                    p3 += ", ".join(i.title for i in analysis.medium_issues) + "\n"

    paragraphs.append(p3)

    # --- Paragraph 4: Recommended approach ---
    p4 = "RECOMMENDED APPROACH\n"
    if total_issues == 0:
        p4 += (
            "No immediate action is required. We recommend periodic re-scanning to maintain "
            "security posture and detect configuration drift."
        )
    else:
        p4 += "To bring the network to an optimal configuration, we recommend the following approach:\n\n"

        # Priority 1: Critical
        if total_critical > 0:
            p4 += "PRIORITY 1 — Critical (address immediately):\n"
            for analysis in all_analyses:
                for issue in analysis.critical_issues:
                    p4 += f"  • [{analysis.device_ip}] {issue.title}\n"
                    if issue.fix_description:
                        p4 += f"    Fix: {issue.fix_description}\n"
            p4 += "\n"

        # Priority 2: High
        if total_high > 0:
            p4 += "PRIORITY 2 — High (address within 24 hours):\n"
            for analysis in all_analyses:
                for issue in analysis.high_issues:
                    p4 += f"  • [{analysis.device_ip}] {issue.title}\n"
                    if issue.fix_description:
                        p4 += f"    Fix: {issue.fix_description}\n"
            p4 += "\n"

        # Priority 3: Medium
        if total_medium > 0:
            p4 += "PRIORITY 3 — Medium (address in scheduled maintenance):\n"
            for analysis in all_analyses:
                for issue in analysis.medium_issues:
                    p4 += f"  • [{analysis.device_ip}] {issue.title}\n"
            p4 += "\n"

        # Count auto-fixable
        auto_fixable = sum(len(a.get_fixable_issues()) for a in all_analyses)
        if auto_fixable > 0:
            p4 += (
                f"\n{auto_fixable} of these issues can be automatically fixed via SSH commands. "
                f"If you approve, we can apply these fixes to the affected devices."
            )

    paragraphs.append(p4)

    return "\n" + ("\n\n" + "=" * 70 + "\n\n").join(paragraphs) + "\n"


def generate_fix_summary(all_analyses):
    """
    Generate a summary of all fixable issues and the commands that would be applied.
    
    Returns:
        list of dicts, each with: device_ip, rule_id, title, commands
    """
    fix_list = []
    for analysis in all_analyses:
        for issue in analysis.get_fixable_issues():
            fix_list.append({
                "device_ip": analysis.device_ip,
                "device_name": analysis.device_name,
                "rule_id": issue.rule_id,
                "severity": issue.severity,
                "title": issue.title,
                "description": issue.fix_description,
                "commands": issue.fix_commands,
            })
    return fix_list


def generate_detailed_report(all_analyses, mikrotik_devices_info=None, all_network_devices=None):
    """
    Generate a complete detailed JSON report.
    """
    report = {
        "report_generated": datetime.now().isoformat(),
        "summary": {
            "total_devices_scanned": len(all_network_devices) if all_network_devices else 0,
            "mikrotik_devices_found": len(all_analyses),
            "total_issues": sum(len(a.issues) for a in all_analyses),
            "critical_issues": sum(len(a.critical_issues) for a in all_analyses),
            "high_issues": sum(len(a.high_issues) for a in all_analyses),
            "medium_issues": sum(len(a.medium_issues) for a in all_analyses),
            "low_issues": sum(len(a.low_issues) for a in all_analyses),
            "average_score": sum(a.overall_score for a in all_analyses) / len(all_analyses) if all_analyses else 0,
            "auto_fixable_issues": sum(len(a.get_fixable_issues()) for a in all_analyses),
        },
        "devices": [a.to_dict() for a in all_analyses],
        "fixes": generate_fix_summary(all_analyses),
    }

    if all_network_devices:
        report["network_scan"] = all_network_devices

    return report


def save_report(report, output_dir, paragraph=None):
    """Save report to disk."""
    os.makedirs(output_dir, exist_ok=True)
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    # Save JSON report
    json_file = os.path.join(output_dir, f"report_{timestamp}.json")
    with open(json_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False, default=str)
    
    # Save text paragraph
    if paragraph:
        txt_file = os.path.join(output_dir, f"report_{timestamp}.txt")
        with open(txt_file, "w", encoding="utf-8") as f:
            f.write(paragraph)
    
    # Save latest
    latest_json = os.path.join(output_dir, "report_latest.json")
    with open(latest_json, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False, default=str)
    
    if paragraph:
        latest_txt = os.path.join(output_dir, "report_latest.txt")
        with open(latest_txt, "w", encoding="utf-8") as f:
            f.write(paragraph)
    
    print(f"[*] Report saved to {json_file}")
    return json_file
