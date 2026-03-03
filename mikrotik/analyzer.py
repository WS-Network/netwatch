"""
MikroTik Configuration Analyzer
Runs all knowledge-base rules against a device's configuration and produces
a structured findings report.

Also coordinates with the ML model for anomaly detection.
"""

import json
import os
from datetime import datetime

from . import config_parser
from . import knowledge_base


class AnalysisResult:
    """Container for a single rule check result."""

    def __init__(self, rule, is_issue, details):
        self.rule_id = rule["id"]
        self.category = rule["category"]
        self.severity = rule["severity"]
        self.title = rule["title"]
        self.description = rule["description"]
        self.is_issue = is_issue
        self.details = details
        self.fix_commands = rule.get("fix_commands", [])
        self.fix_description = rule.get("fix_description", "")
        self.references = rule.get("references", [])

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "is_issue": self.is_issue,
            "details": self.details,
            "fix_commands": self.fix_commands,
            "fix_description": self.fix_description,
            "references": self.references,
        }


class DeviceAnalysis:
    """Full analysis result for a single device."""

    def __init__(self, device_ip):
        self.device_ip = device_ip
        self.device_name = ""
        self.routeros_version = ""
        self.analysis_time = datetime.now().isoformat()
        self.findings = []  # List of AnalysisResult
        self.features = {}
        self.setup_intent = ""
        self.setup_intent_confidence = 0
        self.setup_intent_description = ""
        self.ml_anomalies = []
        self.overall_score = 100  # Start at 100, deduct for issues

    @property
    def issues(self):
        return [f for f in self.findings if f.is_issue]

    @property
    def critical_issues(self):
        return [f for f in self.issues if f.severity == "critical"]

    @property
    def high_issues(self):
        return [f for f in self.issues if f.severity == "high"]

    @property
    def medium_issues(self):
        return [f for f in self.issues if f.severity == "medium"]

    @property
    def low_issues(self):
        return [f for f in self.issues if f.severity == "low"]

    def compute_score(self):
        """Compute an overall security/health score (0-100)."""
        score = 100
        for finding in self.issues:
            if finding.severity == "critical":
                score -= 20
            elif finding.severity == "high":
                score -= 12
            elif finding.severity == "medium":
                score -= 5
            elif finding.severity == "low":
                score -= 2
        self.overall_score = max(0, score)
        return self.overall_score

    def get_fixable_issues(self):
        """Return issues that have automated fix commands."""
        return [f for f in self.issues if f.fix_commands]

    def to_dict(self):
        return {
            "device_ip": self.device_ip,
            "device_name": self.device_name,
            "routeros_version": self.routeros_version,
            "analysis_time": self.analysis_time,
            "overall_score": self.overall_score,
            "setup_intent": self.setup_intent,
            "setup_intent_confidence": self.setup_intent_confidence,
            "setup_intent_description": self.setup_intent_description,
            "total_findings": len(self.findings),
            "total_issues": len(self.issues),
            "critical_count": len(self.critical_issues),
            "high_count": len(self.high_issues),
            "medium_count": len(self.medium_issues),
            "low_count": len(self.low_issues),
            "findings": [f.to_dict() for f in self.findings],
            "features": {k: v for k, v in self.features.items() if not isinstance(v, (bytes,))},
            "ml_anomalies": self.ml_anomalies,
        }


def analyze_device(device_data, credentials_info=None):
    """
    Run full analysis on a device's collected data.
    
    Args:
        device_data: dict from MikroTikConnector.collect_all_data()
        credentials_info: optional dict with username/password used for connection
    
    Returns:
        DeviceAnalysis object with all findings.
    """
    ip = device_data.get("ip", "unknown")
    analysis = DeviceAnalysis(ip)
    analysis.device_name = device_data.get("device_name", "")
    analysis.routeros_version = device_data.get("routeros_version", "")

    # Parse the export config
    export_text = device_data.get("export", "")
    parsed_export = config_parser.parse_export(export_text)

    # Get raw command outputs
    raw_data = device_data.get("raw", {})

    # Inject credentials info for password check
    if credentials_info:
        raw_data["_credentials_used"] = credentials_info

    # Extract features for ML model
    features = config_parser.extract_config_features(parsed_export, raw_data)
    analysis.features = features

    # Infer setup intent
    intent_name, intent_confidence, intent_desc = knowledge_base.infer_setup_intent(
        features, parsed_export, raw_data
    )
    analysis.setup_intent = intent_name
    analysis.setup_intent_confidence = intent_confidence
    analysis.setup_intent_description = intent_desc

    # Run all rules
    rules = knowledge_base.build_rules()
    print(f"[*] Running {len(rules)} configuration checks on {ip}...")

    for rule in rules:
        try:
            is_issue, details = rule["check"](features, parsed_export, raw_data)
            result = AnalysisResult(rule, is_issue, details)
            analysis.findings.append(result)
            if is_issue:
                severity_icon = {
                    "critical": "!!!",
                    "high": "!! ",
                    "medium": "!  ",
                    "low": ".  ",
                    "info": "   ",
                }.get(rule["severity"], "   ")
                print(f"  [{severity_icon}] {rule['id']}: {rule['title']}")
                print(f"        -> {details}")
        except Exception as e:
            print(f"  [ERR] Rule {rule['id']} failed: {e}")

    # Compute overall score
    analysis.compute_score()

    # Try ML anomaly detection
    try:
        from . import ml_model
        anomalies = ml_model.detect_anomalies(features)
        analysis.ml_anomalies = anomalies
        if anomalies:
            print(f"  [ML] {len(anomalies)} anomalies detected by ML model")
    except Exception as e:
        print(f"  [ML] ML model not available: {e}")

    print(f"\n[*] Analysis complete for {ip}:")
    print(f"    Score: {analysis.overall_score}/100")
    print(f"    Issues: {len(analysis.issues)} ({len(analysis.critical_issues)} critical, "
          f"{len(analysis.high_issues)} high, {len(analysis.medium_issues)} medium, "
          f"{len(analysis.low_issues)} low)")
    print(f"    Setup Intent: {analysis.setup_intent} ({analysis.setup_intent_confidence}% confidence)")

    return analysis


def analyze_multiple_devices(devices_data_list, credentials_map=None):
    """
    Analyze multiple devices and return a network-wide report.
    
    Args:
        devices_data_list: list of device data dicts
        credentials_map: optional dict of ip -> {username, password}
    
    Returns:
        list of DeviceAnalysis objects
    """
    analyses = []
    for device_data in devices_data_list:
        ip = device_data.get("ip", "unknown")
        creds = (credentials_map or {}).get(ip)
        analysis = analyze_device(device_data, creds)
        analyses.append(analysis)
    return analyses


def save_analysis(analysis, output_dir):
    """Save analysis results to disk."""
    os.makedirs(output_dir, exist_ok=True)
    
    ip_safe = analysis.device_ip.replace(".", "_")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    filename = os.path.join(output_dir, f"analysis_{ip_safe}_{timestamp}.json")
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(analysis.to_dict(), f, indent=2, ensure_ascii=False, default=str)
    
    # Save latest
    latest = os.path.join(output_dir, f"analysis_{ip_safe}_latest.json")
    with open(latest, "w", encoding="utf-8") as f:
        json.dump(analysis.to_dict(), f, indent=2, ensure_ascii=False, default=str)
    
    print(f"[*] Analysis saved to {filename}")
    return filename
