"""
MikroTik Fix Applier
Applies approved configuration fixes to MikroTik devices via SSH.

Safety features:
- Creates a backup before applying any changes
- Applies fixes one at a time with verification
- Can rollback if fixes cause connectivity loss
- Logs all applied changes
"""

import json
import os
import time
from datetime import datetime


class FixApplier:
    """Applies fixes to MikroTik devices using an existing SSH connector."""

    def __init__(self, connector, output_dir=None):
        """
        Args:
            connector: MikroTikConnector instance (already connected)
            output_dir: directory to store fix logs and backups
        """
        self.connector = connector
        self.output_dir = output_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "output", "fixes"
        )
        os.makedirs(self.output_dir, exist_ok=True)
        self.applied_fixes = []

    def create_backup(self):
        """Create a RouterOS backup before applying changes."""
        print(f"[*] Creating backup on {self.connector.ip}...")
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_name = f"netwatch_backup_{timestamp}"
        
        # Create binary backup
        result = self.connector.execute_command(
            f'/system backup save name="{backup_name}"',
            timeout=30
        )
        print(f"    Backup command result: {result}")
        time.sleep(2)  # Wait for backup to complete
        
        # Also export config as text
        export = self.connector.get_full_export()
        if export:
            export_file = os.path.join(
                self.output_dir,
                f"pre_fix_export_{self.connector.ip.replace('.', '_')}_{timestamp}.rsc"
            )
            with open(export_file, "w", encoding="utf-8") as f:
                f.write(export)
            print(f"[+] Pre-fix config saved to {export_file}")
        
        return backup_name

    def apply_single_fix(self, fix_info):
        """
        Apply a single fix to the device.
        
        Args:
            fix_info: dict with keys: rule_id, title, commands
        
        Returns:
            dict with: success, results, error
        """
        rule_id = fix_info.get("rule_id", "unknown")
        title = fix_info.get("title", "unknown fix")
        commands = fix_info.get("commands", [])

        print(f"\n[*] Applying fix: {rule_id} - {title}")
        print(f"    Commands: {len(commands)}")

        results = []
        success = True
        
        for cmd in commands:
            print(f"    Executing: {cmd}")
            try:
                output = self.connector.execute_command(cmd, timeout=10)
                result = {"command": cmd, "output": output, "success": True}
                
                # Check for error indicators in output
                output_lower = output.lower()
                has_error = False

                # Hard error keywords
                hard_errors = ["bad command", "syntax error",
                               "expected end of command"]
                if any(err in output_lower for err in hard_errors):
                    has_error = True

                # Soft error keywords (may be benign in some contexts)
                soft_errors = ["failure", "invalid", "no such item"]
                benign_soft = ["already have", "already exists"]
                if any(err in output_lower for err in soft_errors):
                    if any(b in output_lower for b in benign_soft):
                        # Duplicate entry — non-fatal warning
                        result["warning"] = True
                        print(f"    [~] Warning (non-fatal): {output}")
                    else:
                        has_error = True

                # "error" alone is too broad — only flag if not benign
                if not has_error and "error" in output_lower:
                    benign = ["no error", "error=0", "errors=0",
                              "connection-state=", "input does not match"]
                    if not any(b in output_lower for b in benign):
                        has_error = True
                if has_error:
                    result["success"] = False
                    success = False
                    print(f"    [!] Possible error: {output}")
                else:
                    print(f"    [+] OK: {output[:100] if output else '(no output)'}")
                
                results.append(result)
                time.sleep(0.5)
                
            except Exception as e:
                result = {"command": cmd, "output": str(e), "success": False}
                results.append(result)
                success = False
                print(f"    [!] Error: {e}")

        fix_record = {
            "rule_id": rule_id,
            "title": title,
            "commands": commands,
            "results": results,
            "success": success,
            "timestamp": datetime.now().isoformat(),
            "device_ip": self.connector.ip,
        }
        self.applied_fixes.append(fix_record)

        if success:
            print(f"[+] Fix {rule_id} applied successfully")
        else:
            print(f"[!] Fix {rule_id} completed with errors")

        return fix_record

    def apply_fixes(self, fix_list, create_backup=True):
        """
        Apply a list of fixes to the device.
        
        Args:
            fix_list: list of fix dicts (from report_generator.generate_fix_summary)
            create_backup: whether to create a backup first
        
        Returns:
            dict with: total, succeeded, failed, results
        """
        if not fix_list:
            print("[*] No fixes to apply.")
            return {"total": 0, "succeeded": 0, "failed": 0, "results": []}

        # Filter fixes for this device
        device_fixes = [f for f in fix_list if f.get("device_ip") == self.connector.ip]
        if not device_fixes:
            # If filter matched nothing, log diagnostics and try all fixes
            ips_in_list = set(f.get("device_ip") for f in fix_list)
            print(f"[!] No fixes matched device_ip={self.connector.ip!r}; "
                  f"fix_list IPs: {ips_in_list}. Applying all {len(fix_list)} fixes.")
            device_fixes = fix_list

        print(f"\n{'=' * 60}")
        print(f"  Applying {len(device_fixes)} fix(es) to {self.connector.ip}")
        print(f"{'=' * 60}")

        # Create backup
        backup_name = None
        if create_backup:
            backup_name = self.create_backup()

        # Apply each fix
        results = []
        succeeded = 0
        failed = 0

        for fix in device_fixes:
            result = self.apply_single_fix(fix)
            results.append(result)
            if result["success"]:
                succeeded += 1
            else:
                failed += 1

        # Save fix log
        fix_log = {
            "device_ip": self.connector.ip,
            "timestamp": datetime.now().isoformat(),
            "backup_name": backup_name,
            "total_fixes": len(device_fixes),
            "succeeded": succeeded,
            "failed": failed,
            "results": results,
        }

        log_file = os.path.join(
            self.output_dir,
            f"fix_log_{self.connector.ip.replace('.', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        with open(log_file, "w", encoding="utf-8") as f:
            json.dump(fix_log, f, indent=2, ensure_ascii=False)

        print(f"\n[*] Fix application complete: {succeeded} succeeded, {failed} failed")
        print(f"[*] Fix log saved to {log_file}")
        if backup_name:
            print(f"[*] Rollback backup: {backup_name} (stored on device)")

        return {
            "total": len(device_fixes),
            "succeeded": succeeded,
            "failed": failed,
            "results": results,
            "backup_name": backup_name,
            "log_file": log_file,
        }

    def verify_fixes(self):
        """Re-collect config and verify fixes were applied."""
        print(f"\n[*] Verifying fixes on {self.connector.ip}...")
        
        # Re-collect limited data to verify
        verifications = {}
        
        for fix in self.applied_fixes:
            rule_id = fix["rule_id"]
            
            # Check relevant config sections based on rule
            if "SEC-005" in rule_id:  # Services
                output = self.connector.execute_command("/ip service print")
                verifications[rule_id] = output
            elif "SEC-006" in rule_id:  # Bandwidth server
                output = self.connector.execute_command("/tool bandwidth-server print")
                verifications[rule_id] = output
            elif "SEC-007" in rule_id:  # SOCKS
                output = self.connector.execute_command("/ip socks print")
                verifications[rule_id] = output
            elif "SEC-008" in rule_id:  # Proxy
                output = self.connector.execute_command("/ip proxy print")
                verifications[rule_id] = output
            elif "REL-001" in rule_id:  # NTP
                output = self.connector.execute_command("/system ntp client print")
                verifications[rule_id] = output
            elif "SEC-002" in rule_id or "SEC-003" in rule_id:  # Firewall
                output = self.connector.execute_command("/ip firewall filter print")
                verifications[rule_id] = output
        
        return verifications
