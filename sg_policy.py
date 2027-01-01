#!/usr/bin/env python3
"""sg_policy.py - Stateful Cloud Security Group & East-West Micro-Segmentation (Sprint 20 Phase 3)"""

import argparse, json, socket, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path

TABLE_FAMILY, TABLE_NAME = "inet", "cloud_microseg"
SIEM_HOST, SIEM_PORT = "192.168.50.10", 5514

NFT_RULESET = f"""table {TABLE_FAMILY} {TABLE_NAME} {{
    chain east_west_guard {{
        type filter hook input priority 5; policy accept;
        ct state established,related accept
        iifname "lo" accept
        # Security Group: Allow exchange-tier FIX gateway (TCP/9876) only from management/DR subnet
        ip saddr 192.168.50.0/24 tcp dport 9876 counter accept
        # Default-deny unauthorized lateral probes to exchange gateway port 9876 with prefix logging
        tcp dport 9876 log prefix "CLOUD_SG_DENY: " counter drop
    }}
}}
"""

def emit_siem(event_type: str, severity: str, detail: str) -> None:
    payload = {
        "app": "cloud_iac_ops", "event_type": event_type, "severity": severity,
        "table": f"{TABLE_FAMILY} {TABLE_NAME}", "timestamp": datetime.now(timezone.utc).isoformat(),
        "detail": detail,
    }
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto((json.dumps(payload) + "\n").encode("utf-8"), (SIEM_HOST, SIEM_PORT))
        s.close()
    except OSError:
        pass

def cmd_apply() -> int:
    subprocess.run(["sudo", "/usr/sbin/nft", "delete", "table", TABLE_FAMILY, TABLE_NAME], capture_output=True)
    proc = subprocess.run(["sudo", "/usr/sbin/nft", "-f", "-"], input=NFT_RULESET, capture_output=True, text=True)
    if proc.returncode != 0:
        print(f"[SG-ERROR] Failed to apply {TABLE_FAMILY} {TABLE_NAME}: {proc.stderr.strip()}")
        return 1
    emit_siem("CLOUD_SG_APPLIED", "INFO", f"Applied stateful east-west micro-segmentation ({TABLE_FAMILY} {TABLE_NAME})")
    print(f"[SG-APPLY] Active stateful security group: {TABLE_FAMILY} {TABLE_NAME} (TCP/9876 restricted to 192.168.50.0/24 + lo)")
    return 0

def cmd_audit() -> int:
    proc = subprocess.run(["sudo", "/usr/sbin/nft", "list", "table", TABLE_FAMILY, TABLE_NAME], capture_output=True, text=True)
    if proc.returncode != 0:
        print(f"[SG-AUDIT] MISSING: {TABLE_FAMILY} {TABLE_NAME} is not loaded")
        return 2
    print(f"[SG-AUDIT] ACTIVE ({TABLE_FAMILY} {TABLE_NAME}):\n{proc.stdout.strip()}")
    return 0

def cmd_remove() -> int:
    subprocess.run(["sudo", "/usr/sbin/nft", "delete", "table", TABLE_FAMILY, TABLE_NAME], capture_output=True)
    print(f"[SG-REMOVE] Removed {TABLE_FAMILY} {TABLE_NAME}")
    return 0

def main() -> int:
    p = argparse.ArgumentParser(prog="sg_policy")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("apply")
    sub.add_parser("audit")
    sub.add_parser("remove")
    args = p.parse_args()
    if args.command == "apply": return cmd_apply()
    if args.command == "audit": return cmd_audit()
    if args.command == "remove": return cmd_remove()
    return 1

if __name__ == "__main__":
    sys.exit(main())
