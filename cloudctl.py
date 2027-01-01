#!/usr/bin/env python3
"""cloudctl.py - Declarative IaC & Drift Engine (Sprint 20 Phase 1)"""

import argparse, hashlib, json, os, socket, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_MANIFEST = BASE_DIR / "desired_infra.json"
STATE_FILE = BASE_DIR / "iac_state.json"

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def emit_siem_event(manifest: dict, event_type: str, severity: str, detail: str, extra: dict | None = None) -> None:
    target = manifest.get("siem_target", {})
    host, port = target.get("host", "192.168.50.10"), int(target.get("port", 5514))
    payload = {
        "app": "cloud_iac_ops", "event_type": event_type, "severity": severity,
        "stack": manifest.get("stack_name", "unknown"), "host": socket.gethostname(),
        "timestamp": utc_now(), "detail": detail, **(extra or {}),
    }
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto((json.dumps(payload) + "\n").encode("utf-8"), (host, port))
        sock.close()
    except OSError:
        pass

def inspect_config(res: dict) -> dict:
    p = Path(res["path"])
    desired_hash = sha256_text(res["content"])
    desired_mode = res.get("mode", "0640")
    if not p.exists():
        return {"id": res["id"], "type": "managed_config", "status": "MISSING", "reason": f"File missing: {p}"}
    actual_hash = sha256_text(p.read_text(encoding="utf-8", errors="replace"))
    actual_mode = oct(p.stat().st_mode & 0o777)[2:].zfill(4)
    if actual_hash != desired_hash:
        return {"id": res["id"], "type": "managed_config", "status": "DRIFTED", "reason": f"SHA256 mismatch ({actual_hash[:12]} != {desired_hash[:12]})"}
    if actual_mode != desired_mode:
        return {"id": res["id"], "type": "managed_config", "status": "DRIFTED", "reason": f"Mode drift ({actual_mode} != {desired_mode})"}
    return {"id": res["id"], "type": "managed_config", "status": "IN_SYNC", "reason": "Checksum and permissions match desired state"}

def inspect_systemd(res: dict) -> dict:
    unit = res["unit"]
    act = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True).stdout.strip()
    enb = subprocess.run(["systemctl", "is-enabled", unit], capture_output=True, text=True).stdout.strip()
    if act != res["desired_active"] or enb != res["desired_enabled"]:
        return {"id": res["id"], "type": "systemd_unit", "status": "DRIFTED", "reason": f"Expected ({res['desired_active']}/{res['desired_enabled']}), got ({act}/{enb})"}
    return {"id": res["id"], "type": "systemd_unit", "status": "IN_SYNC", "reason": f"Unit {unit} is {act}/{enb}"}

def inspect_sg(res: dict) -> dict:
    fam, tbl, req_set = res["nft_family"], res["nft_table"], res["required_set"]
    proc = subprocess.run(["sudo", "-n", "/usr/sbin/nft", "list", "table", fam, tbl], capture_output=True, text=True)
    if proc.returncode != 0:
        return {"id": res["id"], "type": "security_group", "status": "DRIFTED", "reason": f"nftables {fam} {tbl} unreadable: {proc.stderr.strip()}"}
    if req_set not in proc.stdout:
        return {"id": res["id"], "type": "security_group", "status": "DRIFTED", "reason": f"Missing set '{req_set}' in {fam} {tbl}"}
    return {"id": res["id"], "type": "security_group", "status": "IN_SYNC", "reason": f"nftables {fam} {tbl} (@{req_set}) verified"}

def evaluate_manifest(manifest: dict) -> list[dict]:
    resources = manifest.get("resources", {})
    findings = [inspect_config(c) for c in resources.get("managed_configs", [])]
    findings += [inspect_systemd(s) for s in resources.get("systemd_units", [])]
    findings += [inspect_sg(g) for g in resources.get("security_group_invariants", [])]
    return findings

def apply_manifest(manifest: dict) -> list[str]:
    actions = []
    for cfg in manifest.get("resources", {}).get("managed_configs", []):
        if inspect_config(cfg)["status"] != "IN_SYNC":
            p = Path(cfg["path"])
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(cfg["content"], encoding="utf-8")
            os.chmod(p, int(cfg.get("mode", "0640"), 8))
            actions.append(f"CONVERGED {cfg['id']} -> {p}")
    STATE_FILE.write_text(json.dumps({"stack_name": manifest.get("stack_name"), "last_applied_utc": utc_now(), "resources": evaluate_manifest(manifest)}, indent=2), encoding="utf-8")
    return actions

def cmd_plan(manifest: dict) -> int:
    findings = evaluate_manifest(manifest)
    drifted = [f for f in findings if f["status"] != "IN_SYNC"]
    print(f"\n=== IaC Plan: {manifest['stack_name']} ({manifest['environment']}) ===")
    for f in findings:
        sym = "=" if f["status"] == "IN_SYNC" else ("+" if f["status"] == "MISSING" else "~")
        print(f"  [{sym}] {f['id']:<24} {f['status']:<10} {f['reason']}")
    print(f"Summary: {len(findings) - len(drifted)} in-sync, {len(drifted)} to change.")
    return 0

def cmd_apply(manifest: dict) -> int:
    actions = apply_manifest(manifest)
    if actions:
        for a in actions: print(f"[APPLY] {a}")
        emit_siem_event(manifest, "IAC_APPLY_CONVERGED", "INFO", f"Applied {len(actions)} change(s)")
    else:
        print("[APPLY] Already in-sync (0 changes).")
    return 0

def cmd_drift_check(manifest: dict, remediate: bool) -> int:
    findings = evaluate_manifest(manifest)
    drifted = [f for f in findings if f["status"] != "IN_SYNC"]
    if not drifted:
        print(f"[DRIFT-CHECK] CLEAN: All {len(findings)} resources match desired state.")
        return 0
    print(f"[DRIFT-CHECK] DRIFT DETECTED ({len(drifted)} resource(s)):")
    for d in drifted: print(f"  - {d['id']}: {d['reason']}")
    if remediate:
        actions = apply_manifest(manifest)
        remaining = [f for f in evaluate_manifest(manifest) if f["status"] != "IN_SYNC"]
        detail = f"Auto-remediated {len(actions)} resource(s); remaining={len(remaining)}"
        print(f"[DRIFT-REMEDIATE] {detail}")
        emit_siem_event(manifest, "IAC_DRIFT_REMEDIATED", "MEDIUM", detail, {"remediated": actions})
        return 0 if not remaining else 2
    emit_siem_event(manifest, "IAC_DRIFT_DETECTED", "HIGH", f"Drift on {[d['id'] for d in drifted]}", {"drifted": drifted})
    return 2

def main() -> int:
    parser = argparse.ArgumentParser(prog="cloudctl")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("plan")
    sub.add_parser("apply")
    p_drift = sub.add_parser("drift-check")
    p_drift.add_argument("--remediate", action="store_true")
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    if args.command == "plan": return cmd_plan(manifest)
    if args.command == "apply": return cmd_apply(manifest)
    if args.command == "drift-check": return cmd_drift_check(manifest, args.remediate)
    return 1

if __name__ == "__main__":
    sys.exit(main())
