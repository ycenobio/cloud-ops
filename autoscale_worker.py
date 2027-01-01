#!/usr/bin/env python3
"""autoscale_worker.py - Horizontal Auto-Scaler with Cgroups v2 Slice Enforcement (Sprint 20 Phase 2)"""

import argparse, json, socket, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CONF_FILE = BASE_DIR / "managed/autoscale.conf"
SIEM_HOST, SIEM_PORT = "192.168.50.10", 5514

def load_policy() -> dict:
    cfg = {"min_workers": 1, "max_workers": 3, "scale_up_queue_pct": 75, "scale_down_queue_pct": 25}
    if CONF_FILE.exists():
        for line in CONF_FILE.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.strip().split("=", 1)
                if k in cfg: cfg[k] = int(v)
    return cfg

def active_workers(max_w: int) -> list[int]:
    active = []
    for i in range(1, max_w + 1):
        res = subprocess.run(["systemctl", "is-active", f"exchange-worker@{i}.service"], capture_output=True, text=True)
        if res.stdout.strip() == "active": active.append(i)
    return active

def emit_siem(action: str, queue_pct: int, before: int, after: int) -> None:
    payload = {
        "app": "cloud_iac_ops", "event_type": "CLOUD_AUTOSCALE_EVENT", "severity": "INFO",
        "action": action, "queue_pct": queue_pct, "workers_before": before, "workers_after": after,
        "slice": "exchange-workers.slice", "timestamp": datetime.now(timezone.utc).isoformat(),
        "detail": f"Autoscaler {action}: queue={queue_pct}% -> workers {before}->{after}",
    }
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto((json.dumps(payload) + "\n").encode("utf-8"), (SIEM_HOST, SIEM_PORT))
        s.close()
    except OSError: pass

def main() -> int:
    p = argparse.ArgumentParser(prog="autoscale_worker")
    p.add_argument("--queue-pct", type=int, required=True, help="Simulated queue depth percentage (0-100)")
    args = p.parse_args()
    pol = load_policy()
    cur = active_workers(pol["max_workers"])
    n_before = len(cur)
    target = n_before

    if args.queue_pct >= pol["scale_up_queue_pct"] and n_before < pol["max_workers"]:
        target = min(pol["max_workers"], n_before + 1)
    elif args.queue_pct <= pol["scale_down_queue_pct"] and n_before > pol["min_workers"]:
        target = max(pol["min_workers"], n_before - 1)

    for i in range(1, pol["max_workers"] + 1):
        unit = f"exchange-worker@{i}.service"
        if i <= target and i not in cur:
            subprocess.run(["sudo", "systemctl", "start", unit], check=True)
        elif i > target and i in cur:
            subprocess.run(["sudo", "systemctl", "stop", unit], check=True)

    action = "SCALE_OUT" if target > n_before else ("SCALE_IN" if target < n_before else "NO_OP")
    if action != "NO_OP": emit_siem(action, args.queue_pct, n_before, target)
    print(f"[AUTOSCALE] action={action} queue={args.queue_pct}% workers={n_before}->{target} (slice=exchange-workers.slice)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
