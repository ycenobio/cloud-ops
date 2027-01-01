# Cloud-Native IaC, Cgroups v2 Auto-Scaling & Micro-Segmentation (`cloud-ops`)

**Author:** Yovanny Cenobio | **Sprint:** 20 | **Exam Alignment:** CompTIA Cloud+ (`CV0-004`)

## Components
- **`cloudctl.py` (`desired_infra.json`):** Declarative IaC `plan`, `apply`, and `drift-check [--remediate]` engine tracking SHA256 file checksums, permissions, `systemd` unit states, and `nftables` invariants with UDP/5514 SIEM telemetry.
- **`autoscale_worker.py` (`exchange-workers.slice`):** Horizontal auto-scaler scaling `exchange-worker@{1..3}.service` (`1 -> 3` at `>=75%` queue depth, `3 -> 1` at `<=25%`) inside a cgroups v2 slice (`MemoryMax=128M`, `CPUQuota=25%`, `TasksMax=64`).
- **`sg_policy.py` (`inet cloud_microseg`):** Stateful east-west security group restricting TCP/9876 to `192.168.50.0/24` and `lo` with `CLOUD_SG_DENY:` counter logging.
