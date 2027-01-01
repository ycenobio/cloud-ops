import sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR))

import cloudctl, autoscale_worker, sg_policy

class TestCloudOps(unittest.TestCase):
    def test_iac_drift_detect_and_remediate(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "gateway.conf"
            state_path = Path(tmp) / "iac_state.json"
            manifest = {
                "stack_name": "test-stack",
                "environment": "test",
                "resources": {
                    "managed_configs": [
                        {"id": "cfg-test", "path": str(cfg_path), "mode": "0640", "content": "tls_min_version=1.3\n"}
                    ]
                },
            }
            with patch.object(cloudctl, "STATE_FILE", state_path), patch.object(cloudctl, "emit_siem_event"):
                self.assertEqual(cloudctl.cmd_apply(manifest), 0)
                self.assertEqual(cloudctl.cmd_drift_check(manifest, remediate=False), 0)
                cfg_path.write_text("tls_min_version=1.0\n", encoding="utf-8")
                self.assertEqual(cloudctl.cmd_drift_check(manifest, remediate=False), 2)
                self.assertEqual(cloudctl.cmd_drift_check(manifest, remediate=True), 0)
                self.assertEqual(cfg_path.read_text(encoding="utf-8"), "tls_min_version=1.3\n")

    def test_sg_ruleset_contains_deny_prefix(self):
        self.assertIn('CLOUD_SG_DENY:', sg_policy.NFT_RULESET)
        self.assertIn('192.168.50.0/24', sg_policy.NFT_RULESET)

if __name__ == "__main__":
    unittest.main()
