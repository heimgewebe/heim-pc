"""The retired RepoGround publisher must not return through native activation."""
from pathlib import Path
import json
import unittest


ROOT = Path(__file__).resolve().parents[1]
MODULES = ROOT / "nixos/system/modules"
NAME = "grabowski-repoground-post-merge-reconcile"


class RepoGroundRetirementNixOSContractTests(unittest.TestCase):
    def test_no_periodic_repoground_service_or_timer(self):
        data = (MODULES / "grabowski-production.nix").read_text(encoding="utf-8")
        self.assertNotIn(NAME, data)
        self.assertNotIn("active repoground", data)
        # Native operator and unrelated maintenance remain.
        self.assertIn('systemd.services."grabowski-bureau-runtime-refresh"', data)
        self.assertIn('systemd.user.timers."grabowski-client-snapshot-refresh"', data)

    def test_no_native_application_job_for_retired_publisher(self):
        data = (MODULES / "grabowski-operator-release.py").read_text(encoding="utf-8")
        self.assertNotIn("grabowski_repoground_post_merge", data)
        self.assertIn('"bureau": ["-m", "grabowski_bureau_runtime_refresh_reconcile"]', data)
        self.assertIn('"recovery": [config["recovery"]]', data)

    def test_no_automatic_fleet_maintenance_obligation(self):
        data = json.loads((ROOT / "config/maintenance-producers.v1.json").read_text())
        self.assertNotIn("repoground-publish-fleet", json.dumps(data))
        self.assertIn("restic-backup-evening", json.dumps(data))
        self.assertIn("restic-backup-local", json.dumps(data))


if __name__ == "__main__":
    unittest.main()
