"""Regression coverage for the existing iPad virtual monitor lifecycle."""
import importlib.util
import pathlib
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE = ROOT / "nixos/system/modules"
SPEC = importlib.util.spec_from_file_location(
    "ipad_monitor_guard", MODULE / "ipad-virtual-monitor-guard.py"
)
GUARD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GUARD)


class VirtualMonitorGuardTests(unittest.TestCase):
    def run_guard(self, responses):
        now = [0.0]
        index = [0]

        def read(timeout):
            self.assertGreater(timeout, 0)
            value = responses[min(index[0], len(responses) - 1)]
            index[0] += 1
            if isinstance(value, Exception):
                raise value
            return value

        result = GUARD.wait_for_outputs(
            read, clock=lambda: now[0],
            sleep=lambda duration: now.__setitem__(0, now[0] + duration),
        )
        return result, index[0]

    def test_existing_virtual_output_never_duplicated(self):
        self.assertEqual(self.run_guard([[{"name": "Virtual-iPadRemote"}]]), (1, 1))

    def test_two_physical_outputs_stabilize(self):
        outputs = [{"name": n, "connected": True, "enabled": True}
                   for n in ("DP-1", "DP-2")]
        self.assertEqual(self.run_guard([outputs]), (0, 2))

    def test_one_physical_output_does_not_block_remote(self):
        result, calls = self.run_guard([[{"name": "DP-2", "connected": True, "enabled": True}]])
        self.assertEqual(result, 0)
        self.assertGreater(calls, 2)

    def test_unavailable_compositor_fails_closed(self):
        self.assertEqual(self.run_guard([ValueError("invalid")])[0], 255)

    def test_last_invalid_observation_fails_closed(self):
        self.assertEqual(self.run_guard([[], subprocess.TimeoutExpired("kscreen", 3)])[0], 255)

    def test_late_compositor_readiness_allows_one_output(self):
        errors = [ValueError("not ready")] * 40
        result, calls = self.run_guard(errors + [[]])
        self.assertEqual((result, calls), (0, 41))

    def test_late_existing_output_still_blocks_creation(self):
        errors = [ValueError("not ready")] * 40
        result, calls = self.run_guard(
            errors + [[{"name": "Virtual-iPadRemote"}]]
        )
        self.assertEqual((result, calls), (1, 41))

    def test_missing_physical_output_does_not_use_full_readiness_window(self):
        result, calls = self.run_guard([[]])
        self.assertEqual(result, 0)
        self.assertLess(calls, 40)

    def test_virtual_appearing_during_wait_skips_creation(self):
        self.assertEqual(self.run_guard([[], [{"name": "Virtual-iPadRemote"}]]), (1, 2))

    def test_declarative_unit_uses_native_package_without_password_or_restart(self):
        module = (MODULE / "ipad-virtual-monitor.nix").read_text()
        self.assertIn("./ipad-virtual-monitor.nix", (MODULE / "desktop.nix").read_text())
        self.assertIn("pkgs.kdePackages.krfb", module)
        self.assertIn("--resolution 2360x1640 --name iPadRemote --scale 1 --port -1", module)
        self.assertIn('Restart = "no";', module)
        self.assertIn('"plasma-workspace.target"', module)
        self.assertIn('TimeoutStartSec = "45s";', module)
        self.assertIn('ConditionUser = "alex";', module)
        self.assertNotIn("--password", module)
        self.assertNotIn("WAYLAND_DISPLAY=", module)
        self.assertNotIn(".local/state", module)
