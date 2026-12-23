"""Focused, opt-in Nix evaluation test (no activation or builds).

Run: HEIM_PC_DIAGNOSTIC_NIX_TEST=1 python3 tests/test_diagnostic_toolkit.py
"""
import json
import os
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
PHYSICAL = "heim-pc-seagate-grabowski-headless-candidate"
VM = "heim-pc-vm"
EXPECTED = {
    "smartmontools", "nvme-cli", "lm-sensors", "pciutils", "usbutils",
    "dmidecode", "sysstat", "lsof", "psmisc", "smem", "mtr", "iperf",
    "tcpdump", "bind", "openssl", "hyperfine", "nix-diff", "nvd",
    "nix-output-monitor", "sqlite",
    "ethtool", "skopeo", "duckdb", "drm_info",
    "vulkan-tools", "mesa-demos", "wayland-utils",
    "playwright-test",
}
# bind may also be installed by unrelated VM networking dependencies.
PHYSICAL_ONLY = EXPECTED - {"bind"}


def packages(profile):
    result = subprocess.run(
        [
            "nix", "--extra-experimental-features", "nix-command flakes",
            "eval", "--offline", "--json", "--apply",
            "xs: map (p: p.pname or p.name) xs",
            f"./nixos/system#nixosConfigurations.{profile}.config.environment.systemPackages",
        ],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
        check=True,
    )
    return set(json.loads(result.stdout))


def recorder(profile):
    expr = (
        "c: let name = \"heim-pc-memory-pressure-snapshot\"; "
        "s = c.systemd.services.${name} or null; "
        "t = c.systemd.timers.${name} or null; in { "
        "service = s != null; timer = t != null; "
        "group = if s == null then null else s.serviceConfig.Group; "
        "mode = if s == null then null else s.serviceConfig.StateDirectoryMode; "
        "exec = if s == null then null else s.serviceConfig.ExecStart; "
        "period = if t == null then null else t.timerConfig.OnUnitActiveSec; "
        "enabled = if t == null then false else builtins.elem \"timers.target\" t.wantedBy; "
        "tmpfiles = c.systemd.tmpfiles.rules; "
        "operatorOnly = !(builtins.elem \"grabowski\" c.users.users.alex.extraGroups); }"
    )
    result = subprocess.run(
        [
            "nix", "--extra-experimental-features", "nix-command flakes",
            "eval", "--offline", "--json", "--apply", expr,
            f"./nixos/system#nixosConfigurations.{profile}.config",
        ],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
        check=True,
    )
    return json.loads(result.stdout)


def smart_export(profile):
    expr = (
        "c: { enabled = c.services.smartd.enable; "
        "opts = c.services.smartd.extraOptions; "
        "autodetect = c.services.smartd.autodetect; "
        "autodetected = c.services.smartd.defaults.autodetected; "
        "umask = c.systemd.services.smartd.serviceConfig.UMask or null; "
        "tmpfiles = c.systemd.tmpfiles.rules; "
        "rotation = c.services.logrotate.settings.heim-pc-smartd or null; "
        "rotateEnabled = c.services.logrotate.enable; "
        "operatorOnly = !(builtins.elem \"grabowski\" c.users.users.alex.extraGroups); }"
    )
    result = subprocess.run(
        [
            "nix", "--extra-experimental-features", "nix-command flakes",
            "eval", "--offline", "--json", "--apply", expr,
            f"./nixos/system#nixosConfigurations.{profile}.config",
        ],
        cwd=ROOT, capture_output=True, text=True, timeout=120, check=True,
    )
    return json.loads(result.stdout)


@unittest.skipUnless(
    os.environ.get("HEIM_PC_DIAGNOSTIC_NIX_TEST") == "1",
    "opt-in evaluation of locked NixOS profiles",
)
class DiagnosticToolkitTest(unittest.TestCase):
    def test_production_has_baseline(self):
        actual = packages(PHYSICAL)
        self.assertFalse(EXPECTED - actual, sorted(EXPECTED - actual))

    def test_production_netdata_collector_cost_preserves_core_contract(self):
        result = subprocess.run(
            [
                "nix", "--extra-experimental-features", "nix-command flakes",
                "eval", "--offline", "--json", "--apply",
                'c: let n = c.services.netdata.config; in { '
                'inherit (n) db web plugins; '
                'apps = n."plugin:apps"."update every"; '
                'debugfs = n."plugin:debugfs"."update every"; '
                'cgroups = n."plugin:cgroups"."enable by default cgroups matching"; }',
                f"./nixos/system#nixosConfigurations.{PHYSICAL}.config",
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
            check=True,
        )
        actual = json.loads(result.stdout)
        self.assertEqual(actual["plugins"]["netflow"], "no")
        self.assertEqual(actual["apps"], "6s")
        self.assertEqual(actual["debugfs"], "6s")
        self.assertEqual(actual["db"]["update every"], 2)
        self.assertEqual(actual["db"]["storage tiers"], 2)
        self.assertEqual(actual["db"]["dbengine tier 0 retention time"], "14d")
        self.assertEqual(actual["db"]["dbengine tier 1 retention time"], "14d")
        self.assertEqual(actual["web"]["bind to"], "127.0.0.1")
        self.assertIn("libpod-payload-", actual["cgroups"])
        self.assertIn("libpod-*.scope/container", actual["cgroups"])

    def test_production_toplevel_derivation_evaluates(self):
        # Package names alone do not force transitive dependencies (e.g. CUDA
        # license checks). Evaluate the exact toplevel derivation without a build.
        result = subprocess.run(
            [
                "nix", "--extra-experimental-features", "nix-command flakes",
                "eval", "--offline", "--raw",
                f"./nixos/system#nixosConfigurations.{PHYSICAL}.config.system.build.toplevel.drvPath",
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
            check=True,
        )
        self.assertTrue(result.stdout.startswith("/nix/store/"))
        self.assertTrue(result.stdout.endswith(".drv"))

    def test_production_memory_recorder_is_enabled_and_operator_readable(self):
        actual = recorder(PHYSICAL)
        self.assertTrue(actual["service"] and actual["timer"] and actual["enabled"])
        self.assertEqual(actual["group"], "grabowski")
        self.assertEqual(actual["mode"], "0750")
        self.assertEqual(actual["period"], "30s")
        self.assertIn(" --operator-readable", actual["exec"])
        self.assertTrue(actual["operatorOnly"])
        for directory in ("memory-pressure", "incidents"):
            path = f"/var/lib/heim-pc/{directory}"
            self.assertIn(f"d {path} 0750 root grabowski -", actual["tmpfiles"])
            self.assertIn(f"a+ {path} - - - - u:alex:r-x,d:u:alex:r--", actual["tmpfiles"])

    def test_vm_does_not_inherit_memory_recorder(self):
        actual = recorder(VM)
        self.assertFalse(actual["service"] or actual["timer"])
        self.assertFalse(any(
            f"/var/lib/heim-pc/{directory}" in rule
            for directory in ("memory-pressure", "incidents")
            for rule in actual["tmpfiles"]
        ))

    def test_native_smart_export_is_bounded_and_operator_read_only(self):
        actual = smart_export(PHYSICAL)
        self.assertTrue(actual["enabled"] and actual["autodetect"])
        self.assertEqual(actual["autodetected"], "-a -n standby")
        self.assertIn("--attributelog=/var/log/heim-pc-smartd/", actual["opts"])
        self.assertEqual(actual["umask"], "0027")
        self.assertIn("d /var/log/heim-pc-smartd 2750 root grabowski -", actual["tmpfiles"])
        self.assertTrue(actual["operatorOnly"] and actual["rotateEnabled"])
        rotation = actual["rotation"]
        self.assertEqual(rotation["files"], "/var/log/heim-pc-smartd/*.csv")
        self.assertEqual(rotation["frequency"], "daily")
        self.assertEqual(rotation["rotate"], 7)
        self.assertEqual(rotation["maxsize"], "1M")
        self.assertEqual(rotation["maxage"], 14)
        self.assertTrue(rotation["compress"] and rotation["missingok"])
        self.assertFalse(rotation["create"])

    def test_vm_does_not_inherit_smart_export(self):
        actual = smart_export(VM)
        self.assertNotIn("--attributelog=/var/log/heim-pc-smartd/", actual["opts"])
        self.assertIsNone(actual["rotation"])
        self.assertFalse(any("/var/log/heim-pc-smartd" in rule for rule in actual["tmpfiles"]))

    def test_vm_does_not_inherit_physical_diagnostic_payload(self):
        actual = packages(VM)
        self.assertIn("btop", actual)
        self.assertFalse(PHYSICAL_ONLY & actual, sorted(PHYSICAL_ONLY & actual))


if __name__ == "__main__":
    unittest.main()
