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


@unittest.skipUnless(
    os.environ.get("HEIM_PC_DIAGNOSTIC_NIX_TEST") == "1",
    "opt-in evaluation of locked NixOS profiles",
)
class DiagnosticToolkitTest(unittest.TestCase):
    def test_production_has_baseline(self):
        actual = packages(PHYSICAL)
        self.assertFalse(EXPECTED - actual, sorted(EXPECTED - actual))

    def test_vm_does_not_inherit_physical_diagnostic_payload(self):
        actual = packages(VM)
        self.assertIn("btop", actual)
        self.assertFalse(PHYSICAL_ONLY & actual, sorted(PHYSICAL_ONLY & actual))


if __name__ == "__main__":
    unittest.main()
