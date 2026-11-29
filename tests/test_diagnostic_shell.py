"""Offline evaluation of the opt-in, lock-pinned profiling shell."""
import json
import os
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {"py-spy", "memray", "gdb", "perf", "bpftrace"}
PREFIX = ["nix", "--extra-experimental-features", "nix-command flakes"]


def evaluate(attr, apply):
    result = subprocess.run(
        [*PREFIX, "eval", "--offline", "--no-write-lock-file", "--json",
         "--apply", apply, attr],
        cwd=ROOT, capture_output=True, text=True, timeout=120, check=True,
    )
    return json.loads(result.stdout)


@unittest.skipUnless(os.environ.get("HEIM_PC_PROFILING_NIX_TEST") == "1",
                     "opt-in locked Nix evaluation")
class DiagnosticShellTests(unittest.TestCase):
    def test_shell_resolves_exact_pinned_packages(self):
        actual = evaluate(".#devShells.x86_64-linux.diagnostics",
                          "s: map (p: p.outPath) s.nativeBuildInputs")
        expected = evaluate(
            ".#nixosConfigurations.heim-pc-seagate-grabowski-headless-candidate.pkgs",
            "p: map (x: x.outPath) [ p.py-spy p.python3Packages.memray p.gdb p.perf p.bpftrace ]",
        )
        self.assertEqual(len(expected), len(TOOLS))
        self.assertTrue(set(expected).issubset(actual))

    def test_does_not_expand_production_or_default_shell(self):
        shell = evaluate(".#devShells.x86_64-linux.diagnostics",
                         "s: map (p: p.outPath) s.nativeBuildInputs")
        profilers = set(evaluate(
            ".#nixosConfigurations.heim-pc-seagate-grabowski-headless-candidate.pkgs",
            "p: map (x: x.outPath) [ p.py-spy p.python3Packages.memray p.gdb p.perf p.bpftrace ]",
        ))
        self.assertTrue(profilers.issubset(shell))
        for attr, apply in [
            (".#devShells.x86_64-linux.default", "s: map (p: p.outPath) s.nativeBuildInputs"),
            (".#nixosConfigurations.heim-pc-seagate-grabowski-headless-candidate.config.environment.systemPackages",
             "xs: map (p: p.outPath) xs"),
        ]:
            with self.subTest(attr=attr):
                self.assertFalse(profilers.intersection(evaluate(attr, apply)))


if __name__ == "__main__":
    unittest.main()
