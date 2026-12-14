"""Regression coverage for the native, root-owned Chrome release profile.

The publisher tests exercise its real shell body against isolated temporary
profiles and a native-profile test double. No production profile is changed.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ROOT / "nixos/system/modules"
SOURCE = (MODULES / "browser-release.nix").read_text()


class BrowserRelease(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = self.root / "store"
        self.store.mkdir()
        self.profile = self.root / "profile"
        self.calls = self.root / "calls"
        tools = self.root / "tools"
        tools.mkdir()
        nix_env = tools / "nix-env"
        nix_env.write_text(
            "#!/bin/sh\nset -eu\n"
            'test "$#" -eq 4\n'
            'test "$1" = --profile\n'
            'test "$3" = --set\n'
            'printf "%s\\n" "$4" >> "$PROFILE_CALLS"\n'
            'ln -s "$4" "$2.next"\n'
            'mv -T "$2.next" "$2"\n'
        )
        nix_env.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f"{tools}:{os.environ['PATH']}",
            "PROFILE_CALLS": str(self.calls),
        }
        body = SOURCE.split('name = "heim-pc-browser-publish";', 1)[1]
        body = body.split("text = ''\n", 1)[1].split("\n    '';", 1)[0]
        body = body.replace('profile=${lib.escapeShellArg profile}', f"profile='{self.profile}'")
        body = body.replace("/run/heim-pc-browser-release/publish.lock", str(self.root / "lock"))
        body = body.replace("/nix/store/", str(self.store) + "/").replace("''${", "${")
        self.script = body
        self.old = self.package("158.0.8127.107", "a")
        self.new = self.package("159.0.8154.58", "b")

    def package(self, version, prefix, reported=None):
        target = self.store / (prefix * 32 + "-google-chrome-" + version)
        binary = target / "bin/google-chrome-stable"
        binary.parent.mkdir(parents=True)
        binary.write_text(f'#!/bin/sh\nprintf "%s\\n" "Google Chrome {reported or version}"\n')
        binary.chmod(0o755)
        return target

    def publish(self, mode, target, expected=0):
        result = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", self.script, "publisher", mode, str(target)],
            env=self.env, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def test_bootstrap_initial_native_profile(self):
        self.publish("bootstrap", self.old)
        self.assertEqual(self.profile.resolve(), self.old)
        self.assertEqual(self.calls.read_text().splitlines(), [str(self.old)])

    def test_bootstrap_keeps_newer_independent_release(self):
        self.profile.symlink_to(self.new)
        self.publish("bootstrap", self.old)
        self.assertEqual(self.profile.resolve(), self.new)
        self.assertFalse(self.calls.exists())

    def test_refresh_updates_one_profile_and_identical_is_noop(self):
        self.profile.symlink_to(self.old)
        self.publish("refresh", self.new)
        self.publish("refresh", self.new)
        self.assertEqual(self.profile.resolve(), self.new)
        self.assertEqual(self.calls.read_text().splitlines(), [str(self.new)])

    def test_same_version_new_closure_is_allowed_for_dependency_fixes(self):
        self.profile.symlink_to(self.new)
        other = self.package("159.0.8154.58", "c")
        self.publish("refresh", other)
        self.assertEqual(self.profile.resolve(), other)

    def test_refresh_rejects_downgrade(self):
        self.profile.symlink_to(self.new)
        self.publish("refresh", self.old, expected=1)
        self.assertEqual(self.profile.resolve(), self.new)
        self.assertFalse(self.calls.exists())

    def test_invalid_candidate_does_not_replace_valid_release(self):
        self.profile.symlink_to(self.old)
        bad = self.package("160.0.1.1", "d", reported="159.0.8154.58")
        self.publish("refresh", bad, expected=1)
        self.assertEqual(self.profile.resolve(), self.old)
        self.assertFalse(self.calls.exists())

    def test_native_version_output_trailing_blank_is_accepted(self):
        old = self.package("158.0.8127.107", "c", reported="158.0.8127.107 ")
        new = self.package("159.0.8154.58", "d", reported="159.0.8154.58 \t")
        self.publish("bootstrap", old)
        self.publish("refresh", new)
        self.assertEqual(self.profile.resolve(), new)
        self.assertEqual(self.calls.read_text().splitlines(), [str(old), str(new)])

    def test_padded_wrong_version_and_nonblank_suffix_are_rejected(self):
        self.profile.symlink_to(self.old)
        for prefix, reported in (("c", "159.0.8154.59 "), ("d", "159.0.8154.58 extra")):
            with self.subTest(reported=reported):
                bad = self.package("159.0.8154.58", prefix, reported=reported)
                self.publish("refresh", bad, expected=1)
                self.assertEqual(self.profile.resolve(), self.old)
                self.assertFalse(self.calls.exists())

    def test_non_profile_object_is_not_overwritten(self):
        self.profile.write_text("retain me")
        self.publish("bootstrap", self.new, expected=1)
        self.assertEqual(self.profile.read_text(), "retain me")
        self.assertFalse(self.calls.exists())

    def test_refresh_only_publishes_already_realized_upstream_candidate(self):
        body = SOURCE.split('name = "heim-pc-browser-refresh";', 1)[1]
        body = body.split("text = ''\n", 1)[1].split("\n    '';", 1)[0]
        body = body.replace("${config.system.nixos.release}", "26.11")
        publisher = self.root / "publisher"
        publisher.write_text(
            "#!/bin/sh\n"
            'printf "%s %s\n" "$1" "$2" >> "$PROFILE_CALLS"\n'
        )
        publisher.chmod(0o755)
        body = body.replace("${publish}/bin/heim-pc-browser-publish", str(publisher))
        tools = self.root / "tools"
        nix = tools / "nix"
        nix.write_text(
            "#!/bin/sh\nset -eu\n"
            'test "$1" = eval\n'
            'printf "%s\n" "$CANDIDATE"\n'
        )
        nix.chmod(0o755)
        nix_store = tools / "nix-store"
        nix_store.write_text(
            "#!/bin/sh\nset -eu\n"
            'test "$1" = --check-validity\n'
            'test "$2" = "$CANDIDATE"\n'
            'test "$REALIZED" = yes\n'
        )
        nix_store.chmod(0o755)
        env = {**self.env, "CANDIDATE": str(self.new), "REALIZED": "no"}
        result = subprocess.run(["bash", "-euo", "pipefail", "-c", body],
                                env=env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 75, result.stderr)
        self.assertFalse(self.calls.exists())
        result = subprocess.run(["bash", "-euo", "pipefail", "-c", body],
                                env={**env, "REALIZED": "yes"},
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(), [f"refresh {self.new}"])

    def test_shared_runtime_authority_and_refresh_contract(self):
        desktop = (MODULES / "desktop.nix").read_text()
        operator = (MODULES / "grabowski-production.nix").read_text()
        self.assertIn('profile = "/nix/var/nix/profiles/heim-pc-browser";', SOURCE)
        self.assertIn('nix-env --profile "$profile" --set "$candidate"', SOURCE)
        self.assertIn("exec ${profile}/bin/google-chrome-stable", SOURCE)
        self.assertIn("github:NixOS/nixpkgs/nixos-${config.system.nixos.release}#google-chrome.outPath", SOURCE)
        self.assertIn('nix-store --check-validity "$candidate"', SOURCE)
        self.assertIn("nix eval --impure --refresh --raw", SOURCE)
        self.assertIn("--option allow-import-from-derivation false", SOURCE)
        self.assertNotIn("nix build", SOURCE)
        self.assertIn("systemd.timers.heim-pc-browser-refresh", SOURCE)
        self.assertIn("native-nix-browser --release", SOURCE)
        self.assertIn('User = "alex";', SOURCE)
        self.assertIn('ExecStart = "${managedBuild}/bin/heim-pc-browser-realize";', SOURCE)
        self.assertIn('ExecStartPost = "+${refresh}/bin/heim-pc-browser-refresh";', SOURCE)
        self.assertIn('Persistent = true;', SOURCE)
        self.assertIn("systemd.services.heim-pc-browser-refresh", SOURCE)
        self.assertIn("--replace-fail '${pkgs.google-chrome}/bin/google-chrome-stable'", SOURCE)
        self.assertEqual(desktop.count("config.heimPc.browserRelease.launcherPackage"), 2)
        self.assertNotIn("packages = [ pkgs.google-chrome ];", desktop)
        self.assertIn("GRABOWSKI_BROWSER_EXECUTABLES=${config.heimPc.browserRelease.profilePath}/bin/google-chrome-stable", operator)


if __name__ == "__main__":
    unittest.main()
