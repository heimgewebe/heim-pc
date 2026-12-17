"""Regression guards for pinned systemd-boot profiles on the real Seagate host.

The tests do not claim a physical EFI write, reboot or MCP recovery.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODULES = ROOT / "nixos/system/modules"
BOOT = MODULES / "boot-approved-profiles.nix"
SEAGATE = MODULES / "seagate-primary-candidate.nix"
STORAGE = MODULES / "storage-layout.nix"


def boot_script() -> str:
    text = BOOT.read_text(encoding="utf-8")
    match = re.search(
        r"bootProfileSelection = pkgs\.writeShellApplication \{.*?\n    text = ''\n(.*?)\n    '';",
        text,
        flags=re.DOTALL,
    )
    assert match is not None, "shared systemd-boot install hook is missing"
    script = match.group(1).replace("''${", "${")
    return script.replace(
        "${lib.escapeShellArg loaderSortKeyLine}", "'sort-key nixos'"
    )


class PinnedBootProfilesTest(unittest.TestCase):
    def test_shared_hook_shell_syntax(self) -> None:
        result = subprocess.run(
            ["bash", "-n"],
            input=boot_script(),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_actually_bootable_seagate_host_imports_hook(self) -> None:
        source = SEAGATE.read_text(encoding="utf-8")
        self.assertIn("./stage0-no-usb.nix", source)
        self.assertIn("./boot-approved-profiles.nix", source)
        self.assertIn('"/dev/disk/by-label/NIXOS2_EFI"', source)
        self.assertIn("config.boot.loader.efi.canTouchEfiVariables", source)

    def test_future_storage_install_remains_bootstrap_independent(self) -> None:
        source = STORAGE.read_text(encoding="utf-8")
        boot = BOOT.read_text(encoding="utf-8")
        # The future encrypted storage installer has no named GC profiles
        # during nixos-install. Do not install the Seagate promotion hook there.
        self.assertNotIn("./boot-approved-profiles.nix", source)
        self.assertIn("heim-pc-private-storage patch-loader-entries", source)
        self.assertNotIn("select_approved_boot", source)
        self.assertIn('lib.mkAfter "${bootProfileSelection}/bin/heim-pc-boot-profile-selection"', boot)
        self.assertIn("pkgs.systemd", boot)
        self.assertIn("boot.loader.efi.canTouchEfiVariables = false;", source)

    def test_profiles_are_gc_pins_independent_of_system_generation(self) -> None:
        script = boot_script()
        self.assertIn("/nix/var/nix/profiles/system-profiles/$name", script)
        self.assertIn("pinned_entry heim-pc-approved", script)
        self.assertIn("pinned_entry heim-pc-recovery", script)
        self.assertIn('entry="nixos-$name-generation-$generation.conf"', script)
        self.assertIn('"$token" == "init=$closure/init"', script)
        self.assertNotIn("nixos-generation-42.conf", script)
        self.assertNotIn("nixos-generation-38.conf", script)

    def test_efi_override_and_recovery_are_both_verified(self) -> None:
        script = boot_script()
        self.assertIn('bootctl --esp-path=/boot set-default "$approved"', script)
        self.assertIn('bootctl --esp-path=/boot set-sysfail "$fallback"', script)
        self.assertIn('Default Entry: $approved', script)
        self.assertIn('SysFail Entry: $fallback', script)
        self.assertIn('grep -qxF "default $approved" "$conf"', script)
        self.assertIn('[[ "$(grep -c \'^default \' "$conf" || true)" == 1 ]]', script)

    def test_shell_variable_initialization_uses_defined_name(self) -> None:
        script = boot_script()
        self.assertIn('local name="$1"\n        local link=', script)
        self.assertNotIn('local name="$1" link=', script)

    def test_source_config_sort_key_matches_runtime_entries(self) -> None:
        module = BOOT.read_text(encoding="utf-8")
        self.assertIn(
            '"sort-key ${config.boot.loader.systemd-boot.sortKey}"', module
        )
        self.assertIn('grep -qxF ${lib.escapeShellArg loaderSortKeyLine}', module)

    def test_never_write_unmounted_esp_or_unsupported_arguments(self) -> None:
        script = boot_script()
        self.assertIn('[[ "$#" == 0 ]]', script)
        self.assertIn("findmnt --first-only -r -n -o FSTYPE --mountpoint /boot", script)
        self.assertIn('[[ "$closure" == /nix/store/*-nixos-system-*', script)


    @staticmethod
    def _resolve_fixture(
        variants: list[str], *,
        title: str | None = None,
        version: str = "Generation 2 NixOS test",
        init_suffix: str = "",
        profile: str = "heim-pc-approved",
        retained: bool = False,
        omit_initrd: bool = False,
        target_matches: bool = True,
        target_supplied: bool = True,
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        # Execute the actual pinned_entry Bash function against temporary
        # profile/ESP fixtures only; no root or bootloader mutation.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            profiles = root / "profiles"
            entries = root / "boot/loader/entries"
            closure = root / "nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-nixos-system-heim-pc-26.05"
            profiles.mkdir()
            entries.mkdir(parents=True)
            closure.mkdir(parents=True)
            (closure / "init").write_text("#!/bin/sh\nexit 0\n")
            (closure / "init").chmod(0o755)
            (profiles / f"{profile}-2-link").symlink_to(closure)
            (profiles / profile).symlink_to(f"{profile}-2-link")
            if retained:
                (profiles / profile).unlink()
                (profiles / profile).symlink_to(f"{profile}-5-link")
                assets = root / "boot/EFI/nixos"
                assets.mkdir(parents=True)
                (assets / "kernel.efi").write_bytes(b"kernel")
                if not omit_initrd:
                    (assets / "initrd.efi").write_bytes(b"initrd")
            if title is None:
                title = "NixOS" if profile == "system" else f"NixOS [{profile}]"
            filenames = []
            for index, variant in enumerate(variants):
                # Upstream hashes exactly the entry bytes, without a final LF.
                # Distinct valid hashes in one profile must remain ambiguous.
                contents = (
                    f"title {title}\n"
                    "sort-key nixos\n"
                    f"version {version}\n"
                    f"options init={closure}/init{init_suffix} root=fstab"
                )
                if retained:
                    contents += "\nlinux /EFI/nixos/kernel.efi\ninitrd /EFI/nixos/initrd.efi"
                if index:
                    contents += f"\n# alternate entry {index}"
                digest = hashlib.sha256(contents.encode("utf-8")).hexdigest()
                if variant == "legacy":
                    filename = ("nixos-generation-2.conf" if profile == "system"
                                else f"nixos-{profile}-generation-2.conf")
                elif variant == "hash":
                    filename = f"nixos-{digest}.conf"
                elif variant == "counted":
                    filename = f"nixos-{digest}+3-0.conf"
                elif variant == "exhausted":
                    filename = f"nixos-{digest}+0-3.conf"
                elif variant == "bad-hash":
                    filename = "nixos-" + "a" * 64 + ".conf"
                elif variant == "untrusted":
                    filename = "nixos-untrusted.conf"
                else:
                    raise ValueError(variant)
                (entries / filename).write_bytes(contents.encode("utf-8"))
                filenames.append(filename)

            script = boot_script()
            function = script.split("      pinned_entry() {", 1)[1].split(
                "\n      select_approved_boot()", 1
            )[0]
            function = "      pinned_entry() {" + function
            function = function.replace(
                "/nix/var/nix/profiles/system-profiles", str(profiles)
            ).replace(
                "/nix/var/nix/profiles/system", str(profiles / "system")
            ).replace(
                "/nix/store/*-nixos-system-*", str(root / "nix/store/*-nixos-system-*")
            ).replace(
                "/boot/loader/entries", str(entries)
            )
            function = function.replace("/boot$asset", str(root / "boot") + "$asset")
            call = f"pinned_entry {profile}" + ("@2" if retained else "")
            if (profile == "system" or retained) and target_supplied:
                call += f" {closure if target_matches else str(closure) + '-wrong'}"
            result = subprocess.run(
                ["bash", "-c",
                 "set -euo pipefail\n"
                 "fail() { printf '%s\\n' \"$*\" >&2; exit 1; }\n"
                 + function + "\n" + call + "\n"],
                text=True, capture_output=True, check=False,
            )
            return result, filenames

    def test_legacy_and_hash_named_approved_entries(self) -> None:
        for variant in ("legacy", "hash", "counted"):
            with self.subTest(variant=variant):
                result, filenames = self._resolve_fixture([variant])
                expected = filenames[0].replace("+3-0.conf", ".conf")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)

    def test_hash_selection_rejects_wrong_identity_and_duplicates(self) -> None:
        invalid = [
            (["hash"], {"title": "NixOS [other]"}, "missing pinned boot entry"),
            (["hash"], {"version": "Generation 20 NixOS test"}, "missing pinned boot entry"),
            (["hash"], {"init_suffix": "-wrong"}, "pinned entry closure mismatch"),
            (["hash", "hash"], {}, "ambiguous pinned boot entries"),
            (["bad-hash"], {}, "missing pinned boot entry"),
            (["untrusted"], {}, "missing pinned boot entry"),
        ]
        for variants, overrides, error in invalid:
            with self.subTest(variants=variants, overrides=overrides):
                result, _ = self._resolve_fixture(variants, **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)


    def test_retained_generation_is_exact_and_requires_esp_assets(self) -> None:
        for variant in ("legacy", "hash", "counted"):
            result, names = self._resolve_fixture([variant], retained=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), names[0].replace("+3-0.conf", ".conf"))
        result, _ = self._resolve_fixture(["exhausted"], retained=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("attempts exhausted", result.stderr)
        for kwargs in ({"omit_initrd": True}, {"target_matches": False},
                       {"target_supplied": False}, {"version": "Generation 5 newer"}):
            result, _ = self._resolve_fixture(["hash"], retained=True, **kwargs)
            self.assertNotEqual(result.returncode, 0, kwargs)

    def test_exact_system_entry_supports_both_nixos_naming_schemes(self) -> None:
        for variant in ("legacy", "hash", "counted"):
            with self.subTest(variant=variant):
                result, filenames = self._resolve_fixture([variant], profile="system")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), filenames[0].replace("+3-0.conf", ".conf"))

    def test_system_entry_requires_exact_target_and_rejects_mismatches(self) -> None:
        for overrides, message in (
            ({"target_matches": False}, "system profile closure mismatch"),
            ({"target_supplied": False}, "system entry requires exact target closure"),
            ({"title": "NixOS [heim-pc-approved]"}, "missing pinned boot entry"),
            ({"init_suffix": "-wrong"}, "pinned entry closure mismatch"),
        ):
            with self.subTest(overrides=overrides):
                result, _ = self._resolve_fixture(["hash"], profile="system", **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
        result, _ = self._resolve_fixture(["hash", "hash"], profile="system")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ambiguous pinned boot entries", result.stderr)


if __name__ == "__main__":
    unittest.main()
