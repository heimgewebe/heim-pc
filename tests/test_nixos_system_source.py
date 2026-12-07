from pathlib import Path
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "nixos" / "system"
ROOT_LOCK_SHA256 = "96ece94b1261d3d3cadda185b7315b90fbb5f14a75e1f6687e5ba934a04cde54"
TEST_SOURCE_REVISION = "a" * 40


class T(unittest.TestCase):
    def test_integration_inventory_is_native_bounded_advisory_preswitch(self):
        host = (SOURCE / "modules/seagate-primary-candidate.nix").read_text()
        self.assertIn("system.preSwitchChecks.heim-pc-integration-inventory =", host)
        self.assertIn("lib.mkIf config.heimPc.grabowskiProduction.enable", host)
        self.assertIn("../../../scripts/generate_nixos_program_inventory.py", host)
        self.assertIn("../../../README.md", host)
        self.assertIn("--baseline-closure /run/current-system --compare-closure \"$1\"", host)
        self.assertIn("switch|test|boot)", host)
        self.assertIn("timeout --kill-after=2s 15s", host)
        self.assertIn("if !", host)
        self.assertIn("comparison skipped", host)

    def test_smartd_alerts_reach_kde_wayland_without_xmessage(self):
        host = (SOURCE / "modules/seagate-primary-candidate.nix").read_text()
        self.assertIn("services.smartd.enable = true;", host)
        self.assertIn(
            "services.smartd.notifications.systembus-notify.enable = true;",
            host,
        )
        self.assertIn("services.smartd.notifications.x11.enable = false;", host)
        self.assertIn('services.smartd.defaults.autodetected = "-a -n standby";', host)

    def test_lifecycle_du_count_links_is_conservative(self):
        with tempfile.TemporaryDirectory() as tmp:
            original = Path(tmp) / "original"
            original.write_bytes(b"test-hardlink")
            os.link(original, Path(tmp) / "duplicate")
            def measure(flag):
                result = subprocess.run(
                    ["du", flag, tmp], text=True, capture_output=True, check=True
                )
                return int(result.stdout.split()[0])
            self.assertEqual(measure("-sbl") - measure("-sb"), original.stat().st_size)

    def test_root_flake_is_thin_adapter(self):
        root_flake = (ROOT / "flake.nix").read_text()
        nested = (SOURCE / "flake.nix").read_text()
        self.assertTrue(root_flake.startswith("{\n"))
        # Static drift guard only; the Nix CI lane proves actual evaluation.
        metadata = r'description = "[^"\n]+";'
        inputs = r"  inputs = \{.*?\n  \};"
        self.assertEqual(re.search(metadata, root_flake).group(), re.search(metadata, nested).group())
        self.assertEqual(re.search(inputs, root_flake, re.S).group(), re.search(inputs, nested, re.S).group())
        self.assertIn("outputs = inputs@{ self, nixpkgs, microvm, nixer, nabu }:", root_flake)
        self.assertIn("(import ./nixos/system/flake.nix).outputs inputs", root_flake)
        self.assertNotIn("(import ./nixos/system/flake.nix).description", root_flake)
        self.assertNotIn("(import ./nixos/system/flake.nix).inputs", root_flake)
        self.assertIn(
            'nixer.url = "github:heimgewebe/nixer/6775fa537c3add8a1006d9269429011f685d46da";',
            nested,
        )

    def test_nixer_nar_contract_binds_both_root_and_system_locks(self):
        # The reviewed source NAR is a separate, immutable trust decision.
        # Equality of two mutable lockfiles alone is not that decision.
        trust = json.loads((ROOT / "nixos/production/trust-contract-v1.json").read_text())
        root_lock = json.loads((ROOT / "flake.lock").read_text())
        system_lock = json.loads((SOURCE / "flake.lock").read_text())
        pin = trust["inputs"]["nixer"]
        nar = "sha256-Fo1xPY8u/0N50AqH41Ya0ezOM7kisyqdJJpws5Gw10k="
        rev = "6775fa537c3add8a1006d9269429011f685d46da"
        self.assertEqual(pin["required_nar_hash"], nar)
        self.assertEqual(pin["required_revision"], rev)
        self.assertRegex(nar, r"^sha256-[A-Za-z0-9+/]{43}=$")

        flake = (SOURCE / "flake.nix").read_text()
        for assertion in (
            "systemLock = builtins.fromJSON (builtins.readFile ./flake.lock);",
            "systemRootNode.inputs.nixer == contract.inputs.nixer.lock_node;",
            "nixerNode.locked.rev == contract.inputs.nixer.required_revision;",
            "nixerNode.locked.narHash == contract.inputs.nixer.required_nar_hash;",
            "systemNixerNode.locked.rev == contract.inputs.nixer.required_revision;",
            "systemNixerNode.locked.narHash == contract.inputs.nixer.required_nar_hash;",
        ):
            self.assertIn(assertion, flake)

        def bound(contract, root, system):
            nixer = contract["inputs"]["nixer"]
            name = nixer["lock_node"]
            return all((
                root["nodes"][root["root"]]["inputs"]["nixer"] == name,
                system["nodes"][system["root"]]["inputs"]["nixer"] == name,
                root["nodes"][name]["locked"]["rev"] == nixer["required_revision"],
                root["nodes"][name]["locked"]["narHash"] == nixer["required_nar_hash"],
                system["nodes"][name]["locked"]["rev"] == nixer["required_revision"],
                system["nodes"][name]["locked"]["narHash"] == nixer["required_nar_hash"],
            ))
        self.assertTrue(bound(trust, root_lock, system_lock))

        for attack in (
            "contract_nar", "root_nar", "system_nar",
            "root_rev", "system_rev", "root_edge", "system_edge",
        ):
            altered_trust = json.loads(json.dumps(trust))
            altered_root = json.loads(json.dumps(root_lock))
            altered_system = json.loads(json.dumps(system_lock))
            name = pin["lock_node"]
            if attack == "contract_nar":
                altered_trust["inputs"]["nixer"]["required_nar_hash"] = "sha256-" + "A" * 43 + "="
            elif attack == "root_nar":
                altered_root["nodes"][name]["locked"]["narHash"] = "sha256-" + "A" * 43 + "="
            elif attack == "system_nar":
                altered_system["nodes"][name]["locked"]["narHash"] = "sha256-" + "A" * 43 + "="
            elif attack == "root_rev":
                altered_root["nodes"][name]["locked"]["rev"] = "0" * 40
            elif attack == "system_rev":
                altered_system["nodes"][name]["locked"]["rev"] = "0" * 40
            elif attack == "root_edge":
                altered_root["nodes"][altered_root["root"]]["inputs"]["nixer"] = "microvm"
            else:
                altered_system["nodes"][altered_system["root"]]["inputs"]["nixer"] = "microvm"
            with self.subTest(attack=attack):
                self.assertFalse(bound(altered_trust, altered_root, altered_system))

    def test_nabu_source_is_nonflake_and_generation_bound(self):
        lock = json.loads((ROOT / "flake.lock").read_text())
        trust = json.loads((ROOT / "nixos/production/trust-contract-v1.json").read_text())
        name = lock["nodes"][lock["root"]]["inputs"]["nabu"]
        pin = trust["inputs"]["nabu"]
        node = lock["nodes"][name]
        self.assertEqual(name, pin["lock_node"])
        self.assertFalse(node["flake"])
        self.assertEqual(node["locked"]["rev"], pin["required_revision"])
        self.assertEqual(node["locked"]["narHash"], pin["required_nar_hash"])
        self.assertEqual(node["locked"]["owner"], "heimgewebe")
        self.assertEqual(node["locked"]["repo"], "nabu")
        flake = (SOURCE / "flake.nix").read_text()
        self.assertIn('inputMatches "nabu" nabu', flake)
        self.assertIn("nabu.rev == trust.inputs.nabu.required_revision", flake)
        self.assertIn("nabu.narHash == trust.inputs.nabu.required_nar_hash", flake)
        self.assertIn("(import ./modules/nabu-release.nix nabu)", flake)
        module = (SOURCE / "modules/nabu-release.nix").read_text()
        self.assertIn('environment.etc."heim-pc/nabu-release.json".source = release;', module)
        self.assertIn("--pinned-release", module)
        self.assertIn('environment.etc."heim-pc/nabu-source".source = nabu.outPath;', module)
        self.assertIn('pkgs.writeShellScriptBin "nabu-install-sender"', module)
        self.assertIn("nabu.outPath}/nixos/system/nabu/setup_chatgpt_sender.py", module)
        self.assertIn("environment.systemPackages = [ deploy installSender ];", module)
        self.assertIn("source = toString nabu.outPath;", module)
        self.assertNotIn("systemd.services", module)
        self.assertNotIn("activationScripts", module)

    def test_nixer_image_preparation_has_bounded_network_retry(self):
        module = (SOURCE / "modules/nixer.nix").read_text()
        self.assertIn("runtimeInputs = [ pkgs.coreutils pkgs.podman ];", module)
        self.assertIn("max_attempts=6", module)
        self.assertIn("while ! podman pull", module)
        self.assertIn("delay=$((attempt * 5))", module)
        self.assertIn('sleep "$delay"', module)
        self.assertNotIn('after = [ "network-online.target" ];', module)
        self.assertNotIn('wants = [ "network-online.target" ];', module)
        self.assertIn("wants = lib.mkForce [ ];", module)
        self.assertIn('after = lib.mkForce [ "nixer-image.service" ];', module)

    def test_nix_workflow_binds_exact_source_without_lock_update(self):
        workflow = (ROOT / ".github/workflows/heim-pc-nix.yml").read_text()
        self.assertNotIn("\n    paths:\n", workflow)
        self.assertIn("jobs:\n  detect:", workflow)
        self.assertIn("fetch-depth: 0", workflow)
        self.assertIn(
            "BASE_SOURCE_REVISION: ${{ github.event.merge_group.base_sha || github.event.pull_request.base.sha || github.event.before }}",
            workflow,
        )
        self.assertIn("Detect Nix CI control-plane changes independently", workflow)
        self.assertIn(
            "control_changed: ${{ steps.control.outputs.control_changed }}",
            workflow,
        )
        self.assertIn(
            ".github/workflows/heim-pc-nix.yml scripts/ci/nix_changed.py",
            workflow,
        )
        self.assertIn(
            "if: steps.control.outputs.control_changed == 'false'",
            workflow,
        )
        self.assertIn(
            'git show "${BASE_SOURCE_REVISION}:scripts/ci/nix_changed.py"',
            workflow,
        )
        self.assertIn('python3 "$detector"', workflow)
        self.assertIn("Validate detector outputs", workflow)
        self.assertIn(
            "CONTROL_CHANGED: ${{ steps.control.outputs.control_changed }}",
            workflow,
        )
        self.assertIn(
            "NIX_CHANGED: ${{ steps.changes.outputs.nix_changed }}",
            workflow,
        )
        self.assertIn('case "$CONTROL_CHANGED" in', workflow)
        self.assertIn('case "$NIX_CHANGED" in', workflow)
        self.assertIn("true|false) ;;", workflow)
        self.assertIn("needs: detect", workflow)
        self.assertIn("needs.detect.result != 'success'", workflow)
        self.assertIn(
            "needs.detect.outputs.control_changed != 'false'",
            workflow,
        )
        self.assertIn(
            "needs.detect.outputs.nix_changed != 'false'",
            workflow,
        )
        self.assertNotIn("if: needs.detect.outputs.nix_changed == 'true'", workflow)
        self.assertIn("ref: ${{ github.event.pull_request.head.sha || github.sha }}", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertIn('test "$(git rev-parse HEAD)" = "$EXPECTED_SOURCE_REVISION"', workflow)
        self.assertIn("nix flake check --no-build --no-update-lock-file", workflow)
        self.assertIn(".#checks.x86_64-linux.profile-contract", workflow)
        self.assertIn(".#checks.x86_64-linux.supply-chain-trust", workflow)
        self.assertIn(".#checks.x86_64-linux.nix-lifecycle-contract", workflow)
        self.assertIn(".#checks.x86_64-linux.recovery-readiness-contract", workflow)
        self.assertIn(".#checks.x86_64-linux.intentional-break-rejected", workflow)
        self.assertIn(".#checks.x86_64-linux.agent-zone-contract", workflow)
        self.assertIn(".#packages.x86_64-linux.physical-gate-proprietary-system", workflow)
        self.assertIn(".#packages.x86_64-linux.physical-gate-open-system", workflow)
        self.assertIn(".#packages.x86_64-linux.physical-gate-live-proprietary-iso", workflow)
        self.assertIn(".#packages.x86_64-linux.physical-gate-live-open-iso", workflow)
        self.assertIn(".#packages.x86_64-linux.physical-gate-live-inventory-iso", workflow)
        self.assertIn(".#packages.x86_64-linux.agent-vsock-proof-microvm", workflow)
        self.assertIn(".#checks.x86_64-linux.firstboot-credentials", workflow)

    def test_firstboot_vm_proof_is_exact_source_headless_and_input_free(self):
        flake = (SOURCE / "flake.nix").read_text()
        proof = (SOURCE / "tests/firstboot-credentials.nix").read_text()
        self.assertIn("inherit pkgs sourceRevision;", flake)
        self.assertNotIn("eb260b0b82199e380d881b2436e403dcda64ca32", flake)
        self.assertIn("expectedHostSha256", proof)
        self.assertIn("expectedHelperSha256", proof)
        self.assertIn('${pkgs.shadow}/bin/chpasswd "$@"', proof)
        self.assertIn('systemctl is-failed heim-pc-firstboot-credentials.service', proof)
        self.assertIn('.alex-password-initialized.pending', proof)
        self.assertIn('heim-pc-test-chpasswd-count', proof)
        self.assertIn('machine.start(allow_reboot=True)', proof)
        self.assertNotIn('machine.start()', proof)
        self.assertIn('interrupted.start()', proof)
        self.assertNotIn('start_all()', proof)
        self.assertIn('virtualisation.memorySize = 3072;', proof)
        self.assertIn('services.xserver.enable = lib.mkForce false;', proof)
        self.assertIn('services.displayManager.sddm.enable = lib.mkForce false;', proof)
        self.assertIn('services.displayManager.sddm.wayland.enable = lib.mkForce false;', proof)
        self.assertIn('services.desktopManager.plasma6.enable = lib.mkForce false;', proof)
        self.assertIn('pkgs.coreutils', proof)
        self.assertIn('pkgs.getent', proof)
        state_machine_subtests = (
            "missing bootstrap staging fails closed before user sessions",
            "invalid authority fails closed without mutating shadow",
            "real chpasswd bootstrap publishes durable marker and consumes staging",
            "later password rotation survives reboot and bootstrap does not replay",
            "late interrupted publication is recovery-required and recoverable under lock",
            "real post-mutation child timeout leaves pending and never replays",
        )
        self.assertEqual(proof.count('with subtest("'), len(state_machine_subtests))
        for name in state_machine_subtests:
            self.assertIn(f'with subtest("{name}"):', proof)
        self.assertIn('machine.fail("systemctl is-active systemd-user-sessions.service")', proof)
        self.assertIn('heim-pc-firstboot-test-stage invalid-authority', proof)
        self.assertIn('assert shadow_field(machine) in ("!", "!!", "*")', proof)
        self.assertIn('assert bootstrap_hash.startswith("$y$j9T$")', proof)
        self.assertGreaterEqual(
            proof.count('test -f /persist/heim-pc/bootstrap/alex-password-initialized'),
            3,
        )
        self.assertGreaterEqual(
            proof.count('test ! -e /persist/secrets/heim-pc/first-boot/alex-password-hash'),
            2,
        )
        self.assertGreaterEqual(
            proof.count('test ! -e /persist/secrets/heim-pc/first-boot/alex-password-bootstrap-authority'),
            2,
        )
        self.assertEqual(proof.count('machine.reboot()'), 2)
        self.assertIn('assert rotated_hash != bootstrap_hash', proof)
        self.assertIn('assert shadow_field(machine) == rotated_hash', proof)
        self.assertIn('ln /persist/heim-pc/bootstrap/alex-password-initialized', proof)
        self.assertIn('exec 9>/persist/heim-pc/bootstrap/.alex-password-bootstrap.lock; flock -n 9;', proof)
        self.assertIn('assert recovery_hash != rotated_hash', proof)
        self.assertIn('assert shadow_field(machine) == recovery_hash', proof)
        self.assertIn('interrupted.fail("systemctl start heim-pc-firstboot-credentials.service", timeout=30)', proof)
        self.assertIn('interrupted.fail("systemctl start heim-pc-firstboot-credentials.service", timeout=10)', proof)
        self.assertGreaterEqual(proof.count('test $(cat /run/heim-pc-test-chpasswd-count) -eq 1'), 2)
        self.assertIn('assert shadow_field(interrupted) == interrupted_hash', proof)
        forbidden = (
            "qmp",
            "input-send-event",
            ".send_key(",
            ".send_chars(",
            "graphical_login",
            "select_alex_user",
            "wait_for_alex_wayland",
            "Message received from greeter: Login",
            "journalctl",
            "loginctl",
            "node.sleep(",
            "enableOCR",
            "node.wait_for_text(",
            "ocr",
            "screenshot",
            "ydotool",
            "display-manager.service",
            "virtualisation.resolution",
            "virtualisation.qemu.options",
            "hardware.graphics.enable",
            "services.displayManager.sddm.wayland.compositor",
        )
        for marker in forbidden:
            with self.subTest(forbidden=marker):
                self.assertNotIn(marker.lower(), proof.lower())
        self.assertNotIn('environment.systemPackages = lib.mkForce', proof)
        test_script_source = proof.split("  testScript = ''\n", 1)[1].rsplit("  '';\n}", 1)[0]
        self.assertTrue(all(not line.strip() or line.startswith("    ") for line in test_script_source.splitlines()))
        compile(textwrap.dedent(test_script_source), "firstboot-testScript", "exec")
        self.assertNotIn("WAYLAND_DEBUG", proof)

    def test_desktop_disables_automatic_sleep_without_blocking_manual_suspend(self):
        desktop = (SOURCE / "modules/desktop.nix").read_text()
        flake = (SOURCE / "flake.nix").read_text()
        self.assertIn('services.logind.settings.Login.IdleAction = "ignore";', desktop)
        self.assertIn('environment.etc."xdg/powerdevilrc".text', desktop)
        self.assertEqual(desktop.count("AutoSuspendAction[$i]=0"), 3)
        self.assertNotIn("systemd.sleep.settings.Sleep =", desktop)
        for key in ("AllowSuspend", "AllowHibernation", "AllowSuspendThenHibernate", "AllowHybridSleep"):
            self.assertNotIn(f'{key} = "no";', desktop)
            self.assertIn(f'!(c.systemd.sleep.settings.Sleep ? {key})', flake)
        self.assertIn('c.services.logind.settings.Login.IdleAction == "ignore"', flake)

    def test_root_lock_is_bound(self):
        root_lock = (ROOT / "flake.lock").read_bytes()
        system_lock = (SOURCE / "flake.lock").read_bytes()
        self.assertEqual(hashlib.sha256(root_lock).hexdigest(), ROOT_LOCK_SHA256)
        self.assertEqual(root_lock, system_lock)
        root_nodes = json.loads(root_lock)["nodes"]
        system_nodes = json.loads(system_lock)["nodes"]
        root_nixpkgs = root_nodes["root"]["inputs"]["nixpkgs"]
        system_nixpkgs = system_nodes["root"]["inputs"]["nixpkgs"]
        self.assertEqual(root_nodes[root_nixpkgs]["locked"], system_nodes[system_nixpkgs]["locked"])

    @unittest.skipUnless(shutil.which("nix-instantiate"), "Nix evaluator unavailable")
    def test_lock_authority_rejects_drift_before_exposing_outputs(self):
        # Exercise the actual Nix gate, without fetching inputs or building.
        # Healthy output enumeration ensures failures are not fixture errors.
        canonical = json.loads((ROOT / "flake.lock").read_text())
        pins = canonical["nodes"][canonical["root"]]["inputs"]
        inputs = {name: {key: canonical["nodes"][pins[name]]["locked"][key]
                         for key in ("rev", "narHash")}
                  for name in ("nixpkgs", "microvm", "nixer", "nabu")}
        inputs["self"] = {}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nested = root / "nixos/system"
            nested.mkdir(parents=True)
            (root / "nixos/production").mkdir()
            for relative in ("flake.nix", "flake.lock", "nixos/system/flake.nix",
                             "nixos/production/trust-contract-v1.json"):
                shutil.copyfile(ROOT / relative, root / relative)
            system_lock = nested / "flake.lock"
            system_lock.write_bytes((root / "flake.lock").read_bytes())

            def evaluate(candidate, entry="flake.nix"):
                expression = ("builtins.attrNames ((import " + str(root / entry)
                              + ").outputs (builtins.fromJSON "
                              + json.dumps(json.dumps(candidate)) + "))")
                return subprocess.run(
                    ["nix-instantiate", "--eval", "--strict", "--expr", expression],
                    capture_output=True, text=True, timeout=30,
                )

            for entry in ("flake.nix", "nixos/system/flake.nix"):
                result = evaluate(inputs, entry)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("nixosConfigurations", result.stdout)
                for name in ("nixpkgs", "microvm", "nixer", "nabu"):
                    for key in ("rev", "narHash"):
                        altered = json.loads(json.dumps(inputs))
                        altered[name][key] = "unreviewed-input"
                        result = evaluate(altered, entry)
                        self.assertNotEqual(result.returncode, 0, (entry, name, key))
                        self.assertIn("flake lock authority drift", result.stderr)

            # Replacing the compatibility projection with an independently updated
            # lock must fail even when all evaluated inputs still match root.
            system_lock.unlink()
            drifted = json.loads(json.dumps(canonical))
            drifted["nodes"][pins["microvm"]]["locked"]["rev"] = "0" * 40
            system_lock.write_text(json.dumps(drifted))
            result = evaluate(inputs)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("flake lock authority drift", result.stderr)
            system_lock.unlink()
            system_lock.write_bytes((root / "flake.lock").read_bytes())
            # A coordinated lock/input downgrade still needs the independent
            # reviewed trust pin; agreement between locks alone is insufficient.
            drifted = json.loads(json.dumps(canonical))
            drifted["nodes"][pins["nixpkgs"]]["locked"]["rev"] = "0" * 40
            (root / "flake.lock").write_text(json.dumps(drifted))
            system_lock.write_bytes((root / "flake.lock").read_bytes())
            altered = json.loads(json.dumps(inputs))
            altered["nixpkgs"]["rev"] = "0" * 40
            result = evaluate(altered)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("flake lock authority drift", result.stderr)

    def test_native_lifecycle_does_not_veto_previous_generation_recovery(self):
        module = (SOURCE / "modules/nix-lifecycle.nix").read_text()
        flake = (SOURCE / "flake.nix").read_text()
        executor = (ROOT / "scripts/nixos_day2_activation.py").read_text()
        self.assertNotIn("preSwitchChecks", module)
        self.assertNotIn("downgradeProtection", module)
        self.assertNotIn("heimPc.downgradeProtection", flake)
        self.assertIn(
            'assert !(builtins.hasAttr "heim-pc-downgrade-protection" target.system.preSwitchChecks);',
            flake,
        )
        self.assertIn("runner(switch_argv, prior_closure)", executor)
        self.assertIn("_require_recovery_transaction_state(", executor)

    def test_nix_lifecycle_awk_gc_root_parser_matches_exact_target(self):
        module = (SOURCE / "modules/nix-lifecycle.nix").read_text()
        program = module.split("""awk -v target="$target" '""", 1)[1].split("\n        '", 1)[0]
        target = "/nix/store/2xy6inggq55kq8zzkhvppivm8yz0xlqn-nixos-system"
        cases = [
            (f'"/nix/var/nix/gcroots/lkg" -> {target}\n', 0),
            (f'"/nix/var/nix/gcroots/lkg" -> {target}-wrong\n', 1),
            ('"/nix/var/nix/gcroots/lkg" -> /nix/store/other\n', 1),
        ]
        for roots, expected_code in cases:
            with self.subTest(roots=roots):
                completed = subprocess.run(
                    ["awk", "-v", f"target={target}", program],
                    input=roots, capture_output=True, text=True, check=False,
                )
                self.assertEqual(completed.returncode, expected_code, completed.stderr)

    def test_lock_projection_checker_is_directional_and_fails_closed(self):
        from scripts.ci.check_flake_lock import check
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "nixos/system").mkdir(parents=True)
            authority = root / "flake.lock"
            projection = root / "nixos/system/flake.lock"
            authority.write_text("root authority")
            projection.write_text("independent stale lock")
            with self.assertRaisesRegex(ValueError, "authority drift"):
                check(root)
            self.assertEqual(projection.read_text(), "independent stale lock")
            check(root, sync=True)
            self.assertEqual(authority.read_bytes(), projection.read_bytes())
            check(root)
            projection.unlink()
            with self.assertRaises(FileNotFoundError):
                check(root)
            projection.symlink_to("../../flake.lock")
            with self.assertRaisesRegex(ValueError, "symlinks"):
                check(root, sync=True)

    def test_live_system_is_tracked_and_builds_deployed_host_and_both_vm_proofs(self):
        import yaml
        workflow = yaml.safe_load((ROOT / ".github/workflows/heim-pc-nix.yml").read_text())
        live = workflow["jobs"]["live-system"]
        self.assertEqual(live["if"], "always()")
        self.assertEqual(live["needs"], "detect")
        build = next(step for step in live["steps"] if step["name"].startswith("Build deployed"))
        self.assertIn("nix build --no-link --no-update-lock-file", build["run"])
        self.assertIn("heim-pc-seagate-grabowski-headless-candidate.config.system.build.toplevel", build["run"])
        for name in ("grabowski", "nixer"):
            self.assertIn(f".#packages.x86_64-linux.{name}-headless-systemd-vm-proof", build["run"])
        self.assertNotIn("--dry-run", build["run"])
        for condition in ("needs.detect.result != 'success'", "needs.detect.outputs.control_changed != 'false'",
                          "needs.detect.outputs.nix_changed != 'false'"):
            self.assertIn(condition, build["if"])
        required = json.loads((ROOT / ".github/grabowski-required-checks.json").read_text())
        self.assertIn("live-system", required["required_checks"])
        flake = (SOURCE / "flake.nix").read_text()
        for check, following in (("supply-chain-trust", "nix-lifecycle-contract"),
                                 ("nix-lifecycle-contract", "host-protection-contract")):
            body = flake.split(f"        {check} =", 1)[1].split(f"        {following} =", 1)[0]
            self.assertIn("target = self.nixosConfigurations.heim-pc-seagate-grabowski-headless-candidate.config;", body)

    def test_limine_secure_boot_proof_is_options_only_and_not_activatable(self):
        flake = (SOURCE / "flake.nix").read_text(encoding="utf-8")
        self.assertIn("limine-secureboot-module-options-eval =", flake)
        self.assertNotIn("limine-storage-target-proof =", flake)
        self.assertIn("cfg.boot.initrd.luks.devices == {}", flake)
        self.assertIn('nixpkgs.lib.hasPrefix "rd.luks." param', flake)
        self.assertIn("boot.loader.systemd-boot.enable = lib.mkForce false", flake)
        self.assertNotIn("nixosConfigurations.heim-pc-storage-limine-proof =", flake)
        self.assertIn('pkgs.runCommand "heim-pc-limine-module-options-only"', flake)

    def test_limine_synthetic_luks_cmdline_stays_private_and_non_admitting(self):
        flake = (SOURCE / "flake.nix").read_text(encoding="utf-8")
        production = json.loads(
            (ROOT / "nixos" / "production" / "contract-v1.json").read_text(encoding="utf-8")
        )
        self.assertIn("limineSyntheticLuksArgsProof = nixpkgs.lib.nixosSystem", flake)
        self.assertIn("limine-synthetic-luks-cmdline-eval =", flake)
        self.assertIn(
            "rd.luks.name=11111111-2222-4333-8444-555555555555=heimpc-nixos-crypt",
            flake,
        )
        self.assertIn(
            "rd.luks.options=11111111-2222-4333-8444-555555555555=tpm2-device=auto,headless=yes",
            flake,
        )
        self.assertNotIn("nixosConfigurations.heim-pc-storage-limine-luks-proof =", flake)
        self.assertNotIn("limine-synthetic-luks-cmdline-proof =", flake)
        self.assertIn(
            'assert (builtins.filter (arg: nixpkgs.lib.hasPrefix "rd.luks." arg)',
            flake,
        )
        self.assertIn("assert !cfg.boot.loader.efi.canTouchEfiVariables;", flake)
        self.assertIn("assert cfg.boot.loader.limine.enrollConfig;", flake)
        self.assertEqual(
            production["boot"]["authenticated_boot"]["signed_target_bootchain_state"],
            "unproven",
        )
        self.assertEqual(
            production["boot"]["authenticated_boot"]["status"],
            "blocked-until-reviewed-signed-chain",
        )

    def test_trust_zones_vm_broker_reachability_is_bounded_and_fail_closed(self):
        proof = (SOURCE / "tests/trust-zones.nix").read_text()
        self.assertIn('control.wait_for_unit("grabowski-broker-boundary.service")', proof)
        self.assertIn('control.wait_for_open_port(18444)', proof)
        # The control-VM listener does not prove that the agent network is ready.
        self.assertIn(
            'agent.wait_until_succeeds("curl --fail --silent --max-time 3 http://control:18444/ | grep -xq broker-ok", timeout=30)',
            proof,
        )
        self.assertNotIn(
            'agent.succeed("curl --fail --silent --max-time 3 http://control:18444/',
            proof,
        )
        # Keep negative cross-zone reachability and secret-exposure assertions.
        self.assertIn(
            'agent.fail("curl --fail --silent --max-time 2 http://control:22/")',
            proof,
        )
        self.assertIn('agent.fail("test -e /etc/control-plane-secret")', proof)
        self.assertIn(
            'control.succeed("test $(systemctl show grabowski-broker-boundary.service -p NoNewPrivileges --value) = yes")',
            proof,
        )

    def test_seagate_real_boot_console_uses_german_early_setup(self):
        # The generic hosts/heim-pc module is not imported by the physical
        # Seagate profile. Bind the source check to the actual candidate.
        stage0 = (SOURCE / "modules/stage0-no-usb.nix").read_text()
        physical = (SOURCE / "modules/seagate-primary-candidate.nix").read_text()
        flake = (SOURCE / "flake.nix").read_text()
        self.assertIn('console.keyMap = "de";', stage0)
        self.assertIn("console.earlySetup = true;", physical)
        self.assertIn('services.xserver.xkb.layout = "de";', physical)
        primary_contract = flake.split(
            "seagate-primary-candidate-contract =", 1
        )[1].split("seagate-workstation-candidate-contract =", 1)[0]
        self.assertIn("assert cfg.console.earlySetup;", primary_contract)
        self.assertIn('assert cfg.console.keyMap == "de";', primary_contract)
        self.assertIn('assert cfg.services.xserver.xkb.layout == "de";', primary_contract)

    def test_stage0_no_usb_is_nonproductive_and_isolated(self):
        flake = (SOURCE / "flake.nix").read_text()
        stage0 = (SOURCE / "modules/stage0-no-usb.nix").read_text()
        self.assertIn("nixosConfigurations.heim-pc-stage0", flake)
        self.assertIn("stage0-no-usb-contract", flake)
        self.assertIn("heim-pc-stage0-system", flake)
        self.assertIn('rootDevice = "/dev/disk/by-label/NIXOS_STAGE0_ROOT";', stage0)
        self.assertIn('device = "/dev/disk/by-label/NIXOS2_EFI";', stage0)
        self.assertIn("boot.loader.efi.canTouchEfiVariables = false;", stage0)
        self.assertIn("services.openssh.enable = false;", stage0)
        self.assertIn("users.mutableUsers = true;", stage0)
        self.assertIn("security.sudo.wheelNeedsPassword = true;", stage0)
        self.assertNotIn("autologinUser =", stage0)
        self.assertNotIn("initialPassword", stage0)
        self.assertNotIn("hashedPassword =", stage0)
        self.assertNotIn("nvme0n1", stage0)
        self.assertNotIn("nvme1n1", stage0)
        self.assertNotIn("mkfs", stage0)
        self.assertNotIn("tpm2", stage0.lower())
        self.assertNotIn("nixos_production_install", stage0)

    def test_nixos_local_task_capture_python_keeps_remote_ssh_interpreter(self):
        package = (SOURCE / "modules/grabowski-operator-package.nix").read_text()
        self.assertIn('if original == "src/grabowski_tasks.py":', package)
        self.assertIn('if original == "src/grabowski_fleet.py":', package)
        self.assertIn('unexpected pinned task capture Python topology', package)
        self.assertIn('unexpected pinned fleet cleanup Python guard', package)
        self.assertIn('else TASK_OUTPUT_CAPTURE_PYTHON', package)
        self.assertIn('else TASK_OUTPUT_READ_PYTHON', package)

    def test_operator_has_native_diagnostic_tools_in_systemd_path(self):
        module = (SOURCE / "modules/grabowski-production.nix").read_text()
        # NixOS tools and tmux must be available without mutable user paths.
        self.assertIn(
            "${pkgs.openssh}/bin:${pkgs.tailscale}/bin:${pkgs.procps}/bin:${pkgs.iproute2}/bin:${pkgs.tmux}/bin:/run/current-system/sw/bin",
            module,
        )

    def test_drkonqi_requires_a_graphical_user_session(self):
        desktop = (SOURCE / "modules/desktop.nix").read_text()
        self.assertIn('systemd.user.services."drkonqi-coredump-launcher@"', desktop)
        self.assertIn('overrideStrategy = "asDropin";', desktop)
        self.assertIn(
            'unitConfig.ConditionEnvironment = [ "|DISPLAY" "|WAYLAND_DISPLAY" ];',
            desktop,
        )
        self.assertNotIn("services.coredump.enable = false", desktop)

    def test_xrdp_tailnet_only_and_local_wayland_unchanged(self):
        desktop = (SOURCE / "modules/desktop.nix").read_text()
        self.assertIn("services.xrdp = lib.mkIf config.services.tailscale.enable", desktop)
        self.assertIn('networking.firewall.interfaces."tailscale0".allowedTCPPorts', desktop)
        self.assertIn("lib.optionals config.services.tailscale.enable [ 3389 ];", desktop)
        self.assertIn("openFirewall = false;", desktop)
        self.assertIn('defaultWindowManager = "${pkgs.writeShellScript ', desktop)
        self.assertIn('if [ "$(${pkgs.coreutils}/bin/id -un)" = alex ]; then', desktop)
        self.assertIn('exec ${pkgs.kdePackages.plasma-workspace}/bin/startplasma-x11', desktop)
        self.assertIn('exec ${pkgs.xfce4-session}/bin/startxfce4', desktop)
        # The alex/X11 fallback must never start a competing KDE compositor
        # while the real alex/Wayland desktop is active.
        guard = 'if [ -S "/run/user/$(${pkgs.coreutils}/bin/id -u)/wayland-0" ]; then'
        self.assertIn(guard, desktop)
        self.assertIn('XRDP standalone session unavailable while alex Wayland is active', desktop)
        self.assertLess(desktop.index(guard), desktop.index(
            'exec ${pkgs.kdePackages.plasma-workspace}/bin/startplasma-x11'
        ))
        self.assertIn('            exit 1\n          fi\n          if [ -x ${pkgs.kdePackages.plasma-workspace}/bin/startplasma-x11 ]; then', desktop)
        self.assertIn('            exec ${pkgs.kdePackages.plasma-workspace}/bin/startplasma-x11\n          fi\n        fi\n        exec ${pkgs.xfce4-session}/bin/startxfce4', desktop)
        self.assertIn("services.xserver.desktopManager.xfce.enable = true;", desktop)
        self.assertIn('services.displayManager.defaultSession = "plasma";', desktop)
        self.assertIn("users.users.ander = {", desktop)
        self.assertIn("uid = 1001;", desktop)
        self.assertIn("packages = [ pkgs.google-chrome ];", desktop)
        self.assertNotIn("pkgs.firefox", desktop)
        self.assertIn("services.displayManager.sddm.wayland.enable = true;", desktop)
        self.assertIn("services.displayManager.autoLogin.enable = true;", desktop)
        self.assertIn('services.displayManager.autoLogin.user = "alex";', desktop)
        self.assertIn("services.displayManager.sddm.settings.Autologin.Relogin = true;", desktop)

    def test_xrdp_standalone_session_fallback_behaviour(self):
        # Execute the actual declared shell body with only account/session
        # observations and GUI exec targets replaced. Never start a desktop.
        desktop = (SOURCE / "modules/desktop.nix").read_text()
        body = re.search(
            r'writeShellScript "xrdp-window-manager-by-user" \x27\x27\n(.*?)\n\s*\x27\x27\}";',
            desktop, re.S,
        ).group(1)
        body = textwrap.dedent(body)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("plasma", "xfce", "id"):
                stub = root / name
                command = (
                    'case "$1" in -un) echo "$PROBE_USER";; -u) echo 1000;; esac\n'
                    if name == "id" else f"echo {name}\n"
                )
                stub.write_text("#!/bin/sh\n" + command)
                stub.chmod(0o700)
            body = body.replace("${pkgs.coreutils}/bin/id", str(root / "id"))
            body = body.replace("${pkgs.kdePackages.plasma-workspace}/bin/startplasma-x11", str(root / "plasma"))
            body = body.replace("${pkgs.xfce4-session}/bin/startxfce4", str(root / "xfce"))
            guard = 'if [ -S "/run/user/$(%s -u)/wayland-0" ]; then' % (root / "id")
            self.assertEqual(body.count(guard), 1)
            body = body.replace(guard, 'if [ "$PROBE_WAYLAND" = yes ]; then')
            cases = [
                ("alex", "yes", True, "", 1),
                ("alex", "no", True, "plasma", 0),
                ("ander", "yes", True, "xfce", 0),
                ("alex", "no", False, "xfce", 0),
                ("alex", "yes", False, "", 1),
                ("ander", "no", False, "xfce", 0),
            ]
            for user, wayland, have_plasma, output, status in cases:
                with self.subTest(user=user, wayland=wayland, have_plasma=have_plasma):
                    if not have_plasma:
                        (root / "plasma").unlink(missing_ok=True)
                    result = subprocess.run(
                        ["sh", "-c", body],
                        env={**os.environ, "PROBE_USER": user, "PROBE_WAYLAND": wayland},
                        text=True, capture_output=True, timeout=5,
                    )
                    self.assertEqual((result.returncode, result.stdout.strip()), (status, output))

    def test_grosser_adler_nixos_declares_independent_observer(self):
        module = (SOURCE / "modules/grosser-adler.nix").read_text()
        host = (SOURCE / "hosts/heim-pc/default.nix").read_text()
        self.assertIn('heimPc.grosserAdler.enable = heimPcProfile.physical or false;', host)
        # PR #290's physical prototype import alone does not reach the
        # active Seagate Grabowski production profile.
        flake = (SOURCE / "flake.nix").read_text()
        seagate_operator = flake.split(
            "nixosConfigurations.heim-pc-seagate-grabowski-headless-candidate =", 1
        )[1].split("# Negative pre-deployment proof", 1)[0]
        self.assertIn("./modules/grosser-adler.nix", seagate_operator)
        self.assertIn("heimPc.grosserAdler.enable = true;", seagate_operator)
        # This physical release candidate needs compressed swap under high
        # Nix/Qt compile pressure; the storage fallback stays untouched.
        self.assertIn("zramSwap = {", seagate_operator)
        self.assertIn('algorithm = "zstd";', seagate_operator)
        self.assertIn("memoryPercent = 25;", seagate_operator)
        self.assertIn("priority = 1000;", seagate_operator)
        self.assertNotIn(
            "grosser-adler.nix",
            (SOURCE / "modules/seagate-primary-candidate.nix").read_text(),
        )
        self.assertIn('systemd.user.services."grosser-adler-mcp" = {', module)
        self.assertIn('systemd.user.services."tunnel-client-grosser-adler" = {', module)
        self.assertIn('unitConfig.ConditionUser = "alex";', module)
        self.assertIn('"d /home/alex/labs 0700 alex users -"', module)
        self.assertIn('/home/alex/.local/bin/tunnel-client run --profile grosser-adler', module)
        self.assertIn('ProtectHome = "read-only";', module)
        self.assertIn('ReadWritePaths = [ "/home/alex/.local/state/grosser-adler" ];', module)

    def test_native_monitor_guard_uses_libkscreen_executable(self):
        monitor = (SOURCE / "modules/ipad-virtual-monitor.nix").read_text()
        self.assertIn("${pkgs.kdePackages.libkscreen}/bin/kscreen-doctor", monitor)
        self.assertNotIn("${pkgs.kdePackages.kscreen}/bin/kscreen-doctor", monitor)

    def test_rustdesk_host_uses_matching_nixos_154_and_native_gst(self):
        desktop = (SOURCE / "modules/desktop.nix").read_text()
        pkg = (SOURCE / "modules/rustdesk151-appdir.nix").read_text()
        sudo = (SOURCE / "modules/rustdesk151-sudo-adapter.sh.in").read_text()
        self.assertIn("rustdesk151AppDir = import ./rustdesk151-appdir.nix", desktop)
        self.assertIn("ExecStart = " + chr(34) + '${pkgs.appimage-run}/bin/appimage-run -w ${rustdesk151AppDir} -- --service' + chr(34) + ";", desktop)
        self.assertNotIn("rustdesk150Source", desktop)
        self.assertNotIn("pkgs.rustdesk-flutter", desktop)
        self.assertIn('version = "1.5.4";', pkg)
        self.assertIn('sha256-RH0/Ms1ioK8cBswiHepXjkRHWuGJFcsaGJnqPMlW6YQ=', pkg)
        self.assertIn('pkgs.pipewire', pkg)
        # Native libva (out, not dev) supplies vaMapBuffer2 required by the
        # PipeWire SPA adapter; the bundled AppImage libva lacks it.
        self.assertIn("pkgs.libva-minimal.out", pkg)
        self.assertLess(pkg.index("pkgs.libva-minimal.out"), pkg.index("pkgs.glib"))
        self.assertIn("safeAppRunHooks", pkg)
        self.assertIn("rustdesk151-pipewire-fd-hook.c", pkg)
        self.assertIn('Environment = [ "RUSTDESK_PIPEWIRE_SYSTEM_SOCKET=1" ];', desktop)
        hook = (SOURCE / "modules/rustdesk151-pipewire-fd-hook.c").read_text()
        self.assertIn('!strcmp(kind,"GstPipeWireSrc")', hook)
        self.assertIn('!strcmp(property,"fd")', hook)
        self.assertIn('dlsym(RTLD_NEXT,"g_object_set_property")', hook)
        self.assertIn("APPDIR_LIBRARY_PATH=", pkg)
        self.assertIn("rustdesk151-sudo-adapter.sh.in", pkg)
        # Upstream determines whether to use ScreenCast via ps and grep.
        self.assertIn('ln -s ${pkgs.procps}/bin/ps "$out/usr/bin/ps"', pkg)
        self.assertIn('test -x "$out/usr/bin/ps"', pkg)
        self.assertIn('ln -s ${pkgs.systemd}/bin/loginctl "$out/usr/bin/loginctl"', pkg)
        self.assertIn('"$out/usr/bin/sudo"', pkg)
        self.assertIn("pkgs.appimageTools.extract {", pkg)
        self.assertNotIn("appimageTools.extractType2", pkg)
        # AppRun evaluates the registry variable with HOME unset in --server.
        self.assertIn("GST_REGISTRY=/home/alex/.cache/gstreamer-1.0/registry-rustdesk-native154.bin", pkg)
        self.assertNotIn("GST_REGISTRY=$HOME", pkg)
        self.assertIn("--reuid=1000 --regid=100 --init-groups", sudo)
        self.assertIn('"$2" != "alex"', sudo)
        self.assertIn('"$2" != "--server"', sudo)

    def test_rustdesk_grant_tracks_current_outputs_and_kde_hotplug(self):
        desktop = (SOURCE / "modules/desktop.nix").read_text()
        watcher = (SOURCE / "modules/rustdesk-screen-grant-hotplug.cpp").read_text()
        self.assertIn("systemd.user.services.rustdesk-screen-grant-sync", desktop)
        self.assertIn('wantedBy = [ "graphical-session.target" ];', desktop)
        grant_unit = desktop.split("systemd.user.services.rustdesk-screen-grant-sync =", 1)[1]
        grant_unit = grant_unit.split('systemd.user.services."drkonqi-coredump-launcher@"', 1)[0]
        self.assertIn('unitConfig.ConditionUser = "alex";', grant_unit)
        # Wayland socket names are session-specific; fail before launching Qt
        # if the compositor has not yet published a usable socket.
        self.assertNotIn("WAYLAND_DISPLAY=wayland-", grant_unit)
        self.assertIn('test -n "$WAYLAND_DISPLAY"', grant_unit)
        self.assertIn('test -S "$socket"', grant_unit)
        self.assertIn('RestartSec = "10s";', grant_unit)
        # QProcess::execute("kscreen-doctor") needs the binary on user-unit PATH;
        # systemd user managers do not inherit Plasma's interactive shell PATH.
        self.assertIn("path = [ pkgs.kdePackages.libkscreen ];", grant_unit)
        self.assertIn('QProcess::execute(QStringLiteral("kscreen-doctor"),args)', watcher)
        self.assertIn("rustdeskGrantSync = import ./rustdesk-screen-grant-package.nix", desktop)
        package = (SOURCE / "modules/rustdesk-screen-grant-package.nix").read_text()
        self.assertIn("pkgs.stdenv.mkDerivation", package)
        self.assertIn("Qt6Core Qt6DBus Qt6Gui", package)
        self.assertIn("QGuiApplication::screenAdded", watcher)
        self.assertIn("QGuiApplication::screenRemoved", watcher)
        self.assertIn("QScreen::geometryChanged", watcher)
        self.assertIn("org.freedesktop.impl.portal.PermissionStore", watcher)
        self.assertIn("LAYOUT_RECOVERED_BY_CONNECTOR", watcher)
        # DP-2-only remains usable when the duplicate virtual monitor is disabled.
        self.assertIn('!names.contains("DP-2") || desired.isEmpty()', watcher)
        self.assertNotIn('!names.contains("Virtual-iPadRemote")', watcher)
        self.assertNotIn('const QStringList desired{"0x0", "2560x0"};', watcher)

    def test_native_restic_uses_systemd_automount_with_idle_release(self):
        module = (SOURCE / "modules/restic-seagate-backup.nix").read_text()
        self.assertIn('"x-systemd.automount"', module)
        self.assertIn('"x-systemd.idle-timeout=60s"', module)
        self.assertNotIn('"noauto"', module)
        self.assertNotIn("backupCleanupCommand", module)
        self.assertIn(
            "test -f /var/lib/heim-pc-backup/restic/heim-pc/config", module
        )
        self.assertIn('RequiresMountsFor', module)
        self.assertIn('initialize = false;', module)
        self.assertIn('pruneOpts = [ ];', module)
        # These active identities are not covered by /home, /persist or /etc.
        for critical in (
            "/var/lib/tailscale", "/var/lib/NetworkManager",
            "/var/lib/nixos", "/var/lib/grabowski",
        ):
            self.assertIn(f'"{critical}"', module)
        self.assertNotIn('"/var/lib/systemd"', module)
        self.assertNotIn('"/root"', module)
        # Only the independent fixed root-owned service may restore data.
        self.assertIn('systemd.services."heim-pc-restic-recovery-probe" = {', module)
        self.assertIn('User = "root";', module)
        self.assertIn('NoNewPrivileges = true;', module)
        self.assertIn('StateDirectory = "heim-pc-restic-recovery-probe";', module)
        self.assertNotIn('security.polkit.extraConfig', module)
        self.assertNotIn('polkit.addRule', module)

    def test_audio_module_provides_alsa_enumeration_tools(self):
        module = (SOURCE / "modules/audio.nix").read_text()
        self.assertIn("environment.systemPackages = [ pkgs.alsa-utils ];", module)
        self.assertIn("alsa.enable = true;", module)
        self.assertIn("pulse.enable = true;", module)

    def test_canonical_source_layout(self):
        for relative in (
            "flake.nix", "README.md", "hosts/heim-pc/default.nix",
            "hosts/heim-pc/firstboot-credentials.py",
            "modules/audio.nix", "modules/backup.nix", "modules/build-reproducibility.nix", "modules/bureau.nix",
            "modules/containers.nix", "modules/day2-activation.nix", "modules/desktop.nix", "modules/development.nix",
            "modules/grabowski.nix", "modules/grabowski-production.nix", "modules/grabowski-broker-package.nix", "modules/grosser-adler.nix", "modules/host-protection.nix", "modules/live-media.nix", "modules/networking.nix",
            "modules/nix-lifecycle.nix", "modules/nix-trust.nix", "modules/restic-seagate-backup.nix", "modules/fotoatelier.nix", "modules/heim-pc-restic-recovery-probe.py",
            "modules/nvidia.nix", "modules/nixer.nix", "modules/observability.nix", "modules/physical-gates.nix",
            "modules/storage-layout.nix", "modules/seagate-primary-candidate.nix",
            "tests/firstboot-credentials.nix", "tests/firstboot-gui-proof.nix", "tests/host-protection.nix", "tests/integration.nix", "tests/trust-zones.nix", "tests/vsock-broker.nix",
            "zones/agent.nix",
        ):
            self.assertTrue((SOURCE / relative).is_file(), relative)

    def test_production_build_reproducibility_is_fixed_at_generators(self):
        host = (SOURCE / "hosts/heim-pc/default.nix").read_text()
        module = (SOURCE / "modules/build-reproducibility.nix").read_text()
        workflow = (ROOT / ".github/workflows/nixos-production-build-attest.yml").read_text()

        self.assertIn("../../modules/build-reproducibility.nix", host)
        self.assertIn("hwdbRoot=/tmp/heim-pc-hwdb-root", module)
        self.assertIn('systemd-hwdb --root="$hwdbRoot" update', module)
        self.assertIn(
            "-fdebug-prefix-map=$NIX_BUILD_TOP=/build/nvidia-kernel-modules",
            module,
        )
        self.assertIn(
            "-ffile-prefix-map=$NIX_BUILD_TOP=/build/nvidia-kernel-modules",
            module,
        )
        self.assertIn("preferLocalBuild = true;", module)
        self.assertIn("allowSubstitutes = false;", module)
        self.assertIn("verify_independent_rebuild_candidate", workflow)
        self.assertNotIn("historical_reproducibility", workflow)

    def test_day1_workload_parity_contract_is_fail_closed_and_scoped(self):
        contract = json.loads(
            (ROOT / "nixos/production/day1-workload-parity-contract-v1.json").read_text()
        )
        doc = (ROOT / "architecture/nixos-day1-workload-parity-2026.md").read_text()
        restplan = (ROOT / "architecture/nixos-dual-os-restplan-2026.md").read_text()
        repo_index = (ROOT / "manifest/repo-index.yaml").read_text()
        doc_frontmatter = doc.split("---", 2)[1]
        restplan_frontmatter = restplan.split("---", 2)[1]
        self.assertNotIn(
            "  - nixos-dual-os-restplan-2026\n",
            doc_frontmatter,
        )
        self.assertIn(
            "  - nixos-day1-workload-parity-2026\n",
            restplan_frontmatter,
        )

        self.assertEqual(contract["schema_version"], 1)
        self.assertEqual(
            contract["kind"], "heim_pc.nixos_day1_workload_parity_contract"
        )
        self.assertEqual(
            contract["scope"], "productive-nixos-day1-role-assumption"
        )
        self.assertEqual(
            contract["classification_values"],
            [
                "day1-required",
                "post-migration",
                "replaced",
                "retired",
                "unclassified",
            ],
        )

        admission = contract["admission"]
        self.assertEqual(admission["default"], "blocked")
        self.assertEqual(
            admission["current_status"],
            "blocked-until-fresh-heim-pc-inventory",
        )
        self.assertTrue(admission["ready_requires_fresh_heim_pc_inventory"])
        self.assertTrue(admission["ready_requires_no_unclassified_candidates"])
        self.assertTrue(
            admission["ready_requires_day1_required_implementation_target"]
        )
        self.assertTrue(
            admission["ready_requires_day1_required_acceptance_evidence"]
        )
        self.assertFalse(admission["historical_inventory_may_grant_readiness"])

        enforcement = contract["enforcement"]
        self.assertFalse(enforcement["runtime_consumer_implemented"])
        self.assertFalse(
            enforcement["absence_of_runtime_consumer_may_grant_readiness"]
        )
        self.assertEqual(
            enforcement["current_authority"],
            "normative-contract-and-regression-gate-only",
        )
        self.assertIn(
            "reviewed productive-role-assumption consumer",
            enforcement["successor_requirement"],
        )

        inventory = contract["inventory"]
        self.assertEqual(inventory["authoritative_host"], "heim-pc")
        self.assertIsNone(inventory["current_binding"])
        self.assertEqual(
            inventory["unreachable_or_unbound_behavior"],
            "block-classification-and-readiness",
        )

        pipeline = inventory["collection_pipeline"]
        self.assertEqual(
            pipeline["software"]["collector_and_renderer"],
            "scripts/generate_software_inventory.py",
        )
        self.assertEqual(
            pipeline["software"]["canonical_outputs"],
            ["runtime/software-inventory.md"],
        )
        self.assertEqual(
            pipeline["program"]["collector"],
            "scripts/collect_program_inventory.py",
        )
        self.assertEqual(
            pipeline["program"]["renderer"],
            "scripts/generate_program_inventory.py",
        )
        self.assertEqual(
            pipeline["program"]["raw_artifacts_policy"],
            "host-local-outside-git",
        )
        self.assertEqual(
            pipeline["program"]["canonical_outputs"],
            [
                "runtime/program-inventory-summary.md",
                "runtime/program-inventory.v1.json",
            ],
        )
        self.assertEqual(
            inventory["canonical_outputs"],
            [
                "runtime/software-inventory.md",
                "runtime/program-inventory-summary.md",
                "runtime/program-inventory.v1.json",
            ],
        )

        expected_seeds = {
            "runtime/software-inventory.md": (
                "2026-07-09T17:16:37Z",
                "c3d0622a17cf755a8f69ec53b867a1a1913503cbe57a9cf675d939699ae0c36d",
            ),
            "runtime/program-inventory-summary.md": (
                "2026-07-09T18:15:00Z",
                "8b6abbeae959996e7bcb396780d8fc31655035c1e3b129fc82efb9e500824640",
            ),
            "runtime/program-inventory.v1.json": (
                "2026-07-09T18:15:00Z",
                "2726fa724206d01c61e59ea5ad6c7b9eaced7bfe32251073538fd2bf4bc3eeb3",
            ),
        }
        seeds = {seed["path"]: seed for seed in inventory["historical_seed"]}
        self.assertEqual(set(seeds), set(expected_seeds))
        for path, (observed_at, sha256) in expected_seeds.items():
            seed = seeds[path]
            self.assertEqual(seed["authority"], "candidate-seed-only")
            self.assertEqual(
                seed["source_revision"],
                "d2260b32094fdde5c6efc158e561142d48fe9171",
            )
            self.assertEqual(seed["observed_at"], observed_at)
            self.assertEqual(seed["sha256"], sha256)

        historical_binding = inventory["historical_seed_binding"]
        self.assertEqual(
            historical_binding["identity"],
            "source-revision-path-sha256",
        )
        self.assertFalse(
            historical_binding["mutable_current_outputs_may_replace_historical_seed"]
        )
        self.assertTrue(
            historical_binding[
                "historical_seed_remains_authoritative_after_current_output_refresh"
            ]
        )

        current_binding_schema = inventory["current_binding_schema"]
        self.assertEqual(current_binding_schema["schema_version"], 1)
        self.assertEqual(
            current_binding_schema["required_fields"],
            ["host", "source_revision", "observation", "outputs", "provenance"],
        )
        self.assertEqual(current_binding_schema["host_must_equal"], "heim-pc")
        self.assertEqual(
            current_binding_schema["source_revision_format"],
            "40-lowercase-hex",
        )
        self.assertEqual(
            current_binding_schema["output_binding"],
            "path+sha256+observed_at+observation_id",
        )
        observation = current_binding_schema["observation"]
        self.assertEqual(observation["kind"], "bounded-session-v1")
        self.assertEqual(
            observation["required_fields"],
            ["id", "started_at", "completed_at"],
        )
        self.assertEqual(observation["id_format"], "64-lowercase-hex")
        self.assertTrue(observation["all_required_outputs_must_share_id"])
        self.assertTrue(observation["output_observed_at_must_be_within_session"])
        provenance = current_binding_schema["provenance"]
        self.assertEqual(provenance["required_fields"], ["software", "program"])
        self.assertTrue(
            provenance["software"]["collector_sha256_must_match_source_revision"]
        )
        self.assertTrue(
            provenance["software"]["execution_receipt_sha256_required"]
        )
        self.assertTrue(
            provenance["software"]["execution_receipt_must_bind_observation_id_and_argv"]
        )
        self.assertTrue(
            provenance["program"]["collector_and_renderer_sha256_must_match_source_revision"]
        )
        self.assertTrue(
            provenance["program"]["execution_receipt_sha256_required"]
        )
        self.assertTrue(
            provenance["program"]["execution_receipt_must_bind_observation_id_and_argv"]
        )
        self.assertTrue(provenance["program"]["raw_manifest_sha256_required"])
        self.assertEqual(
            current_binding_schema["required_output_paths"],
            inventory["canonical_outputs"],
        )
        self.assertEqual(
            current_binding_schema["required_output_metadata"],
            ["observed_at", "observation_id", "binding_eligible"],
        )
        self.assertTrue(current_binding_schema["binding_eligible_must_be_true"])
        self.assertTrue(current_binding_schema["output_host_must_equal_authoritative_host"])
        self.assertTrue(
            current_binding_schema["freshness_required_at_productive_role_assumption"]
        )
        self.assertTrue(
            current_binding_schema["freshness_policy_must_be_bound_by_reviewed_consumer"]
        )

        reconciliation = inventory["historical_reconciliation"]
        self.assertTrue(reconciliation["required"])
        self.assertEqual(
            reconciliation["seed_source"],
            "revision-and-sha256-bound-historical-seed",
        )
        self.assertEqual(
            reconciliation["granularity"], "individual-observed-item"
        )
        self.assertTrue(
            reconciliation["every_historical_item_requires_disposition"]
        )
        self.assertFalse(reconciliation["silent_omission_allowed"])
        self.assertTrue(reconciliation["candidate_groups_are_planning_only"])
        self.assertEqual(
            set(reconciliation["allowed_dispositions"]),
            {
                "present-and-classified",
                "absent-and-retired",
                "absent-and-replaced",
            },
        )

        candidates = contract["historical_candidates"]
        self.assertGreaterEqual(len(candidates), 6)
        self.assertEqual(
            {candidate["classification"] for candidate in candidates},
            {"unclassified"},
        )
        self.assertEqual(
            len({candidate["id"] for candidate in candidates}),
            len(candidates),
        )

        excluded = contract["excluded_path"]
        self.assertEqual(
            excluded["migration_mode"],
            "isolated-parallel-disk-dual-os",
        )
        self.assertTrue(
            excluded[
                "isolated_installation_and_test_boot_may_proceed_under_existing_storage_boot_attestation_gates"
            ]
        )
        self.assertFalse(excluded["productive_role_assumption_authorized"])

        self.assertIn(
            "nixos-day1-workload-parity-2026.md",
            repo_index,
        )
        self.assertIn(
            "kein Installationsgate für den isolierten Dual-OS-Testpfad",
            doc,
        )
        self.assertIn(
            "Ein fehlender oder blockierter Day-1-Paritätsnachweis erweitert die Storage-Autorität nicht",
            restplan,
        )
        self.assertNotIn(
            '"current_status": "ready"',
            (ROOT / "nixos/production/day1-workload-parity-contract-v1.json").read_text(),
        )

    def test_pre_cutover_contracts_are_machine_readable_and_fail_closed(self):
        trust = json.loads((ROOT / "nixos/production/trust-contract-v1.json").read_text())
        lifecycle = json.loads((ROOT / "nixos/production/nix-lifecycle-contract-v1.json").read_text())
        recovery = json.loads((ROOT / "nixos/production/recovery-contract-v1.json").read_text())
        critical_path = ROOT / "nixos/production/critical-user-data-contract-v1.json"
        critical_home_path = ROOT / "nixos/production/critical-user-home-data-contract-v1.json"
        critical = json.loads(critical_path.read_text())
        critical_home = json.loads(critical_home_path.read_text())
        critical_sha256 = hashlib.sha256(critical_path.read_bytes()).hexdigest()
        critical_home_sha256 = hashlib.sha256(critical_home_path.read_bytes()).hexdigest()
        host = (SOURCE / "hosts/heim-pc/default.nix").read_text()
        trust_module = (SOURCE / "modules/nix-trust.nix").read_text()
        lifecycle_module = (SOURCE / "modules/nix-lifecycle.nix").read_text()
        backup_module = (SOURCE / "modules/backup.nix").read_text()
        validate_workflow = (ROOT / ".github/workflows/heim-pc-validate.yml").read_text()

        self.assertEqual(trust["kind"], "heim_pc.nixos_supply_chain_trust_contract")
        self.assertEqual(trust["nix"]["trusted_users"], ["root"])
        self.assertTrue(trust["nix"]["require_sigs"])
        self.assertFalse(trust["nix"]["accept_flake_config"])
        self.assertFalse(trust["nix"]["trust_tarballs_from_git_forges"])
        self.assertEqual(trust["nix"]["experimental_features"], ["nix-command", "flakes"])
        self.assertEqual(
            trust["inputs"]["nixer"]["required_revision"],
            "6775fa537c3add8a1006d9269429011f685d46da",
        )
        self.assertTrue(trust["inputs"]["nixer"]["owns_runtime_nixpkgs"])
        self.assertIn("nix.settings", trust_module)
        self.assertIn("trusted-users = lib.mkForce", trust_module)
        self.assertIn("experimental-features = lib.mkForce", trust_module)
        self.assertIn("trust-tarballs-from-git-forges = lib.mkForce", trust_module)
        self.assertIn("../../modules/nix-trust.nix", host)
        flake = (SOURCE / "flake.nix").read_text()
        self.assertIn("builtins.readFile ../../flake.lock", flake)
        self.assertIn("target.nix.settings.trust-tarballs-from-git-forges", flake)
        self.assertIn(
            "rootNixpkgsNode.locked.rev == contract.inputs.root_nixpkgs.required_revision",
            flake,
        )
        self.assertIn(
            "rootNixpkgsNode.original.ref == contract.inputs.root_nixpkgs.required_ref",
            flake,
        )
        self.assertIn('microvmNode.inputs.nixpkgs == [ "nixpkgs" ]', flake)
        self.assertIn(
            "nixerNode.inputs.nixpkgs == contract.inputs.nixer.runtime_nixpkgs_lock_node",
            flake,
        )
        self.assertIn(
            "contract.inputs.nixer.runtime_nixpkgs_required_revision",
            flake,
        )
        from scripts.ci import check_pinned_nix_find_contract as verifier_check

        verifier = trust["managed_nix_verifier"]
        self.assertEqual(
            verifier_check.verify_managed_nix_verifier_contract(
                ROOT / "nixos/production/trust-contract-v1.json"
            ),
            {
                "image_id": verifier["image_id"],
                "image_tag": verifier["image_tag"],
                "image_ref": verifier["image_ref"],
            },
        )
        mismatches = {
            "image_id": "sha256:" + ("0" * 64),
            "image_tag": "nixos/nix:0.0.0",
            "image_ref": "nixos/nix@sha256:" + ("0" * 64),
        }
        for field, value in mismatches.items():
            mutated = json.loads(json.dumps(trust))
            mutated["managed_nix_verifier"][field] = value
            with self.subTest(verifier_pin=field), tempfile.TemporaryDirectory() as tmp:
                contract_path = Path(tmp) / "trust-contract.json"
                contract_path.write_text(json.dumps(mutated), encoding="utf-8")
                with self.assertRaisesRegex(RuntimeError, field):
                    verifier_check.verify_managed_nix_verifier_contract(contract_path)
        with mock.patch.object(
            verifier_check.installer,
            "PINNED_NIX_CONTAINERD_IMAGE_REF",
            "docker.io/nixos/nix:0.0.0",
        ):
            with self.assertRaisesRegex(RuntimeError, "containerd Nix image reference"):
                verifier_check.verify_managed_nix_verifier_contract(
                    ROOT / "nixos/production/trust-contract-v1.json"
                )
        self.assertIn("check_pinned_nix_find_contract.py", flake)
        self.assertIn("--trust-contract-only", flake)
        self.assertNotIn("pythonAssignment", flake)

        self.assertEqual(lifecycle["kind"], "heim_pc.nixos_store_lifecycle_contract")
        self.assertFalse(lifecycle["automatic_gc"])
        self.assertFalse(lifecycle["budget"]["automatic_reclaim_authorized"])
        self.assertTrue(lifecycle["admission"]["initial_cutover_requires_contract"])
        self.assertFalse(lifecycle["admission"]["initial_cutover_requires_live_audit"])
        self.assertTrue(lifecycle["admission"]["automatic_gc_requires_fresh_audit"])
        self.assertTrue(lifecycle["admission"]["automatic_gc_requires_separate_reviewed_enablement"])
        self.assertTrue(
            lifecycle["protected_generations"]["last_known_good_must_be_enumerated_gc_root"]
        )
        self.assertIn("nix.gc.automatic = lib.mkForce false;", lifecycle_module)
        self.assertIn("root_target_is_enumerated", lifecycle_module)
        self.assertIn("blocked-unrooted-last-known-good", lifecycle_module)
        self.assertIn("last_known_good_gc_rooted", lifecycle_module)
        self.assertIn("gc_root_readback_ok=false", lifecycle_module)
        self.assertIn('nix-store --query --roots "$boot_default" "$last_known_good"', lifecycle_module)
        self.assertNotIn("nix-store --gc --print-roots 2>/dev/null", lifecycle_module)
        self.assertIn('gc_root_count_scope: "protected-boot-and-last-known-good"', lifecycle_module)
        self.assertIn("blocked-gc-root-enumeration-failed", lifecycle_module)
        self.assertNotIn("--print-roots 2>/dev/null || true", lifecycle_module)
        self.assertIn("target_is_system_profile_generation", lifecycle_module)
        self.assertIn("/nix/var/nix/profiles/system-*-link", lifecycle_module)
        self.assertIn("blocked-last-known-good-not-system-generation", lifecycle_module)
        self.assertIn("last_known_good_is_system_generation", lifecycle_module)
        self.assertIn('"d /persist/heim-pc 0700 root root -"', lifecycle_module)
        self.assertIn('"d /persist/heim-pc/nix-lifecycle 0700 root root -"', lifecycle_module)
        self.assertIn("heim-pc-nix-lifecycle-audit", lifecycle_module)
        self.assertIn("df -B1 --output=used,avail /nix/store", lifecycle_module)
        self.assertNotIn("du -sbl /nix/store", lifecycle_module)
        self.assertIn("blocked-store-budget-unavailable", lifecycle_module)
        self.assertIn('store_bytes_semantics: "filesystem-used-upper-bound-includes-non-store"', lifecycle_module)
        self.assertIn("store_budget_readback_ok", lifecycle_module)
        self.assertNotIn("nix-collect-garbage", lifecycle_module)
        self.assertIn("../../modules/nix-lifecycle.nix", host)

        self.assertEqual(critical["schema_version"], 1)
        self.assertEqual(critical["kind"], "heim_pc.critical_user_data_scope_contract")
        self.assertEqual(critical["scope"], "critical-user-data")
        self.assertEqual(critical["scope_semantics"], "explicit-positive-selection")
        implementation = critical["inventory_implementation"]
        self.assertEqual(
            implementation["root_inventory_script_sha256"],
            hashlib.sha256(
                (ROOT / "scripts/nixos_critical_user_data_inventory.py").read_bytes()
            ).hexdigest(),
        )
        self.assertEqual(
            implementation["aggregate_inventory_script_sha256"],
            hashlib.sha256(
                (ROOT / "scripts/nixos_critical_data_inventory.py").read_bytes()
            ).hexdigest(),
        )
        self.assertEqual(implementation["aggregate_execution_mode"], "external-verified-payload-exec-v1")
        self.assertEqual(
            implementation["authoritative_member_source_stability"],
            "kernel-local-pci-nvme-readonly-mountinfo-v3",
        )
        self.assertEqual([member["id"] for member in critical["members"]], ["home"])
        (home_member,) = critical["members"]
        self.assertEqual(home_member["contract_file"], "critical-user-home-data-contract-v1.json")
        self.assertEqual(home_member["contract_sha256"], critical_home_sha256)
        self.assertEqual(home_member["destination"], {"nixos_storage_domain": "per-entry-policy", "logical_path": "materialization-policy"})
        self.assertEqual(home_member["restore_mode"], "source-scope-with-role-specific-materialization")
        self.assertEqual(critical_home["scope"], "critical-user-data-home")
        self.assertEqual(critical_home["root"], "/home/alex")
        self.assertEqual(critical_home["scope_semantics"], "explicit-path-set")
        self.assertEqual(
            critical_home["inventory"]["algorithm"],
            "canonical-record-stream-sha256-v7",
        )
        self.assertTrue(critical_home["inventory"]["uid_gid_bound"])
        self.assertTrue(
            critical_home["inventory"]["explicit_ancestor_metadata_bound"]
        )
        self.assertTrue(critical_home["inventory"]["xattrs_sha256_bound"])
        selected = {item["path"] for item in critical_home["includes"]}
        for required in {
            "/home/alex/collections/bibliothek",
            "/home/alex/repos/schotter",
            "/home/alex/repos/fotoatelier",
            "/home/alex/.ssh",
            "/home/alex/.config/grabowski/review-evidence-signing-ed25519",
            "/home/alex/.local/state/grabowski/tasks.sqlite3",
            "/home/alex/.local/state/bureau/bureau.sqlite3",
            "/home/alex/.local/state/chronik/data",
            "/home/alex/.local/state/grosser-adler/findings",
        }:
            self.assertIn(required, selected)
        for excluded in {
            "/home/alex/vault-gewebe",
            "/home/alex/CZURScannerDoc",
            "/home/alex/Digitalisierer",
            "/home/alex/.local/share/heim-utilities/paperless",
            "/home/alex/repos/arden-relaunch-demo",
            "/home/alex/repos/wolf-drechsel-local-ai",
            "/var/lib/docker/volumes",
        }:
            self.assertNotIn(excluded, selected)
        by_source = {item["path"]: item for item in critical_home["includes"]}
        recovery_signer = by_source[
            "/home/alex/.config/grabowski/review-evidence-signing-ed25519"
        ]
        self.assertEqual(recovery_signer["class"], "credentials-and-identity")
        self.assertEqual(recovery_signer["capture"], "file")
        self.assertEqual(recovery_signer["restore_mode"], "private-credential-file")
        self.assertEqual(by_source["/home/alex/collections/bibliothek"]["class"], "legacy-library-preservation")
        self.assertEqual(by_source["/home/alex/collections/bibliothek"]["restore_mode"], "cold-preservation-tree")
        for repo_name in ("schotter", "fotoatelier"):
            self.assertEqual(by_source[f"/home/alex/repos/{repo_name}"]["restore_mode"], "cold-preservation-git-capsule")

        materialization = critical_home["materialization_policy"]
        cold_root = "/var/lib/heim-pc-data/import/legacy-2026"
        self.assertEqual(materialization["kind"], "heim_pc.critical_user_data_materialization_policy")
        self.assertTrue(materialization["source_scope_and_nixos_target_layout_are_separate"])
        self.assertTrue(materialization["source_equivalent_disposable_restore_required"])
        self.assertEqual(materialization["cold_import_root"], cold_root)
        self.assertEqual(materialization["schema_version"], 1)
        self.assertFalse(materialization["first_productive_boot_requires_cold_import_completion"])
        self.assertTrue(materialization["roles"]["bootstrap-direct"]["source_path_is_live_target_path"])
        self.assertFalse(materialization["roles"]["authority-reconcile"]["source_path_is_live_target_path"])
        self.assertTrue(materialization["roles"]["authority-reconcile"]["direct_activation_forbidden"])
        self.assertFalse(materialization["roles"]["cold-preservation"]["required_before_first_productive_boot"])
        cold = {item["source_path"]: item for item in materialization["cold_entries"]}
        self.assertEqual(cold["/home/alex/collections/bibliothek"]["target_path"], cold_root + "/bibliothek")
        self.assertFalse(cold["/home/alex/collections/bibliothek"]["old_source_path_becomes_active_path"])
        self.assertTrue(cold["/home/alex/collections/bibliothek"]["future_importer_required"])
        for repo_name in ("schotter", "fotoatelier"):
            capsule = cold[f"/home/alex/repos/{repo_name}"]
            self.assertEqual(capsule["capsule_kind"], "git-bundle-plus-working-tree-overlay")
            self.assertEqual(capsule["bundle_path"], f"{cold_root}/repos/{repo_name}.gitbundle")
            self.assertEqual(capsule["bundle_mode"], "--all")
            self.assertEqual(capsule["working_tree_overlay_policy"], "required-iff-tracked-dirty-or-untracked")
            self.assertFalse(capsule["active_checkout_created_automatically"])

        self.assertIn('"d ${coldImportRoot}/authority 0700 root root -"', backup_module)
        self.assertIn('"d ${coldImportRoot}/repos 0700 root root -"', backup_module)
        self.assertEqual(critical_home["selection_policy"]["default"], "exclude")
        self.assertFalse(critical_home["selection_policy"]["unlisted_paths_are_migration_data"])
        self.assertEqual(critical["migration_policy"]["selection_model"], "explicit-positive-allowlist")
        self.assertFalse(critical["migration_policy"]["unlisted_data_migrated"])
        self.assertTrue(critical["migration_policy"]["system_state_recreated_from_nix"])
        self.assertTrue(critical["migration_policy"]["old_system_disk_preserved_as_independent_fallback"])
        self.assertTrue(critical["migration_policy"]["remote_reproducible_repositories_excluded"])
        self.assertTrue(critical["migration_policy"]["operator_state_restored_via_authority_reconcile"])
        self.assertFalse(critical["migration_policy"]["legacy_docker_volume_tree_migrated"])
        self.assertFalse(critical["migration_policy"]["root_owned_grabowski_runtime_state_migrated"])
        self.assertTrue(critical["migration_policy"]["root_owned_grabowski_runtime_state_reinitialized_from_verified_deploy"])
        self.assertFalse(critical["migration_policy"]["source_paths_define_nixos_target_layout"])
        self.assertEqual(critical["migration_policy"]["cold_preservation_storage_domain"], "@data")
        self.assertEqual(critical["migration_policy"]["cold_preservation_import_root"], cold_root)
        self.assertFalse(critical["migration_policy"]["cold_preservation_required_before_first_productive_boot"])
        self.assertFalse(critical["migration_policy"]["local_only_repository_auto_checkout"])
        self.assertFalse(critical["migration_policy"]["legacy_library_source_path_restored"])
        self.assertTrue(critical["migration_policy"]["operator_state_direct_restore_forbidden"])
        self.assertFalse((ROOT / "nixos/production/critical-docker-volume-data-contract-v1.json").exists())
        self.assertEqual(
            recovery["critical_user_data_scope"],
            {
                "contract_kind": "heim_pc.critical_user_data_scope_contract",
                "scope": "critical-user-data",
                "sha256": critical_sha256,
                "off_host_restore_critical_scope_sha256_bound": True,
                "off_host_restore_source_inventory_sha256_bound": True,
                "off_host_restore_restored_inventory_sha256_bound": True,
                "off_host_restore_inventory_sha256_equality_required": True,
                "aggregate_member_contracts_bound": True,
            },
        )

        self.assertTrue(
            recovery["readiness_bundle"]["critical_user_data_contract_sha256_bound"]
        )
        self.assertEqual(recovery["status"], "external-evidence-required")
        self.assertEqual(
            recovery["admission_scope"],
            {
                "complete_evidence_required_for": "destructive-source-cutover",
                "excluded_installation": {
                    "migration_mode": "isolated-parallel-disk-dual-os",
                    "source_preservation_mode": "retained-protected-source",
                    "destructive_source_cutover": False,
                    "pre_cutover_readiness_required": False,
                },
            },
        )
        self.assertTrue(recovery["admission"]["point_of_no_return_blocked_without_complete_evidence"])
        self.assertTrue(
            recovery["admission"]["destructive_source_cutover_blocked_without_complete_evidence"]
        )
        self.assertNotIn(
            "production_storage_mutation_blocked_without_complete_evidence",
            recovery["admission"],
        )
        self.assertFalse(recovery["same_disk_recovery_partition_is_off_host_backup"])
        self.assertEqual(recovery["evidence_freshness"]["maximum_age_seconds"], 604800)
        self.assertEqual(recovery["evidence_freshness"]["future_skew_seconds"], 5)
        self.assertEqual(
            recovery["evidence_receipt"]["kind"],
            "heim_pc.nixos_recovery_evidence_receipt",
        )
        receipt_contract = recovery["evidence_receipt"]
        self.assertTrue(receipt_contract["evidence_scope_bound"])
        self.assertTrue(receipt_contract["evidence_provenance_path_bound"])
        self.assertTrue(receipt_contract["evidence_provenance_sha256_bound"])
        self.assertTrue(receipt_contract["evidence_provenance_object_bound"])
        self.assertTrue(receipt_contract["evidence_provenance_contract_bound"])
        self.assertTrue(receipt_contract["evidence_provenance_producer_bound"])
        self.assertTrue(receipt_contract["evidence_provenance_schema_bound"])
        self.assertTrue(receipt_contract["evidence_provenance_external_attestation_required"])
        self.assertTrue(receipt_contract["evidence_attestation_path_bound"])
        self.assertTrue(receipt_contract["evidence_attestation_sha256_bound"])
        self.assertTrue(receipt_contract["restore_test_requirement_bound"])
        self.assertEqual(receipt_contract["required_restore_test_status"], "passed")
        self.assertTrue(receipt_contract["required_restore_test_freshness_bound"])
        self.assertTrue(receipt_contract["required_restore_test_provenance_path_bound"])
        self.assertTrue(receipt_contract["required_restore_test_provenance_sha256_bound"])
        self.assertTrue(receipt_contract["required_restore_test_provenance_object_bound"])
        self.assertTrue(receipt_contract["required_restore_test_provenance_contract_bound"])
        self.assertTrue(receipt_contract["required_restore_test_provenance_producer_bound"])
        self.assertTrue(receipt_contract["required_restore_test_provenance_schema_bound"])
        self.assertTrue(receipt_contract["required_restore_test_external_attestation_required"])
        self.assertTrue(receipt_contract["required_restore_test_attestation_path_bound"])
        self.assertTrue(receipt_contract["required_restore_test_attestation_sha256_bound"])
        self.assertFalse(receipt_contract["production_effects_authorized"])
        for item in recovery["required_evidence"]:
            suffix = item["id"].replace("-", "_")
            self.assertEqual(
                item["producer"],
                f"heim_pc.external_recovery_producer.{suffix}.v1",
            )
            self.assertEqual(
                item["evidence_schema"],
                f"heim_pc.recovery.{suffix}.v1",
            )
            if item["requires_restore_test"]:
                self.assertEqual(
                    item["restore_test_schema"],
                    item["evidence_schema"] + ".restore_test",
                )
            else:
                self.assertIsNone(item["restore_test_schema"])
        attestation = recovery["evidence_attestation"]
        self.assertEqual(attestation["status"], "provisioned")
        self.assertEqual(attestation["trust_model"], "github-artifact-attestation")
        self.assertEqual(
            attestation["repository"],
            "heimgewebe/recovery-evidence-authority",
        )
        self.assertEqual(
            attestation["signer_workflow"],
            "heimgewebe/recovery-evidence-authority/.github/workflows/recovery-evidence.yml",
        )
        self.assertEqual(
            attestation["signer_digest"],
            "ec61ef05c6467e02941ada789adb2250c63a8b48",
        )
        self.assertEqual(
            attestation["source_digest"],
            "ec61ef05c6467e02941ada789adb2250c63a8b48",
        )
        self.assertEqual(attestation["source_ref"], "refs/heads/main")
        self.assertEqual(
            attestation["predicate_type"],
            "https://heimgewebe.local/attestations/nixos-recovery-evidence/v1",
        )
        self.assertTrue(attestation["deny_self_hosted_runners"])
        self.assertTrue(attestation["attestation_predicate_source_revision_bound"])
        self.assertTrue(attestation["producer_receipt_digest_bound"])
        self.assertEqual(attestation["provisioning_authority"], "later-cutover-process")
        self.assertFalse(
            (ROOT / ".github/workflows/nixos-recovery-evidence-attest.yml").exists()
        )
        restore_required = [
            item for item in recovery["required_evidence"] if item["requires_restore_test"]
        ]
        self.assertEqual(len(restore_required), 6)
        self.assertEqual(
            [item["id"] for item in recovery["required_evidence"] if not item["requires_restore_test"]],
            ["rpo-rto-record"],
        )
        self.assertEqual(
            recovery["readiness_bundle"]["kind"],
            "heim_pc.nixos_pre_cutover_readiness",
        )
        self.assertTrue(recovery["readiness_bundle"]["evidence_freshness_bound"])
        self.assertTrue(
            recovery["readiness_bundle"][
                "critical_user_data_contract_sha256_bound"
            ]
        )
        self.assertFalse(recovery["readiness_bundle"]["production_effects_authorized"])
        self.assertIn("heim-pc/recovery-contract.json", backup_module)
        self.assertIn("heim-pc/critical-user-data-contract.json", backup_module)
        self.assertIn("heim-pc/critical-user-home-data-contract.json", backup_module)
        self.assertNotIn("criticalDockerVolumesPath", backup_module)
        self.assertIn('builtins.hashFile "sha256" criticalUserDataPath', backup_module)
        self.assertIn('builtins.hashFile "sha256" criticalUserHomePath', backup_module)
        self.assertIn("/var/lib/heim-pc-data/import/legacy-2026", backup_module)
        self.assertIn("contract.critical_user_data_scope.sha256 == criticalUserDataSha256", flake)
        self.assertIn("contract.critical_user_data_scope.aggregate_member_contracts_bound", flake)
        self.assertIn(
            "off_host_restore_inventory_sha256_equality_required",
            backup_module,
        )
        self.assertIn(
            "off_host_restore_inventory_sha256_equality_required",
            flake,
        )
        self.assertIn("heim-pc/critical-user-data-contract.json", flake)
        self.assertIn("heim-pc/critical-user-home-data-contract.json", flake)
        self.assertNotIn("criticalDockerVolumesPath", flake)
        self.assertIn('!builtins.hasAttr "heim-pc/critical-docker-volume-data-contract.json"', flake)
        self.assertGreaterEqual(validate_workflow.count("persist-credentials: false"), 2)

    def test_managed_root_entrypoint_exists(self):
        flake = (SOURCE / "flake.nix").read_text()
        host = (SOURCE / "hosts/heim-pc/default.nix").read_text()
        self.assertIn("nixosConfigurations.heim-pc", flake)
        self.assertIn("system.configurationRevision = sourceRevision", host)
        self.assertIn("NIXOS_PROTOTYPE_DO_NOT_INSTALL", host)
        self.assertIn("boot.loader.efi.canTouchEfiVariables = false", host)

    def test_storage_target_build_is_production_contract_derived_and_separate_from_rehearsal(self):
        flake = (SOURCE / "flake.nix").read_text()
        host = (SOURCE / "hosts/heim-pc/default.nix").read_text()
        layout = (SOURCE / "modules/storage-layout.nix").read_text()
        deployment = (ROOT / "nixos" / "deployment" / "contract-v1.json").read_text()
        production = json.loads((ROOT / "nixos" / "production" / "contract-v1.json").read_text())
        self.assertIn("nixosConfigurations.heim-pc-storage-target", flake)
        self.assertIn("./modules/storage-layout.nix", flake)
        self.assertIn("../../production/contract-v1.json", layout)
        self.assertNotIn("../../rehearsal/contract-v1.json", layout)
        self.assertNotIn("boot.initrd.luks.devices.${mapperName}", layout)
        self.assertNotIn("/dev/disk/by-partlabel/${partition.label}", layout)
        self.assertIn("boot.initrd.luks.forceLuksSupportInInitrd = true;", layout)
        self.assertIn("private-storage-identity.env", layout)
        self.assertIn("/dev/disk/by-partuuid/", layout)
        self.assertIn("patch-loader-entries", layout)
        self.assertIn("heim-pc-private-storage-mounts", layout)
        self.assertIn('--mountpoint "$target"', layout)
        self.assertIn("--mountpoint /boot", layout)
        self.assertIn("        else\n          rc=$?\n        fi\n        (( rc == 1 ))", layout)
        self.assertIn("findmnt --first-only -rn --mountpoint /persist", layout)
        self.assertIn('(( persist_rc == 1 )) || fail "/persist mount state could not be inspected"', layout)
        self.assertNotIn('-T "$target"', layout)
        self.assertNotIn("-T /boot", layout)
        self.assertNotIn("-T /persist", layout)
        self.assertNotIn("persist_target", layout)
        self.assertIsNone(re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", layout))
        self.assertIn("fileSystems = lib.mkForce", layout)
        self.assertIn('services.xserver.xkb.layout = "de";', host)
        self.assertIn("console.useXkbConfig = true;", host)
        self.assertIn('i18n.defaultLocale = "de_DE.UTF-8";', host)
        self.assertIn('time.timeZone = "Europe/Berlin";', host)
        self.assertEqual(production["kind"], "heim_pc.nixos_production_storage_contract")
        self.assertEqual(production["migration_mode"], "isolated-parallel-disk-dual-os")
        self.assertEqual(production["source_preservation"]["mode"], "retained-protected-source")
        self.assertFalse(production["source_preservation"]["destructive_source_cutover"])
        self.assertFalse(production["source_preservation"]["pre_cutover_readiness_required"])
        self.assertTrue(production["source_preservation"]["protected_source_bootability_required"])
        self.assertTrue(production["target_identity"]["capture_required_before_mutation"])
        self.assertFalse(production["target_identity"]["kernel_name_authoritative"])
        self.assertNotIn("exact_by_id", production["target_identity"])
        self.assertEqual(production["target_identity"]["exact_model"], "Seagate ZP4000GP304001")
        self.assertNotIn("exact_serial", production["target_identity"])
        self.assertNotIn("exact_wwn", production["target_identity"])
        self.assertEqual(production["target_identity"]["exact_size_bytes"], 4000787030016)
        self.assertTrue(production["mutation_policy"]["target_by_id_only"])
        self.assertTrue(production["mutation_policy"]["kernel_device_name_forbidden"])
        protected = production["protected_disks"]
        self.assertEqual(len(protected), 1)
        self.assertEqual(protected[0]["role"], "popos-fallback")
        self.assertNotIn("serial", protected[0])
        self.assertNotIn("wwn", protected[0])
        self.assertNotIn("by_id", protected[0])
        self.assertEqual(len(protected[0]["partition_table_fingerprint"]), 4)
        self.assertTrue(all("partuuid" not in item and "uuid" not in item for item in protected[0]["partition_table_fingerprint"]))
        self.assertEqual(production["identity_policy"]["source"], "local-private-contract")
        self.assertTrue(production["identity_policy"]["unique_identifiers_forbidden_in_public_contract"])
        partitions = production["topology"]["partitions"]
        self.assertTrue(all("partuuid" not in item for item in partitions))
        self.assertEqual(len({item["label"] for item in partitions}), 3)
        self.assertEqual(production["topology"]["partition_identity_policy"], "private-identity-contract-assigned-partuuid")
        self.assertTrue(all(item["label"].startswith("HEIMPC_NIXOS_") for item in partitions))
        self.assertTrue(production["boot"]["own_esp_required"])
        self.assertTrue(production["boot"]["shared_esp_forbidden"])
        self.assertIn(
            ".#nixosConfigurations.heim-pc-seagate-grabowski-headless-candidate.config.system.build.toplevel",
            deployment,
        )
        self.assertIn("NIXOS_PROTOTYPE_DO_NOT_INSTALL", host)

    def test_live_media_excludes_boot_and_heavy_model_gates(self):
        live = (SOURCE / "modules/live-media.nix").read_text()
        gates = (SOURCE / "modules/physical-gates.nix").read_text()
        self.assertIn("bootReadiness = false", live)
        self.assertIn("modelRuntime = false", live)
        self.assertIn('"networkmanager"', live)
        self.assertIn('fail "persistent-disk-mount-inventory"', live)
        self.assertIn("findmnt --json --list -o TARGET,SOURCE,FSTYPE,OPTIONS,MAJ:MIN", live)
        self.assertIn("lsblk --json --list --paths", live)
        self.assertIn("${./live-block-inventory.jq}", live)
        self.assertNotIn("done < <(lsblk", live)
        self.assertIn('fail "raw-block-device-inventory"; exit 1;', live)
        self.assertIn("lib.optional cfg.bootReadiness gateDReport", gates)
        self.assertIn("lib.optional cfg.modelRuntime llamaCuda", gates)
        self.assertIn("services.ollama = lib.mkIf cfg.modelRuntime", gates)
        self.assertNotIn("mesa-demos", live)

    def test_offline_inventory_live_variant_is_dedicated_and_headless(self):
        flake = (SOURCE / "flake.nix").read_text()
        live = (SOURCE / "modules/live-media.nix").read_text()
        self.assertIn("nixosConfigurations.heim-pc-live-inventory", flake)
        self.assertIn("physical-gate-live-inventory-iso", flake)
        self.assertIn("inventoryMode = true;", flake)
        self.assertIn("heimPcSourceRevision = sourceRevision;", flake)
        inventory_config = flake.split(
            "nixosConfigurations.heim-pc-live-inventory =",
            1,
        )[1].split("nixosConfigurations.heim-pc-vm =", 1)[0]
        self.assertNotIn("./modules/audio.nix", inventory_config)
        self.assertIn("networkmanager.enable = !inventoryMode;", live)
        self.assertIn("useDHCP = lib.mkIf inventoryMode false;", live)
        self.assertIn("security.polkit.enable = !inventoryMode;", live)
        self.assertIn("desktop.enable = !inventoryMode;", live)
        self.assertIn("enable = !inventoryMode;", live)
        self.assertIn("PrivateNetwork = true;", live)
        self.assertIn("PrivateMounts = true;", live)
        self.assertIn('Restart = "no";', live)
        self.assertIn('User = "root";', live)
        self.assertIn('ConditionPathExists = "/dev/disk/by-label/HEIMPC_EVIDENCE";', live)
        self.assertIn('wants = [ "systemd-udev-settle.service" ];', live)
        self.assertIn('"heim-pc-offline-inventory"', live)
        self.assertIn('"heim-pc-recovery-evidence"', live)
        self.assertIn('users.users.root.hashedPassword = "!";', live)
        self.assertIn("security.sudo.enable = lib.mkForce false;", live)
        self.assertIn("openssh.enable = lib.mkForce false;", live)
        self.assertIn("udisks2.enable = lib.mkForce false;", live)
        self.assertNotIn("polkit.addRule", live)
        self.assertNotIn("CAP_SYS_BOOT", live)
        self.assertNotIn("CAP_SYS_RAWIO", live)

    def test_offline_inventory_live_payload_and_service_are_fail_closed(self):
        live = (SOURCE / "modules/live-media.nix").read_text()
        runner = (ROOT / "scripts/nixos_critical_user_data_offline_inventory.py").read_text()
        for path in (
            "nixos_production_identity.py",
            "nixos_critical_user_data_inventory.py",
            "nixos_critical_data_inventory.py",
            "critical-user-data-contract-v1.json",
            "critical-user-home-data-contract-v1.json",
        ):
            self.assertIn(path, live)
        self.assertIn("--expected-source-revision", live)
        self.assertIn("--apply", live)
        self.assertIn("RuntimeDirectoryPreserve", live)
        self.assertIn("private-storage-identity.json", runner)
        self.assertIn("authority.json", runner)
        self.assertIn('"automatic_retry_authorized": False', runner)
        self.assertIn('"production_effects_authorized": False', runner)
        self.assertIn("blockdev", runner)
        self.assertIn("--setro", runner)
        self.assertNotIn("--setrw", runner)
        self.assertIn("ro,noload,nodev,nosuid,noexec", runner)
        for forbidden in (
            "nixos-install",
            "switch-to-configuration",
            "mkfs",
            "wipefs",
            "sgdisk",
            "parted ",
            "efibootmgr",
        ):
            self.assertNotIn(forbidden, live)
            self.assertNotIn(forbidden, runner)

    def test_declarative_nixos_system_source_remains_non_destructive(self):
        content = "\n".join(
            path.read_text() for path in SOURCE.rglob("*")
            if path.is_file() and path.suffix in {".nix", ".sh", ".py"}
        )
        for marker in ("/dev/nvme0", "parted ", "mkfs.", "nixos-install", "efibootmgr"):
            self.assertNotIn(marker, content)

    def test_gate_d_strips_btrfs_filesystem_root_before_cryptsetup_lookup(self):
        gate = (SOURCE / "modules/physical-gates.nix").read_text()
        self.assertIn(
            'root_source="$(findmnt --nofsroot -rn -o SOURCE / 2>/dev/null || true)"',
            gate,
        )
        self.assertIn('mapper="\'\'${root_source#/dev/mapper/}"', gate)
        self.assertIn('cryptsetup status "$mapper"', gate)
        self.assertNotIn('cryptsetup status "$root_source"', gate)
        with tempfile.NamedTemporaryFile(mode="w") as mountinfo:
            mountinfo.write(
                "29 1 253:0 /@root / rw,relatime - btrfs "
                "/dev/mapper/audit-crypt rw,subvolid=256,subvol=/@root\n"
            )
            mountinfo.flush()
            command = [
                "findmnt", "--kernel", "--tab-file", mountinfo.name,
                "--mountpoint", "/", "-rn", "-o", "SOURCE",
            ]
            filesystem_source = subprocess.check_output(command, text=True).strip()
            device_source = subprocess.check_output(command + ["--nofsroot"], text=True).strip()
        self.assertEqual(filesystem_source, "/dev/mapper/audit-crypt[/@root]")
        self.assertEqual(device_source, "/dev/mapper/audit-crypt")
        self.assertEqual(device_source.removeprefix("/dev/mapper/"), "audit-crypt")

    def test_gate_a_uses_pinned_nvidia_binary_and_exact_pinned_cdi_contract(self):
        gate = (SOURCE / "modules/physical-gates.nix").read_text()
        self.assertIn("lib.getExe' config.hardware.nvidia.package \"nvidia-smi\"", gate)
        self.assertIn("/run/cdi/nvidia-container-toolkit.json", gate)
        self.assertNotIn("/etc/cdi/nvidia-container-toolkit.json", gate)
        self.assertIn('any(.devices[]?; .name == "all")', gate)
        self.assertNotIn('.devices[]?.name == "all"', gate)
        self.assertNotIn('gpu_info="$(nvidia-smi ', gate)
        self.assertIn("c5c4a43b0e8056328ec4529f735cabdb8f1942bb", gate)
        self.assertIn("for _attempt in $(seq 1 90)", gate)
        self.assertIn("systemctl is-failed --quiet nvidia-container-toolkit-cdi-generator.service", gate)
        self.assertNotIn("mesa-demos", gate)

    def test_physical_host_protection_is_bounded_and_authority_gated(self):
        host = (SOURCE / "hosts/heim-pc/default.nix").read_text()
        module = (SOURCE / "modules/host-protection.nix").read_text()
        flake = (SOURCE / "flake.nix").read_text()

        self.assertIn("../../modules/host-protection.nix", host)
        self.assertIn(
            "heimPc.hostProtection.enable = heimPcProfile.physical or false;",
            host,
        )
        for marker in (
            'memoryPercent = 25;',
            'priority = 1000;',
            'enableRootSlice = false;',
            'enableSystemSlice = false;',
            'enableUserSlices = false;',
            'default = false;',
            '" --observe-only"',
            'users.users.alex.linger = false;',
            'Group = config.users.users.alex.group;',
            "memoryGuardUsesNixSystemctl",
            "heim-pc-memory-pressure-snapshot",
            "heim-pc-pytest-temp-gc",
            "heim-pc-storage-pressure-watch",
            "heim-pc-home-hygiene",
            "heim-pc-coredump-retention",
            "legacyUserUnitGuardGenerator = pkgs.writeShellScript",
            "systemd.user.generators.heim-pc-host-protection-legacy-unit-guard",
        ):
            self.assertIn(marker, module)
        self.assertNotIn('environment.etc."systemd/user/heim-pc-', module)
        for forbidden in (
            'ManagedOOMSwap = "kill";',
            'ManagedOOMMemoryPressure = "kill";',
            "heim-pc-mce-edac-monitor",
            "heim-pc-tmpfiles-boot-monitor",
        ):
            self.assertNotIn(forbidden, module)
        self.assertIn(
            "Grabowski memory guard requires its exact target system service",
            module,
        )
        self.assertIn(
            "storage-pressure maintenance requests require every declared user maintenance service",
            module,
        )
        self.assertIn("target.zramSwap.memoryPercent == 25", flake)
        self.assertIn("target.users.users.alex.linger == false", flake)
        self.assertIn(
            "target.systemd.services.heim-pc-pytest-temp-gc.serviceConfig.Group",
            flake,
        )
        self.assertIn("!target.heimPc.hostProtection.grabowskiGuard.enable", flake)
        self.assertIn(
            "host-protection = import ./tests/host-protection.nix",
            flake,
        )
        self.assertIn(
            'hasInfix "--observe-only"',
            flake,
        )

    def test_integration_test_is_scoped_to_grabowski_and_bureau(self):
        integration = (SOURCE / "tests/integration.nix").read_text()
        self.assertIn("../modules/grabowski.nix", integration)
        self.assertIn("../modules/bureau.nix", integration)
        for unrelated in (
            "../modules/audio.nix",
            "../modules/development.nix",
            "../modules/containers.nix",
            "../modules/networking.nix",
            "../modules/backup.nix",
            "../modules/observability.nix",
        ):
            self.assertNotIn(unrelated, integration)
        self.assertIn("virtualisation.memorySize = 1024", integration)
        self.assertIn("virtualisation.cores = 1", integration)

    def test_readme_separates_current_snapshot_from_historical_runtime_evidence(self):
        readme = (SOURCE / "README.md").read_text()
        self.assertIn("## Current snapshot evidence status", readme)
        self.assertIn("not re-established Nix/QEMU/KVM execution evidence", readme)
        self.assertIn("## Historical evidence from earlier revisions", readme)
        self.assertIn("../../tests/test_nixos_system_source.py", readme)
        self.assertNotIn("../../tests/test_nixos_heim_pc_prototype.py", readme)

    def test_grabowski_operator_readback_is_nonsecret_and_user_readable(self):
        module = (SOURCE / "modules/grabowski.nix").read_text()
        integration = (SOURCE / "tests/integration.nix").read_text()
        self.assertIn('RuntimeDirectoryMode = "0755"', module)
        self.assertIn('chmod 0644 "$RUNTIME_DIRECTORY/readback.json"', module)
        self.assertIn("jq -cn", module)
        self.assertIn("su -s /bin/sh -c 'grabowski-demo-operator status' alex", integration)

    def _firstboot_program(self):
        helper = (SOURCE / "hosts/heim-pc/firstboot-credentials.py").read_text()
        self.assertEqual(helper.count("SOURCE_REVISION = @SOURCE_REVISION_JSON@"), 1)
        return helper.replace(
            "SOURCE_REVISION = @SOURCE_REVISION_JSON@",
            f"SOURCE_REVISION = {TEST_SOURCE_REVISION!r}",
        )

    @staticmethod
    def _write_shadow(root, password_hash):
        shadow = root / "shadow"
        shadow.write_text(f"alex:{password_hash}:1:0:99999:7:::\n")
        shadow.chmod(0o600)
        return shadow

    def _firstboot_fixture(self, root, initial_hash="!"):
        persist = root / "persist"
        persist.mkdir(mode=0o755)
        shadow = self._write_shadow(root, initial_hash)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        chpasswd_log = root / "chpasswd.log"

        chpasswd = bin_dir / "chpasswd"
        chpasswd.write_text(textwrap.dedent("""\
            #!/usr/bin/python3
            import os
            import sys
            import time

            if sys.argv[1:] != ["-e"]:
                raise SystemExit(64)
            line = sys.stdin.buffer.readline().decode("ascii").rstrip("\\n")
            if sys.stdin.buffer.read():
                raise SystemExit(65)
            try:
                user, password_hash = line.split(":", 1)
            except ValueError:
                raise SystemExit(66)
            if user != "alex" or not password_hash.startswith("$"):
                raise SystemExit(67)
            with open(os.environ["HEIM_PC_TEST_CHPASSWD_LOG"], "a", encoding="utf-8") as handle:
                handle.write("called\\n")
                handle.flush()
                os.fsync(handle.fileno())
            mode = os.environ.get("HEIM_PC_TEST_CHPASSWD_MODE", "success")
            if mode == "nonzero":
                raise SystemExit(73)
            if mode == "timeout":
                time.sleep(float(os.environ.get("HEIM_PC_TEST_CHPASSWD_SLEEP", "1")))

            path = os.environ["HEIM_PC_TEST_SHADOW"]
            rows = []
            found = 0
            with open(path, encoding="utf-8") as handle:
                for row in handle:
                    fields = row.rstrip("\\n").split(":")
                    if fields[0] == "alex":
                        fields[1] = password_hash
                        found += 1
                    rows.append(":".join(fields))
            if found != 1:
                raise SystemExit(68)
            payload = "\\n".join(rows) + "\\n"
            if mode == "replace-shadow":
                replacement = path + ".replacement"
                with open(replacement, "x", encoding="utf-8") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(replacement, 0o600)
                os.replace(replacement, path)
            else:
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
            mutate_path = os.environ.get("HEIM_PC_TEST_MUTATE_STAGING_PATH")
            if mutate_path:
                with open(mutate_path, "r+b") as handle:
                    payload = handle.read()
                    if not payload:
                        raise SystemExit(69)
                    changed = bytes([payload[0] ^ 1]) + payload[1:]
                    handle.seek(0)
                    handle.write(changed)
                    handle.truncate()
                    handle.flush()
                    os.fsync(handle.fileno())
            marker_path = os.environ.get("HEIM_PC_TEST_AFTER_CHPASSWD_MARKER_PATH")
            if marker_path:
                with open(marker_path, "x", encoding="utf-8") as handle:
                    handle.write("foreign-marker\\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(marker_path, 0o600)
        """))
        chpasswd.chmod(0o700)
        return bin_dir, shadow, chpasswd_log

    def _stage_firstboot_secret(
        self, root, content, mode=0o600, authority_revision=TEST_SOURCE_REVISION
    ):
        persist = root / "persist"
        secrets = persist / "secrets"
        namespace = secrets / "heim-pc"
        secret_dir = namespace / "first-boot"
        for directory in (secrets, namespace, secret_dir):
            directory.mkdir(exist_ok=True)
            directory.chmod(0o700)
        authority = secret_dir / "alex-password-bootstrap-authority"
        authority.write_text(
            "schema_version=1\n"
            "user=alex\n"
            "action=initialize-password\n"
            f"source_revision={authority_revision}\n"
            f"password_hash_sha256={hashlib.sha256(content.encode()).hexdigest()}\n"
        )
        authority.chmod(0o600)
        secret = secret_dir / "alex-password-hash"
        secret.write_text(content)
        secret.chmod(mode)
        return secret

    @staticmethod
    def _firstboot_authority_path(root):
        return root / "persist/secrets/heim-pc/first-boot/alex-password-bootstrap-authority"

    @staticmethod
    def _firstboot_marker_path(root):
        return root / "persist/heim-pc/bootstrap/alex-password-initialized"

    @staticmethod
    def _firstboot_pending_path(root):
        return root / "persist/heim-pc/bootstrap/.alex-password-initialized.pending"

    def _run_firstboot_program(
        self,
        root,
        bin_dir,
        shadow,
        chpasswd_log,
        extra_env=None,
        inject_secret_unlink_failure=False,
        chpasswd_timeout_seconds=None,
        inject_shadow_path_replacement=False,
        inject_marker_shadow_path_replacement=False,
        outer_timeout_seconds=None,
    ):
        program = self._firstboot_program()
        program = program.replace(
            'PERSIST_PATH = "/persist"', f'PERSIST_PATH = {str(root / "persist")!r}'
        ).replace(
            'SHADOW_PATH = "/etc/shadow"', f'SHADOW_PATH = {str(shadow)!r}'
        ).replace(
            "EXPECTED_UID = 0", f"EXPECTED_UID = {os.getuid()}"
        ).replace(
            "EXPECTED_GID = 0", f"EXPECTED_GID = {os.getgid()}"
        )
        program = program.replace(
            'SHADOW_GID = grp.getgrnam("shadow").gr_gid',
            f"SHADOW_GID = {os.getgid()}",
        )
        if inject_secret_unlink_failure:
            original = 'os.unlink(SECRET_NAME, dir_fd=secret_dir_fd)'
            injected = 'raise OSError("injected bootstrap staging consumption failure")'
            self.assertIn(original, program)
            program = program.replace(original, injected, 1)
        if chpasswd_timeout_seconds is not None:
            self.assertIn("timeout=10", program)
            program = program.replace(
                "timeout=10", f"timeout={chpasswd_timeout_seconds!r}", 1
            )
        if inject_shadow_path_replacement:
            original = "        fsync_verified_shadow(fd, identity)"
            injected = (
                "        replacement_path = SHADOW_PATH + \".injected-replacement\"\n"
                "        with open(SHADOW_PATH, \"rb\") as source_handle:\n"
                "            payload = source_handle.read()\n"
                "        with open(replacement_path, \"xb\") as replacement_handle:\n"
                "            replacement_handle.write(payload)\n"
                "            replacement_handle.flush()\n"
                "            os.fsync(replacement_handle.fileno())\n"
                "        os.chmod(replacement_path, 0o600)\n"
                "        os.replace(replacement_path, SHADOW_PATH)\n"
                "        fsync_verified_shadow(fd, identity)"
            )
            self.assertIn(original, program)
            program = program.replace(original, injected, 1)
        if inject_marker_shadow_path_replacement:
            original = "        if not is_initialized_default_yescrypt(observed_hash):"
            injected = (
                "        replacement_path = SHADOW_PATH + \".injected-marker-replacement\"\n"
                "        with open(SHADOW_PATH, \"rb\") as source_handle:\n"
                "            payload = source_handle.read()\n"
                "        with open(replacement_path, \"xb\") as replacement_handle:\n"
                "            replacement_handle.write(payload)\n"
                "            replacement_handle.flush()\n"
                "            os.fsync(replacement_handle.fileno())\n"
                "        os.chmod(replacement_path, 0o600)\n"
                "        os.replace(replacement_path, SHADOW_PATH)\n"
                "        if not is_initialized_default_yescrypt(observed_hash):"
            )
            self.assertIn(original, program)
            program = program.replace(original, injected, 1)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env['PATH']}"
        env["HEIM_PC_TEST_SHADOW"] = str(shadow)
        env["HEIM_PC_TEST_CHPASSWD_LOG"] = str(chpasswd_log)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["/usr/bin/python3", "-c", program],
            text=True,
            capture_output=True,
            env=env,
            check=False,
            timeout=outer_timeout_seconds,
        )

    @staticmethod
    def _synthetic_password_hash():
        # Canonical-shape yescrypt fixture only; it is not a reusable credential.
        return "$y$j9T$" + ("s" * 21) + "0$" + ("x" * 42) + "A\n"

    @staticmethod
    def _shadow_hash(path):
        fields = path.read_text().splitlines()[0].split(":")
        return fields[1]

    @staticmethod
    def _chpasswd_call_count(path):
        return len(path.read_text().splitlines()) if path.exists() else 0

    def test_firstboot_credential_source_contract_is_fail_closed_and_out_of_store(self):
        host = (SOURCE / "hosts/heim-pc/default.nix").read_text()
        helper = (SOURCE / "hosts/heim-pc/firstboot-credentials.py").read_text()
        readme = (SOURCE / "README.md").read_text()
        self.assertIn("firstBootCredentialBootstrap =", host)
        self.assertIn("builtins.readFile ./firstboot-credentials.py", host)
        self.assertIn("builtins.replaceStrings", host)
        self.assertIn("(heimPcProfile.physical or false)", host)
        self.assertIn("(heimPcProfile.desktop or false)", host)
        self.assertIn('persistConfigured = builtins.hasAttr "/persist" config.fileSystems;', host)
        self.assertIn("physicalPrototypeWithoutPersist", host)
        self.assertIn("NIXOS_PROTOTYPE_DO_NOT_INSTALL", host)
        self.assertIn("!firstBootCredentialBootstrap || sourceRevisionIsClean", host)
        self.assertIn("physical headless heim-pc profiles require an explicit credential design", host)
        self.assertIn("users.mutableUsers = true;", host)
        self.assertIn("uid = 1000;", host)
        self.assertIn("heim-pc-firstboot-credentials", host)
        self.assertIn("ExecStart =", host)
        self.assertNotIn("script = ''", host)
        self.assertIn("services.getty.autologinUser = lib.mkIf (", host)
        self.assertIn("!(heimPcProfile.physical or false)", host)
        self.assertIn('requiredBy = [ "systemd-user-sessions.service" "display-manager.service" ];', host)
        self.assertIn('before = [ "systemd-user-sessions.service" "display-manager.service" ];', host)
        self.assertIn('User = "root";', host)
        self.assertIn('Group = "root";', host)
        self.assertIn('TimeoutStartSec = "30s";', host)
        self.assertIn("alexPasswordOptionsAreUnset", host)
        for option in (
            "alex.password",
            "alex.hashedPassword",
            "alex.hashedPasswordFile",
            "alex.initialPassword",
            "alex.initialHashedPassword",
        ):
            self.assertIn(option, host)
        self.assertIn(
            "!firstBootCredentialBootstrap || alexPasswordOptionsAreUnset", host
        )
        self.assertIn("credentialConflict = nixpkgs.lib.nixosSystem", flake := (SOURCE / "flake.nix").read_text())
        self.assertIn("credentialConflictEval = builtins.tryEval", flake)
        self.assertIn("missingPersistConflict = nixpkgs.lib.nixosSystem", flake)
        self.assertIn("missingPersistConflictEval = builtins.tryEval", flake)
        self.assertIn("REAL-WITHOUT-PERSIST", flake)
        self.assertIn("assert targetCredentialsUnset;", flake)
        self.assertIn("assert !credentialConflictEval.success;", flake)
        self.assertIn("assert !missingPersistConflictEval.success;", flake)
        self.assertIn('builtins.hasAttr "heim-pc-firstboot-credentials" target.systemd.services', flake)

        self.assertIn("SOURCE_REVISION = @SOURCE_REVISION_JSON@", helper)
        self.assertIn("YESCRYPT_RE", helper)
        self.assertIn(r'^\$y\$j9T\$', helper)
        self.assertIn('CRYPT64_ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"', helper)
        self.assertIn("YESCRYPT_SALT_LAST = frozenset(CRYPT64_ALPHABET[:4])", helper)
        self.assertIn("YESCRYPT_CHECKSUM_LAST = frozenset(CRYPT64_ALPHABET[:16])", helper)
        self.assertIn("is_canonical_default_yescrypt", helper)
        self.assertIn("salt[-1] in YESCRYPT_SALT_LAST", helper)
        self.assertIn("checksum[-1] in YESCRYPT_CHECKSUM_LAST", helper)
        self.assertIn("SOURCE_REVISION_RE", helper)
        self.assertIn("AUTHORITY_NAME", helper)
        self.assertNotIn("AUTHORITY_BYTES", helper)
        self.assertIn("expected_authority_bytes", helper)
        self.assertIn("password_hash_sha256=", helper)
        self.assertIn("assert_shadow_path_identity", helper)
        self.assertIn("validate_shadow_metadata", helper)
        self.assertIn("require_marker_shadow_initialized", helper)
        self.assertIn("is_initialized_default_yescrypt", helper)
        self.assertIn("os.O_NONBLOCK", helper)
        self.assertIn("follow_symlinks=False", helper)
        self.assertIn('PENDING_NAME = ".alex-password-initialized.pending"', helper)
        self.assertIn("tmp_name = PENDING_NAME", helper)
        self.assertIn("password_mutation_started = True", helper)
        self.assertIn("bootstrap pending intent exists; recovery required", helper)
        self.assertIn("fcntl.flock", helper)
        self.assertIn("NOFOLLOW = os.O_NOFOLLOW", helper)
        self.assertIn("dir_fd=", helper)
        self.assertIn("assert_entry_unchanged", helper)
        self.assertIn("os.fsync", helper)
        self.assertIn("timeout=10", helper)
        self.assertIn("write_all(marker_fd, MARKER_BYTES)", helper)
        self.assertIn('current_hash not in {"!", "!!", "*"}', helper)
        self.assertIn("require_shadow_hash(password_hash)", helper)
        self.assertIn("os.link(", helper)
        self.assertNotIn("os.replace(", helper)
        self.assertIn('if marker != MARKER_BYTES:', helper)
        self.assertNotIn("passwd -S", helper)
        self.assertNotRegex(
            host,
            r"\b(?:initialHashedPassword|initialPassword|hashedPassword|password)\s*=",
        )
        self.assertIn("exact default-cost yescrypt", readme)
        self.assertIn("systemd-user-sessions.service", readme)
        self.assertIn("descriptor-relative", readme)
        self.assertIn("separately authorized disposable installation", readme)
        self.assertIn("The repository task stages neither file", readme)

    def test_firstboot_credential_program_rejects_missing_malformed_unsafe_and_symlink_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)

            missing = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("bootstrap secrets directory is missing or unsafe", missing.stderr)
            self.assertEqual(self._shadow_hash(shadow), "!")
            self.assertEqual(self._chpasswd_call_count(log), 0)

            self._stage_firstboot_secret(root, "not-a-password-hash\n")
            invalid = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(invalid.returncode, 0)
            self.assertIn("not canonical default-cost yescrypt", invalid.stderr)
            self.assertEqual(self._shadow_hash(shadow), "!")
            self.assertEqual(self._chpasswd_call_count(log), 0)

            self._stage_firstboot_secret(root, "$6$short$still-not-valid\n")
            crypt_like = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(crypt_like.returncode, 0)
            self.assertIn("not canonical default-cost yescrypt", crypt_like.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 0)

            secret = self._stage_firstboot_secret(
                root, self._synthetic_password_hash(), mode=0o644
            )
            unsafe = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(unsafe.returncode, 0)
            self.assertIn("bootstrap secret mode mismatch", unsafe.stderr)
            self.assertTrue(secret.exists())
            self.assertEqual(self._chpasswd_call_count(log), 0)

            target = root / "secret-target"
            target.write_text(self._synthetic_password_hash())
            target.chmod(0o600)
            secret.unlink()
            secret.symlink_to(target)
            symlinked = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(symlinked.returncode, 0)
            self.assertIn("bootstrap secret is missing or unsafe", symlinked.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 0)

    def test_firstboot_credential_program_requires_exact_source_bound_authority_and_cost(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            self._stage_firstboot_secret(root, self._synthetic_password_hash())
            authority = self._firstboot_authority_path(root)
            authority.unlink()

            missing_authority = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(missing_authority.returncode, 0)
            self.assertIn("bootstrap authority is missing or unsafe", missing_authority.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 0)

            self._stage_firstboot_secret(
                root, self._synthetic_password_hash(), authority_revision="b" * 40
            )
            wrong_revision = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(wrong_revision.returncode, 0)
            self.assertIn("not bound to this exact source and hash", wrong_revision.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 0)

            bad_cost = "$y$z9T$" + ("s" * 21) + "0$" + ("x" * 42) + "A\n"
            self._stage_firstboot_secret(root, bad_cost)
            wrong_cost = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(wrong_cost.returncode, 0)
            self.assertIn("not canonical default-cost yescrypt", wrong_cost.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 0)

    def test_firstboot_credential_program_rejects_noncanonical_crypt64_padding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)

            bad_salt_padding = (
                "$y$j9T$" + ("s" * 22) + "$" + ("x" * 42) + "A\n"
            )
            self._stage_firstboot_secret(root, bad_salt_padding)
            salt_result = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(salt_result.returncode, 0)
            self.assertIn("not canonical default-cost yescrypt", salt_result.stderr)
            self.assertEqual(self._shadow_hash(shadow), "!")
            self.assertEqual(self._chpasswd_call_count(log), 0)

            bad_checksum_padding = (
                "$y$j9T$" + ("s" * 21) + "0$" + ("x" * 43) + "\n"
            )
            self._stage_firstboot_secret(root, bad_checksum_padding)
            checksum_result = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(checksum_result.returncode, 0)
            self.assertIn("not canonical default-cost yescrypt", checksum_result.stderr)
            self.assertEqual(self._shadow_hash(shadow), "!")
            self.assertEqual(self._chpasswd_call_count(log), 0)

    def test_firstboot_stale_pending_intent_blocks_replay_from_bare_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            secret = self._stage_firstboot_secret(root, self._synthetic_password_hash())
            marker_namespace = root / "persist/heim-pc"
            marker_namespace.mkdir(parents=True, exist_ok=True)
            marker_namespace.chmod(0o700)
            marker_dir = marker_namespace / "bootstrap"
            marker_dir.mkdir(mode=0o700)
            pending = self._firstboot_pending_path(root)
            pending.write_bytes(b"schema_version=1\nuser=alex\nstate=initialized\n")
            pending.chmod(0o600)

            result = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bootstrap pending intent exists; recovery required", result.stderr)
            self.assertEqual(self._shadow_hash(shadow), "!")
            self.assertEqual(self._chpasswd_call_count(log), 0)
            self.assertTrue(pending.exists())
            self.assertTrue(secret.exists())
            self.assertTrue(self._firstboot_authority_path(root).exists())

    def test_firstboot_bare_lock_variants_are_supported(self):
        for virgin in ("!!", "*"):
            with self.subTest(virgin=virgin):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    bin_dir, shadow, log = self._firstboot_fixture(root, initial_hash=virgin)
                    self._stage_firstboot_secret(root, self._synthetic_password_hash())
                    result = self._run_firstboot_program(root, bin_dir, shadow, log)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(self._chpasswd_call_count(log), 1)

    def test_firstboot_chpasswd_failure_or_timeout_is_sticky_non_replay(self):
        for mode, expected_error, timeout in (
            ("nonzero", "setting alex password failed", None),
            ("timeout", "setting alex password timed out", 0.5),
        ):
            with self.subTest(mode=mode):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    bin_dir, shadow, log = self._firstboot_fixture(root)
                    secret = self._stage_firstboot_secret(root, self._synthetic_password_hash())
                    result = self._run_firstboot_program(
                        root,
                        bin_dir,
                        shadow,
                        log,
                        extra_env={"HEIM_PC_TEST_CHPASSWD_MODE": mode},
                        chpasswd_timeout_seconds=timeout,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(expected_error, result.stderr)
                    self.assertEqual(self._shadow_hash(shadow), "!")
                    self.assertEqual(self._chpasswd_call_count(log), 1)
                    self.assertTrue(secret.exists())
                    self.assertTrue(self._firstboot_authority_path(root).exists())
                    self.assertTrue(self._firstboot_pending_path(root).exists())

                    replay = self._run_firstboot_program(root, bin_dir, shadow, log)
                    self.assertNotEqual(replay.returncode, 0)
                    self.assertIn("bootstrap pending intent exists; recovery required", replay.stderr)
                    self.assertEqual(self._chpasswd_call_count(log), 1)

    def test_firstboot_rejects_unsafe_persist_and_marker_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            self._stage_firstboot_secret(root, self._synthetic_password_hash())
            (root / "persist").chmod(0o775)
            result = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("persist mount is group/other writable", result.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            self._stage_firstboot_secret(root, self._synthetic_password_hash())
            namespace = root / "persist/heim-pc"
            namespace.mkdir(mode=0o700)
            marker_dir = namespace / "bootstrap"
            marker_dir.mkdir(mode=0o755)
            marker_dir.chmod(0o755)
            result = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bootstrap marker directory mode mismatch", result.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 0)

    def test_firstboot_nonregular_entries_fail_promptly(self):
        for entry in ("secret", "authority"):
            with self.subTest(entry=entry):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    bin_dir, shadow, log = self._firstboot_fixture(root)
                    secret = self._stage_firstboot_secret(
                        root, self._synthetic_password_hash()
                    )
                    target = (
                        secret
                        if entry == "secret"
                        else self._firstboot_authority_path(root)
                    )
                    target.unlink()
                    os.mkfifo(target, 0o600)
                    result = self._run_firstboot_program(
                        root,
                        bin_dir,
                        shadow,
                        log,
                        outer_timeout_seconds=1,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("is not one regular file", result.stderr)
                    self.assertEqual(self._chpasswd_call_count(log), 0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            self._stage_firstboot_secret(root, self._synthetic_password_hash())
            first = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertEqual(first.returncode, 0, first.stderr)
            marker = self._firstboot_marker_path(root)
            marker.unlink()
            os.mkfifo(marker, 0o600)
            result = self._run_firstboot_program(
                root,
                bin_dir,
                shadow,
                log,
                outer_timeout_seconds=1,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bootstrap marker is not one regular file", result.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 1)

    def test_firstboot_accepts_nixos_standard_shadow_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            shadow.chmod(0o640)
            self._stage_firstboot_secret(root, self._synthetic_password_hash())
            result = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 1)
            self.assertTrue(self._firstboot_marker_path(root).exists())

    def test_firstboot_rejects_unsafe_shadow_metadata_before_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            shadow.chmod(0o666)
            self._stage_firstboot_secret(root, self._synthetic_password_hash())
            result = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("shadow database permissions are unsafe", result.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            os.link(shadow, root / "shadow-hardlink")
            self._stage_firstboot_secret(root, self._synthetic_password_hash())
            result = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("shadow database identity is unsafe", result.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 0)
    def test_firstboot_marker_rejects_root_rollback_without_replay(self):
        for rolled_back_hash in (
            "",
            "!",
            "!!",
            "*",
            "$garbage",
            "!$garbage",
            "$6$$hash",
            "$6$salt$",
            "$6$salt$" + ("x" * 86),
            "$y$j9T$" + ("s" * 21) + "0$short",
        ):
            with self.subTest(rolled_back_hash=rolled_back_hash):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    bin_dir, shadow, log = self._firstboot_fixture(root)
                    self._stage_firstboot_secret(
                        root, self._synthetic_password_hash()
                    )
                    first = self._run_firstboot_program(root, bin_dir, shadow, log)
                    self.assertEqual(first.returncode, 0, first.stderr)
                    self._write_shadow(root, rolled_back_hash)
                    second = self._run_firstboot_program(root, bin_dir, shadow, log)
                    self.assertNotEqual(second.returncode, 0)
                    self.assertIn(
                        "bootstrap marker exists but alex shadow state is "
                        "uninitialized; recovery required",
                        second.stderr,
                    )
                    self.assertEqual(self._chpasswd_call_count(log), 1)
                    self.assertTrue(self._firstboot_marker_path(root).exists())

    def test_firstboot_marker_accepts_only_pinned_nixos_yescrypt_family(self):
        for locked in (False, True):
            with self.subTest(locked=locked):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    bin_dir, shadow, log = self._firstboot_fixture(root)
                    self._stage_firstboot_secret(root, self._synthetic_password_hash())
                    first = self._run_firstboot_program(root, bin_dir, shadow, log)
                    self.assertEqual(first.returncode, 0, first.stderr)
                    current = self._synthetic_password_hash().strip()
                    self._write_shadow(root, ("!" if locked else "") + current)
                    repeat = self._run_firstboot_program(root, bin_dir, shadow, log)
                    self.assertEqual(repeat.returncode, 0, repeat.stderr)
                    self.assertEqual(self._chpasswd_call_count(log), 1)

    def test_firstboot_accepts_chpasswd_atomic_shadow_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            self._stage_firstboot_secret(root, self._synthetic_password_hash())
            result = self._run_firstboot_program(
                root,
                bin_dir,
                shadow,
                log,
                extra_env={"HEIM_PC_TEST_CHPASSWD_MODE": "replace-shadow"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 1)
            self.assertTrue(self._firstboot_marker_path(root).exists())
            self.assertFalse(self._firstboot_pending_path(root).exists())

    def test_firstboot_shadow_path_replacement_is_detected_before_durable_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            secret = self._stage_firstboot_secret(root, self._synthetic_password_hash())
            result = self._run_firstboot_program(
                root,
                bin_dir,
                shadow,
                log,
                inject_shadow_path_replacement=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("verified shadow path identity changed", result.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 1)
            self.assertTrue(secret.exists())
            self.assertTrue(self._firstboot_authority_path(root).exists())
            self.assertTrue(self._firstboot_pending_path(root).exists())

    def test_firstboot_marker_shadow_path_replacement_fails_closed_without_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            self._stage_firstboot_secret(root, self._synthetic_password_hash())
            first = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertEqual(first.returncode, 0, first.stderr)
            raced = self._run_firstboot_program(
                root,
                bin_dir,
                shadow,
                log,
                inject_marker_shadow_path_replacement=True,
            )
            self.assertNotEqual(raced.returncode, 0)
            self.assertIn("verified shadow path identity changed", raced.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 1)
            self.assertTrue(self._firstboot_marker_path(root).exists())
            self.assertFalse(self._firstboot_pending_path(root).exists())

    def test_firstboot_inplace_staging_mutation_after_chpasswd_is_sticky(self):
        for entry in ("secret", "authority"):
            with self.subTest(entry=entry):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    bin_dir, shadow, log = self._firstboot_fixture(root)
                    secret = self._stage_firstboot_secret(
                        root, self._synthetic_password_hash()
                    )
                    target = (
                        secret
                        if entry == "secret"
                        else self._firstboot_authority_path(root)
                    )
                    result = self._run_firstboot_program(
                        root,
                        bin_dir,
                        shadow,
                        log,
                        extra_env={"HEIM_PC_TEST_MUTATE_STAGING_PATH": str(target)},
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"bootstrap {entry} changed after validation", result.stderr)
                    self.assertEqual(self._chpasswd_call_count(log), 1)
                    self.assertEqual(
                        self._shadow_hash(shadow),
                        self._synthetic_password_hash().strip(),
                    )
                    self.assertTrue(secret.exists())
                    self.assertTrue(self._firstboot_authority_path(root).exists())
                    self.assertTrue(self._firstboot_pending_path(root).exists())
                    self.assertFalse(self._firstboot_marker_path(root).exists())

                    replay = self._run_firstboot_program(root, bin_dir, shadow, log)
                    self.assertNotEqual(replay.returncode, 0)
                    self.assertIn("bootstrap pending intent exists; recovery required", replay.stderr)
                    self.assertEqual(self._chpasswd_call_count(log), 1)

    def test_firstboot_authority_rejects_extra_whitespace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            self._stage_firstboot_secret(root, self._synthetic_password_hash())
            authority = self._firstboot_authority_path(root)
            authority.write_text(authority.read_text() + "\n")
            authority.chmod(0o600)
            result = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not bound to this exact source and hash", result.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 0)

    def test_firstboot_authority_binds_exact_hash_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            secret = self._stage_firstboot_secret(root, self._synthetic_password_hash())
            original = secret.read_text()
            replacement = original.replace("x", "y", 1)
            self.assertNotEqual(original, replacement)
            secret.write_text(replacement)
            secret.chmod(0o600)
            result = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not bound to this exact source and hash", result.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 0)

    def test_firstboot_marker_publication_never_overwrites_concurrent_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            secret = self._stage_firstboot_secret(root, self._synthetic_password_hash())
            marker = self._firstboot_marker_path(root)

            result = self._run_firstboot_program(
                root,
                bin_dir,
                shadow,
                log,
                extra_env={"HEIM_PC_TEST_AFTER_CHPASSWD_MARKER_PATH": str(marker)},
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bootstrap marker appeared before publication", result.stderr)
            self.assertEqual(marker.read_text(), "foreign-marker\n")
            self.assertEqual(self._chpasswd_call_count(log), 1)
            self.assertFalse(secret.exists())
            self.assertFalse(self._firstboot_authority_path(root).exists())
            self.assertTrue(self._firstboot_pending_path(root).exists())

            replay = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(replay.returncode, 0)
            self.assertIn("bootstrap pending intent exists; recovery required", replay.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 1)

    def test_firstboot_bootstrap_lock_blocks_parallel_instance_before_password_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            self._stage_firstboot_secret(root, self._synthetic_password_hash())
            marker_namespace = root / "persist/heim-pc"
            marker_namespace.mkdir(parents=True, exist_ok=True)
            marker_namespace.chmod(0o700)
            marker_dir = marker_namespace / "bootstrap"
            marker_dir.mkdir(mode=0o700)
            marker_dir.chmod(0o700)
            lock_path = marker_dir / ".alex-password-bootstrap.lock"
            lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                blocked = self._run_firstboot_program(root, bin_dir, shadow, log)
            finally:
                os.close(lock_fd)
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn("another bootstrap instance is active", blocked.stderr)
            self.assertEqual(self._shadow_hash(shadow), "!")
            self.assertEqual(self._chpasswd_call_count(log), 0)

    def test_firstboot_credential_program_is_single_use_and_marker_is_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            secret = self._stage_firstboot_secret(root, self._synthetic_password_hash())

            first = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertEqual(first.returncode, 0, first.stderr)
            marker = self._firstboot_marker_path(root)
            self.assertEqual(self._shadow_hash(shadow), self._synthetic_password_hash().strip())
            self.assertFalse(secret.exists())
            self.assertFalse(self._firstboot_authority_path(root).exists())
            self.assertEqual(
                marker.read_bytes(), b"schema_version=1\nuser=alex\nstate=initialized\n"
            )
            self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
            self.assertFalse(self._firstboot_pending_path(root).exists())
            self.assertEqual(self._chpasswd_call_count(log), 1)

            # Marker means bootstrap is finished. Both the active modular hash
            # and a later passwd-style lock/rotation must survive reboot without
            # invoking chpasswd again.
            repeat_active = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertEqual(repeat_active.returncode, 0, repeat_active.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 1)
            self._write_shadow(root, "!" + self._synthetic_password_hash().strip())
            repeat_locked = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertEqual(repeat_locked.returncode, 0, repeat_locked.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 1)

            restaged = self._stage_firstboot_secret(
                root, self._synthetic_password_hash()
            )
            rejected = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("bootstrap staging material remains after initialization", rejected.stderr)
            self.assertTrue(restaged.exists())
            self.assertEqual(self._chpasswd_call_count(log), 1)

            restaged.unlink()
            marker.write_text("corrupt\n")
            marker.chmod(0o600)
            corrupted = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(corrupted.returncode, 0)
            self.assertIn("bootstrap marker content mismatch", corrupted.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 1)

    def test_firstboot_credential_program_never_overwrites_nonvirgin_account_without_marker(self):
        for existing in (
            self._synthetic_password_hash().strip(),
            "!" + self._synthetic_password_hash().strip(),
        ):
            with self.subTest(existing=existing[:8]):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    bin_dir, shadow, log = self._firstboot_fixture(root, initial_hash=existing)
                    secret = self._stage_firstboot_secret(root, self._synthetic_password_hash())

                    result = self._run_firstboot_program(root, bin_dir, shadow, log)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("alex account is not in an initialization-compatible locked state", result.stderr)
                    self.assertEqual(self._shadow_hash(shadow), existing)
                    self.assertTrue(secret.exists())
                    self.assertEqual(self._chpasswd_call_count(log), 0)

    def test_firstboot_post_password_failure_is_recovery_required_and_non_replaying(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, shadow, log = self._firstboot_fixture(root)
            secret = self._stage_firstboot_secret(root, self._synthetic_password_hash())
            first = self._run_firstboot_program(
                root,
                bin_dir,
                shadow,
                log,
                inject_secret_unlink_failure=True,
            )
            self.assertNotEqual(first.returncode, 0)
            self.assertIn("consuming bootstrap staging material failed", first.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 1)
            self.assertEqual(self._shadow_hash(shadow), self._synthetic_password_hash().strip())
            self.assertTrue(secret.exists())
            self.assertTrue(self._firstboot_authority_path(root).exists())
            self.assertTrue(self._firstboot_pending_path(root).exists())
            self.assertFalse(
                (root / "persist/heim-pc/bootstrap/alex-password-initialized").exists()
            )

            second = self._run_firstboot_program(root, bin_dir, shadow, log)
            self.assertNotEqual(second.returncode, 0)
            self.assertIn("bootstrap pending intent exists; recovery required", second.stderr)
            self.assertEqual(self._chpasswd_call_count(log), 1)

    def test_nix_and_python_provenance_contracts_both_require_40_hex(self):
        flake = (SOURCE / "flake.nix").read_text()
        managed = (ROOT / "scripts/managed_nix.py").read_text()
        self.assertIn("^[0-9a-f]{40}$", flake)
        self.assertIn("len(value) != 40", managed)
        self.assertNotIn("len(value) not in {40, 64}", managed)


if __name__ == "__main__":
    unittest.main()
