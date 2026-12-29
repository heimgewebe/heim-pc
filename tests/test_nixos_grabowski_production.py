"""Offline regression gates for the real, pinned NixOS Grabowski broker package.

These static tests complement actual isolated Nix builds and MCP protocol checks.
"""
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ROOT / "nixos" / "system" / "modules"
# Keep independent operator/broker/Flake identity comparisons, but take
# the expected revision from production and archive hash from the operator.
# A normal source-pin upgrade should not require another test-only version bump.
_production_source = (MODULES / "grabowski-production.nix").read_text()
_operator_source = (MODULES / "grabowski-operator-package.nix").read_text()

def _pinned_value(source: str, field: str) -> str:
    match = re.search(rf'(?m)^\s*{re.escape(field)} = "([^"]+)";$', source)
    if match is None:
        raise RuntimeError(f"canonical Grabowski pin field missing: {field}")
    return match.group(1)

REVISION = _pinned_value(_production_source, "expectedRevision")
RELEASE = _pinned_value(_production_source, "expectedReleaseId")
TARBALL_HASH = _pinned_value(_operator_source, "hash")


class GrabowskiProductionPackagingTests(unittest.TestCase):
    def test_full_pin_topology_accepts_production_files(self):
        # Exercise the native token replacement across all actual pin consumers.
        # Only archive identity verification is stubbed: no network or new pin.
        from unittest.mock import patch
        from scripts import grabowski_source_pin as pin

        files = {path: (ROOT / path).read_text() for path in pin.SITES}
        old = pin.read_pin(files)
        with patch.object(pin, "project_pin", return_value=old):
            self.assertEqual(pin.prepare(files, b"", old.revision, b""), files)

    def test_app_release_timer_uses_existing_unprivileged_operator(self):
        production = (MODULES / "grabowski-production.nix").read_text()
        service_marker = 'systemd.services."grabowski-native-app-release-refresh" = lib.mkIf admit {'
        timer_marker = 'systemd.timers."grabowski-native-app-release-refresh" = lib.mkIf admit {'
        self.assertEqual(production.count(service_marker), 1)
        self.assertEqual(production.count(timer_marker), 1)
        service = production.split(service_marker, 1)[1].split(timer_marker, 1)[0]
        timer = production.split(timer_marker, 1)[1].split("\n    };", 1)[0]
        for contract in (
            'User = "alex";', 'Group = "users";', 'Type = "oneshot";',
            'Requisite = "grabowski-operator.service";',
            'ExecStart = "${nativeReleaseRunner} active app-release";',
            'NoNewPrivileges = true;', 'ProtectSystem = "strict";',
            'ProtectHome = "read-only";', 'SuccessExitStatus = "75";',
            '!/var/lib/grabowski/operator-blockade/operator-kill-switch',
            '!/home/alex/.local/state/grabowski/operator-kill-switch',
        ):
            self.assertIn(contract, service)
        self.assertNotIn("sudo", service)
        self.assertNotIn("ReadWritePaths", service)
        self.assertNotIn("Restart =", service)
        self.assertIn('wantedBy = [ "timers.target" ];', timer)
        self.assertIn('OnUnitInactiveSec = "5min";', timer)
        self.assertIn('Unit = "grabowski-native-app-release-refresh.service";', timer)
        self.assertIn('appReleaseRefresh = "${./grabowski-native-app-release-refresh.py}";', production)

    def test_chronik_release_converge_timer_uses_existing_unprivileged_operator(self):
        production = (MODULES / "grabowski-production.nix").read_text()
        service_marker = 'systemd.services."grabowski-chronik-release-converge" = lib.mkIf admit {'
        timer_marker = 'systemd.timers."grabowski-chronik-release-converge" = lib.mkIf admit {'
        self.assertEqual(production.count(service_marker), 1)
        self.assertEqual(production.count(timer_marker), 1)
        service = production.split(service_marker, 1)[1].split(timer_marker, 1)[0]
        timer = production.split(timer_marker, 1)[1].split("\n    };", 1)[0]
        for contract in (
            'User = "alex";', 'Group = "users";', 'Type = "oneshot";',
            'Requisite = "grabowski-operator.service";',
            'ExecStart = "${nativeReleaseRunner} active chronik-release";',
            'NoNewPrivileges = true;', 'ProtectSystem = "strict";',
            'ProtectHome = "read-only";', 'SuccessExitStatus = "75";',
            '!/var/lib/grabowski/operator-blockade/operator-kill-switch',
            '!/home/alex/.local/state/grabowski/operator-kill-switch',
        ):
            self.assertIn(contract, service)
        self.assertNotIn("sudo", service)
        self.assertNotIn("ReadWritePaths", service)
        self.assertNotIn("Restart =", service)
        self.assertIn('wantedBy = [ "timers.target" ];', timer)
        self.assertIn('OnUnitInactiveSec = "15min";', timer)
        self.assertIn('Unit = "grabowski-chronik-release-converge.service";', timer)
        self.assertIn('chronikReleaseConverge = "${./grabowski-chronik-release-converge.py}";', production)

    def test_native_desired_package_observer_reuses_existing_release_runner(self):
        production = (MODULES / "grabowski-production.nix").read_text()
        marker = 'pkgs.writeShellScriptBin "heim-pc-grabowski-package-observe"'
        self.assertEqual(production.count(marker), 1)
        observer = production.split(marker, 1)[1].split("''", 2)[1]
        self.assertIn('exec ${nativeReleaseRunner} observe-package', observer)
        self.assertNotIn("sudo", observer)

    def test_ntfy_retry_is_pinned_unprivileged_and_does_not_create_alerts(self):
        production = (MODULES / "grabowski-production.nix").read_text()
        service = production.split(
            'systemd.services."grabowski-ntfy-retry" = lib.mkIf admit {', 1
        )[1].split('systemd.timers."grabowski-ntfy-retry"', 1)[0]
        timer = production.split(
            'systemd.timers."grabowski-ntfy-retry" = lib.mkIf admit {', 1
        )[1].split("\n    };", 1)[0]
        for contract in (
            'User = "alex";',
            'Group = "users";',
            'Type = "oneshot";',
            'ExecStart = "${nativeReleaseRunner} active ntfy";',
            'NoNewPrivileges = true;',
            'ProtectHome = "read-only";',
            'ProtectSystem = "strict";',
            'ReadWritePaths = [ "/home/alex/.local/state/grabowski" ];',
            'ConditionPathExists = "/home/alex/.config/grabowski/ntfy-topic";',
            'RequiresMountsFor = "/home/alex";',
        ):
            self.assertIn(contract, service)
        release = (MODULES / "grabowski-operator-release.py").read_text()
        self.assertIn('"ntfy": ["-m", "grabowski_ntfy_dispatch"]', release)
        self.assertNotIn("enqueue", service)
        self.assertNotIn("ExecStartPre", service)
        self.assertNotIn("delivery-hold.json", service)
        self.assertNotIn("wantedBy", service)
        self.assertIn('wantedBy = [ "timers.target" ];', timer)
        self.assertIn('OnCalendar = "*:0/5";', timer)
        self.assertIn('Persistent = false;', timer)
        self.assertIn('Unit = "grabowski-ntfy-retry.service";', timer)

    def test_task_reconcile_reuses_existing_user_timer_and_native_dispatch(self):
        production = (MODULES / "grabowski-production.nix").read_text()
        service = production.split(
            'systemd.user.services."grabowski-running-task-reconcile" = lib.mkIf admit {', 1
        )[1].split('systemd.user.timers."grabowski-running-task-reconcile"', 1)[0]
        timer = production.split(
            'systemd.user.timers."grabowski-running-task-reconcile" = lib.mkIf admit {', 1
        )[1].split("\n    };", 1)[0]
        self.assertIn('unitConfig.ConditionUser = "alex";', service)
        self.assertIn('ExecStart = "${nativeReleaseRunner} active task-reconcile";', service)
        self.assertIn('Type = "oneshot";', service)
        self.assertNotIn("grabowski-running-task-reconcile.py", service)
        self.assertNotIn("OnStartupSec", timer)
        self.assertNotIn("OnUnitInactiveSec", timer)
        self.assertIn('OnCalendar = "*-*-* *:0/5:00";', timer)
        self.assertIn("Persistent = true;", timer)
        self.assertIn('Unit = "grabowski-running-task-reconcile.service";', timer)
        self.assertNotIn('systemd.user.timers."grabowski-reconcile-tasks"', production)
        policy = json.loads(
            (ROOT / "config/maintenance-producers.v1.json").read_text()
        )
        producer = next(p for p in policy["producers"] if p["id"] == "grabowski-task-reconcile")
        self.assertEqual(producer["unit"], "grabowski-running-task-reconcile.service")
        self.assertEqual(producer["timer_unit"], "grabowski-running-task-reconcile.timer")

    def test_operator_stop_budget_exceeds_http_response_drain(self):
        production = (MODULES / "grabowski-production.nix").read_text()
        operator = production.split("systemd.services.grabowski-operator = ", 1)[1].split("\n    };", 1)[0]
        match = re.search(r'TimeoutStopSec = "(\d+)s";', operator)
        self.assertIsNotNone(match)
        self.assertGreaterEqual(int(match.group(1)), 90)
        self.assertIn('KillMode = "mixed";', operator)

    def test_systemd_operator_home_and_shared_tmp_writable_under_strict_system(self):
        production = (MODULES / "grabowski-production.nix").read_text()
        flake = (ROOT / "nixos/system/flake.nix").read_text()
        operator = production.split("systemd.services.grabowski-operator = ", 1)[1].split('\n    };', 1)[0]
        self.assertIn('CacheDirectory = "grabowski-xdg";', operator)
        self.assertIn('CacheDirectoryMode = "0700";', operator)
        self.assertIn('"XDG_CACHE_HOME=/var/cache/grabowski-xdg"', operator)
        self.assertIn("ProtectHome = false;", operator)
        self.assertIn("PrivateTmp = false;", operator)
        writable = operator.split("ReadWritePaths = [", 1)[1].split("];", 1)[0]
        normalized = [entry.removeprefix("-") for entry in re.findall(r'"([^"]+)"', writable)]
        self.assertIn("/home/alex/.local/state/chronik/data", normalized)
        self.assertNotIn("/home/alex/.local/state/chronik", normalized)
        # ProtectSystem=strict otherwise keeps these real user paths read-only.
        for path in ("/home/alex", "/tmp", "/var/tmp"):
            self.assertIn(path, normalized)
        self.assertIn('ProtectSystem = "strict";', operator)
        self.assertFalse(any(path.startswith("/home/alex/.cache") for path in normalized))
        self.assertNotIn('BindPaths = ', operator)
        self.assertIn('assert operator.CacheDirectory == "grabowski-xdg";', flake)
        self.assertIn('assert operator.CacheDirectoryMode == "0700";', flake)
        self.assertIn('nixpkgs.lib.removePrefix "-" entry', flake)
        self.assertIn('assert !(builtins.elem "-/home/alex/.cache/nix" operator.ReadWritePaths);', flake)
        for path in ("/home/alex", "/tmp", "/var/tmp"):
            self.assertIn(f'assert builtins.elem "{path}" operator.ReadWritePaths;', flake)

    def test_node_v8_jit_is_allowed_only_in_unprivileged_operator(self):
        production = (MODULES / "grabowski-production.nix").read_text()
        operator = production.split(
            "systemd.services.grabowski-operator = lib.mkIf admit {", 1
        )[1]
        self.assertIn("MemoryDenyWriteExecute = false;", operator)
        self.assertNotIn("MemoryDenyWriteExecute = true;", operator)
        for service in (
            "grabowski-private-policy-install",
            '"grabowski-privileged-broker@"',
            "grabowski-runtime-schema-install",
        ):
            marker = f"systemd.services.{service} = lib.mkIf admit {{"
            section = production.split(marker, 1)[1].split(
                "systemd.services.", 1
            )[0]
            self.assertIn("MemoryDenyWriteExecute = true;", section)
        flake = (ROOT / "nixos/system/flake.nix").read_text()
        self.assertIn("assert !operator.MemoryDenyWriteExecute;", flake)
        self.assertIn("assert broker.MemoryDenyWriteExecute;", flake)

    def test_operator_path_is_available_without_setuid_escalation(self):
        production = (MODULES / "grabowski-production.nix").read_text()
        self.assertIn('"PATH=/run/wrappers/bin:${cfg.brokerPackage}/bin:', production)
        self.assertIn("NoNewPrivileges = true;", production)

    def test_external_candidate_runner_matches_nix_store_resolver(self):
        operator = (MODULES / "grabowski-operator-package.nix").read_text()
        # The imported canonical module resolves site-packages/../tools, not
        # share/grabowski/tools. Symlinks would fail the regular-file check.
        self.assertIn('candidate_asset = share / "tools/external_programming_candidate.py"', operator)
        self.assertIn('candidate_runner = site.parent / "tools/external_programming_candidate.py"', operator)
        self.assertIn("shutil.copyfile(candidate_asset, candidate_runner)", operator)
        self.assertIn("candidate_runner.chmod(0o444)", operator)
        self.assertIn("competition.RUNNER != candidate_runner", operator)
        self.assertIn("stat.S_ISREG(candidate_runner.lstat().st_mode)", operator)
        self.assertIn("candidate_runner.read_bytes() != candidate_asset.read_bytes()", operator)

    def test_browser_worker_allowlists_the_root_owned_nix_chrome_profile(self):
        production = (MODULES / "grabowski-production.nix").read_text()
        operator = production.split("systemd.services.grabowski-operator = ", 1)[1]
        self.assertIn(
            '"GRABOWSKI_BROWSER_EXECUTABLES=${config.heimPc.browserRelease.profilePath}/bin/google-chrome-stable"',
            operator,
        )
        self.assertNotIn("${pkgs.google-chrome}/share/google/chrome/chrome", operator)
        self.assertNotIn("GRABOWSKI_BROWSER_EXECUTABLES=/nix/store/", operator)
        self.assertNotIn("GRABOWSKI_BROWSER_EXECUTABLES=/opt/", operator)
        flake = (ROOT / "nixos/system/flake.nix").read_text()
        workstation = flake.split(
            "nixosConfigurations.heim-pc-seagate-workstation-candidate =", 1
        )[1].split(
            "nixosConfigurations.heim-pc-seagate-nixer-headless-candidate =", 1
        )[0]
        self.assertIn('lib.hasPrefix "nvidia-" (lib.getName pkg)', workstation)
        self.assertIn('|| lib.getName pkg == "google-chrome";', workstation)
        unit_proof = flake.split("grabowski-production-unit-contract =", 1)[1]
        self.assertIn(
            'nixpkgs.config.allowUnfreePredicate = pkg:\n                      lib.getName pkg == "google-chrome";',
            unit_proof,
        )

    def test_xrdp_kwallet_keeps_active_gen19_behavior(self):
        desktop = (MODULES / "desktop.nix").read_text()
        self.assertIn(
            "security.pam.services.xrdp-sesman.kwallet = lib.mkIf config.services.xrdp.enable {",
            desktop,
        )
        self.assertIn("forceRun = true;", desktop)

    def test_exact_existing_broker_source_is_pinned(self):
        source = (MODULES / "grabowski-broker-package.nix").read_text()
        self.assertIn(f'sourceRevision = "{REVISION}";', source)
        self.assertIn('https://codeload.github.com/heimgewebe/grabowski/tar.gz/', source)
        self.assertIn(f'hash = "{TARBALL_HASH}";', source)
        self.assertIn('sourceArchive = pkgs.fetchurl', source)
        self.assertNotIn('fetchTarball', source)
        self.assertNotIn('rev = "main"', source)

    def test_broker_is_the_original_implementation_not_a_demo(self):
        source = (MODULES / "grabowski-broker-package.nix").read_text()
        self.assertIn('extracted/tools/grabowski_privileged_broker.py', source)
        for name in (
            "grabowski_privileged_broker",
            "grabowski_blockade_authority",
            "grabowski_blockade_store",
            "grabowski_blockades",
            "grabowski_command_identity",
            "grabowski_secret_pty",
        ):
            self.assertIn(name, source)
        self.assertIn('runpy.run_path(', source)
        self.assertIn('run_name="nixos_package_import_smoke"', source)

    def test_nixos_runtime_paths_cannot_fall_back_to_pop_mutable_source(self):
        source = (MODULES / "grabowski-broker-package.nix").read_text()
        self.assertIn('--replace-fail \'LIB_DIR = Path("/usr/local/lib/grabowski")\'', source)
        self.assertIn('--replace-fail \'SYSTEMCTL = "/usr/bin/systemctl"\'', source)
        self.assertIn('"\u0024{pkgs.systemd}/bin/systemctl"', source)
        self.assertIn('"\u0024{pkgs.systemd}/bin/systemd-run"', source)
        self.assertIn('makeWrapper "\u0024{pkgs.python3}/bin/python3"', source)
        # No attempt to repurpose Pop!_OS privileged package operations.
        self.assertNotIn('--replace-fail \'"/usr/bin/dpkg"\'', source)
        self.assertNotIn('--replace-fail \'"/usr/bin/snap"\'', source)

    def test_headless_operator_and_broker_remain_off_without_a_real_release(self):
        candidate = (MODULES / "seagate-primary-candidate.nix").read_text()
        production = (MODULES / "grabowski-production.nix").read_text()
        pinned = (MODULES / "grabowski-broker-package.nix").read_text()
        flake = (ROOT / "nixos" / "system" / "flake.nix").read_text()
        self.assertIn("./grabowski-broker-package.nix", candidate)
        self.assertIn("admit = cfg.enable && packagesPresent && releaseBound;", production)
        self.assertIn("default = null;", production)
        self.assertIn("lib.mkIf admit", production)
        self.assertIn("lib.mkDefault brokerPackage;", pinned)
        self.assertIn("assert !inactive.heimPc.grabowskiProduction.enable;", flake)
        self.assertIn("assert inactive.heimPc.grabowskiProduction.operatorPackage == null;", flake)
        self.assertIn("assert !(builtins.tryEval noPackages.system.build.toplevel.drvPath).success;", flake)
        self.assertNotIn('users.users.alex.extraGroups = lib.mkIf admit', production)
        self.assertIn('SupplementaryGroups = [ "grabowski" ];', production)
        self.assertIn('assert !(builtins.elem "grabowski" proof.users.users.alex.extraGroups);', flake)
        self.assertIn('assert builtins.elem "grabowski" operator.SupplementaryGroups;', flake)
        self.assertIn('CapabilityBoundingSet =', production)
        self.assertIn('CAP_SYS_ADMIN', production)
        self.assertIn('SystemCallFilter = "~@mount @module @reboot @swap";', production)
        self.assertIn('SystemCallErrorNumber = "EPERM";', production)
        self.assertIn('RestrictNamespaces = true;', production)
        self.assertIn('assert broker.RestrictNamespaces;', flake)
        self.assertIn('Group = "users";', production)
        self.assertIn("XDG_RUNTIME_DIR=/run/user/1000", production)
        self.assertIn("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", production)
        self.assertIn("GRABOWSKI_MAX_ACTIVE_CHECKOUTS_PER_REPO=64", production)


    def test_full_operator_is_hash_locked_and_release_identity_is_shared(self):
        op = (MODULES / "grabowski-operator-package.nix").read_text()
        broker = (MODULES / "grabowski-broker-package.nix").read_text()
        prod = (MODULES / "grabowski-production.nix").read_text()
        flake = (ROOT / "nixos/system/flake.nix").read_text()
        release_id = RELEASE
        lock_sha256 = "2c465672c7f5599f3143967478c69e2d148bf6fa910e46fca58d614786d58a5d"
        self.assertIn('releaseId = "' + release_id + '";', op)
        self.assertIn('releaseId = "' + release_id + '";', broker)
        self.assertIn('lockSha256 = "' + lock_sha256 + '";', op)
        self.assertIn('lockSha256 = "' + lock_sha256 + '";', broker)
        self.assertIn('sha256-vYLG1A9MJp6ubSxx3JA8UsaRfhf0TEQHE8vtG54p/G8=', op)
        self.assertNotIn("pkgs.lib.fakeHash", op)
        self.assertIn("--require-hashes --only-binary=:all:", op)
        self.assertIn("--no-index --no-deps --no-compile --no-input", op)
        self.assertIn("PYTHONPATH", op)
        self.assertIn('GRABOWSKI_NIXOS_GIT_BIN', op)
        self.assertIn('GRABOWSKI_NIXOS_GH_BIN', op)
        self.assertIn('"src/grabowski_operator.py": (1, 1)', op)
        self.assertIn('"src/grabowski_self_deploy.py": (2, 0)', op)
        self.assertIn('makeWrapper ${pkgs.git}/bin/git', op)
        self.assertIn('makeWrapper ${pkgs.gh}/bin/gh', op)
        self.assertIn("grabowski_operator --transport streamable-http", op)
        self.assertIn('--argv0 "$out/bin/grabowski-operator"', op)
        # The deployment manifest maps runtime.py to grabowski_operator and
        # the previous grabowski_operator.py to grabowski_operator_core.
        self.assertIn('contract.get("source") == "src/grabowski_runtime.py"', op)
        self.assertIn('len(expected) == 209', op)
        self.assertIn('not isinstance(supporting, list) or not supporting', op)
        self.assertIn('import grabowski_native_receipt as native_receipt', op)
        self.assertIn('native_receipt.plan(None)', op)
        self.assertIn('receipt_plan.get("parameter_names") != []', op)
        self.assertIn('receipt_plan.get("activation_authorized") is not False', op)
        integrity = (MODULES / 'grabowski-nixos-integrity.py').read_text()
        self.assertIn('not isinstance(supporting, list) or not supporting', integrity)
        self.assertNotIn('for helper in pr_review_gate.py', op)
        self.assertIn('len(tools) != 209', integrity)
        self.assertIn('len(set(tools)) != 209', integrity)
        self.assertIn('len(actual) != 209', flake)
        self.assertIn('if "grabowski_chronik_full_search" not in expected:', flake)
        self.assertIn('entries = [{"module": contract["module"], "source": contract["source"]}, *supporting]', op)
        self.assertIn('dst = site / (name + ".py")', op)
        self.assertNotIn('install -m 0644 extracted/src/*.py', op)
        self.assertIn('cfg.operatorPackage.outPath == canonicalOperator.outPath', prod)
        self.assertIn('cfg.brokerPackage.outPath == canonicalBroker.outPath', prod)
        self.assertIn('cfg.releaseId == expectedReleaseId', prod)
        self.assertIn('cfg.operatorPackage.passthru.lockSha256 == expectedLockSha256', prod)
        self.assertIn('cfg.brokerPackage.passthru.lockSha256 == expectedLockSha256', prod)
        self.assertIn("assert !(builtins.tryEval wrongOperator.system.build.toplevel.drvPath).success;", flake)
        self.assertIn("assert !(builtins.tryEval wrongBroker.system.build.toplevel.drvPath).success;", flake)
        self.assertIn("assert !(builtins.tryEval wrongRelease.system.build.toplevel.drvPath).success;", flake)
        self.assertIn("grabowski-release-artifacts =", flake)
        self.assertIn('if observed != expected:', flake)
        self.assertIn('if len(expected) != 209:', flake)
        self.assertIn('"cmdline"', flake)
        self.assertIn("test -x ${operator}/bin/grabowski-operator", flake)
        self.assertIn("test -x ${broker}/bin/grabowski-privileged-broker", flake)
        self.assertIn('builtins.match "/nix/store/[0-9a-z]{32}-unit-grabowski-operator[.]service" unitStore', flake)

    def test_bureau_executor_retains_upstream_nixos_findmnt_resolution(self):
        operator = (MODULES / "grabowski-operator-package.nix").read_text()
        self.assertNotIn(
            "if original == 'src/grabowski_bureau_runtime_refresh_executor.py':",
            operator,
        )
        self.assertNotIn('CANONICAL_FINDMNT = Path("/usr/bin/findmnt")', operator)
        self.assertNotIn("pinned Bureau findmnt source topology changed", operator)

    def test_private_root_policy_is_not_a_nix_store_secret(self):
        production = (MODULES / "grabowski-production.nix").read_text()
        installer = (MODULES / "grabowski-private-policy-install.py").read_text()
        flake = (ROOT / "nixos/system/flake.nix").read_text()
        self.assertIn('systemd.services.grabowski-private-policy-install = lib.mkIf admit', production)
        self.assertIn('ExecStart = "${pkgs.python3}/bin/python3 -B ${./grabowski-private-policy-install.py}"', production)
        self.assertIn('ConfigurationDirectory = "grabowski"', production)
        self.assertIn('ConfigurationDirectoryMode = "0755"', production)
        self.assertIn('RequiresMountsFor = "/persist"', production)
        self.assertIn('AssertPathIsMountPoint = "/persist"', production)
        self.assertIn('requires = [ "grabowski-private-policy-install.service" ];', production)
        self.assertIn('wantedBy = [ "multi-user.target" ];', production)
        self.assertIn('unitConfig.DefaultDependencies = false;', production)
        self.assertIn('after = [ "basic.target" "grabowski-private-policy-install.service" ];', production)
        self.assertIn('requires = [ "grabowski-privileged-broker.socket" "grabowski-private-policy-install.service" "grabowski-runtime-schema-install.service" ];', production)
        self.assertIn('wants = [ "network.target" "user@1000.service" "heim-pc-browser-bootstrap.service" ];', production)
        self.assertIn('systemd.services."user@1000" = lib.mkIf admit {', production)
        self.assertIn('overrideStrategy = "asDropin";', production)
        self.assertIn('unitConfig.StartLimitIntervalSec = "0";', production)
        self.assertIn('RestartSec = "15s";', production)
        self.assertIn('RestartSec = "10s";', production)
        self.assertIn('SOURCE = Path("/persist/secrets/grabowski/privileged-actions.json")', installer)
        self.assertIn('DESTINATION = Path("/etc/grabowski/privileged-actions.json")', installer)
        self.assertIn('flags |= os.O_NOFOLLOW', installer)
        self.assertIn('stat.S_IMODE(before.st_mode) != 0o600', installer)
        self.assertIn('os.replace(temp_path, destination)', installer)
        self.assertNotIn("environment.etc.\"grabowski/privileged-actions.json\"", production)
        # The only public JSON text derivation is the native release adapter's
        # exact non-secret package/executable/recipe path configuration.
        self.assertEqual(production.count("pkgs.writeText"), 1)
        config = production.split('nativeReleaseConfig = pkgs.writeText "grabowski-native-release-config.json" (builtins.toJSON {', 1)[1].split("});", 1)[0]
        self.assertEqual(set(re.findall(r"(?m)^\s*(\w+) = ", config)), {
            "base", "recipe", "systemctl", "nix", "nix_env", "nix_store", "git", "curl",
            "systemd_run", "ca_file", "unit_authority", "rebind", "snapshot", "hygiene", "recovery", "appReleaseRefresh",
            "chronikReleaseConverge",
        })
        for forbidden in ("readFile", "/persist", "privileged-actions.json", "secret", "token"):
            self.assertNotIn(forbidden, config)
        self.assertIn('policyUnit.unitConfig.AssertPathIsMountPoint == "/persist"', flake)

    def test_nixos_broker_port_keeps_original_peer_authority_checks(self):
        broker = (MODULES / "grabowski-broker-package.nix").read_text()
        prod = (MODULES / "grabowski-production.nix").read_text()
        helper = (MODULES / "grabowski-nixos-unit-authority.py").read_text()
        self.assertIn("grabowski_nixos_unit_authority as nixos_auth", broker)
        self.assertIn("nixos_auth.fragment_trusted(", broker)
        self.assertIn("nixos_auth.expected_operator_argv()", broker)
        self.assertIn("extracted/tools/grabowski_privileged_request.py", broker)
        self.assertIn('"$out/bin/grabowski-privileged-request"', broker)
        self.assertIn("GRABOWSKI_PRIVILEGED_BROKER=${cfg.brokerPackage}/bin/grabowski-privileged-broker", prod)
        self.assertIn('PATH=/run/wrappers/bin:${cfg.brokerPackage}/bin:', prod)
        self.assertIn("test -x ${broker}/bin/grabowski-privileged-request", (ROOT / "nixos/system/flake.nix").read_text())
        for original_peer_gate in (
            "systemd_main_pid != pid",
            "_socket_peer_credentials(descriptor)",
            "_validate_system_cgroup_authority(",
            "_process_cmdline(pid, proc_root=proc_root) != effective_expected_argv",
        ):
            self.assertIn(original_peer_gate, broker)
        self.assertIn("GRABOWSKI_NIXOS_OPERATOR_ENTRYPOINT=${cfg.operatorPackage}", prod)
        self.assertIn('OPERATOR_ENTRYPOINT_ENV = "GRABOWSKI_NIXOS_OPERATOR_ENTRYPOINT"', helper)
        self.assertIn('stat.S_ISLNK(link.st_mode)', helper)
        self.assertIn('fragment.resolve(strict=True)', helper)
        self.assertIn('stat.S_ISREG(meta.st_mode)', helper)
        self.assertIn('trusted_uid: int = 0', helper)
        self.assertNotIn('users.users.alex.extraGroups = lib.mkIf admit', prod)



    def test_nixos_live_interpreter_identity_is_kernel_bound_and_wrapper_pinned(self):
        identity = (MODULES / "grabowski-nixos-integrity.py").read_text()
        flake = (ROOT / "nixos/system/flake.nix").read_text()
        package = (MODULES / "grabowski-operator-package.nix").read_text()

        # The operator uses exec -a for the broker MainPID/cmdline check.
        # CPython reflects argv[0] in sys.executable, so the kernel's
        # real /proc/self/exe must be checked independently.
        self.assertIn('Path("/proc/self/exe").resolve(strict=True)', identity)
        self.assertIn('argv0_bin in (python_bin, wrapper_bin)', identity)
        self.assertIn('Path(module_path).resolve() == root / REQUIRED_MODULE', identity)
        self.assertIn('--argv0 "$out/bin/grabowski-operator"', package)
        self.assertIn('exec -a "$1" "$2" -B -c "$3" "$4" "$5"', flake)
        # The Nix build sandbox remaps root-owned store inputs to uid 65534:
        # verify executable identity there, and leave the root-ownership
        # positive/negative check to the unchanged production validator.
        self.assertIn('if observed_argv0 != expected_argv0:', flake)
        self.assertIn('Nix kernel Python and distinct operator/forged argv0 identities verified', flake)
        self.assertIn('Nix sandbox full source/lock/module/asset manifest verified', flake)



    def test_native_restic_root_probe_is_separate_from_unprivileged_operator(self):
        prod = (MODULES / "grabowski-production.nix").read_text()
        restic = (MODULES / "restic-seagate-backup.nix").read_text()
        flake = (ROOT / "nixos/system/flake.nix").read_text()
        marker = "systemd.services.grabowski-operator = lib.mkIf admit {"
        self.assertEqual(prod.count(marker), 1)
        operator = prod.split(marker, 1)[1]
        self.assertIn('ProtectSystem = "strict";', operator)
        self.assertIn('NoNewPrivileges = true;', operator)
        self.assertNotIn('NoNewPrivileges = false;', operator)
        self.assertNotIn('"-/var/lib/heim-pc-backup"', operator)
        self.assertIn(
            'assert operator.NoNewPrivileges && operator.ProtectSystem == "strict";',
            flake,
        )
        self.assertIn(
            'assert !(builtins.elem "-/var/lib/heim-pc-backup" operator.ReadWritePaths);',
            flake,
        )
        self.assertNotIn('security.polkit.extraConfig', restic)
        self.assertNotIn('polkit.addRule', restic)
        self.assertIn('authenticated and tightly scoped Grabowski Rootbroker', restic)
        self.assertIn('StateDirectory = "heim-pc-restic-recovery-probe";', restic)

    def test_nix_fetcher_uses_systemd_xdg_cache_outside_protected_home(self):
        prod = (MODULES / "grabowski-production.nix").read_text()
        flake = (ROOT / "nixos/system/flake.nix").read_text()
        operator = prod.split("systemd.services.grabowski-operator = lib.mkIf admit {", 1)[1]
        self.assertIn('ProtectSystem = "strict";', operator)
        self.assertIn("ProtectHome = false;", operator)
        self.assertIn('CacheDirectory = "grabowski-xdg";', operator)
        self.assertIn('CacheDirectoryMode = "0700";', operator)
        self.assertIn('"XDG_CACHE_HOME=/var/cache/grabowski-xdg"', operator)
        self.assertNotIn('"-/home/alex/.cache/nix"', operator)
        self.assertIn(
            'assert !(builtins.elem "-/home/alex/.cache/nix" operator.ReadWritePaths);',
            flake,
        )


    def test_codex_review_preflight_receives_exact_binary_without_extra_path(self):
        production = (MODULES / "grabowski-production.nix").read_text()
        operator = production.split("systemd.services.grabowski-operator = lib.mkIf admit {", 1)[1]
        environment = operator.split("Environment = [", 1)[1].split("];", 1)[0]
        self.assertEqual(
            environment.count('"GRABOWSKI_CODEX_BIN=/home/alex/.nix-profile/bin/codex"'), 1,
        )
        self.assertIn('"GRABOWSKI_BWRAP_BIN=${pkgs.bubblewrap}/bin/bwrap"', environment)
        self.assertNotIn('"PATH=/home/alex/.nix-profile/bin:', environment)
        self.assertIn("ProtectHome = false;", operator)

    def test_nix_cache_coldstart_tmpfiles_provisions_absent_directories(self):
        prod = (MODULES / "grabowski-production.nix").read_text()
        rule_block = prod.split("systemd.tmpfiles.rules = lib.optionals admit [", 1)[1].split("];", 1)[0]
        expected = (
            "d /home/alex/.cache 0755 alex users -",
            "d /home/alex/.cache/nix 0755 alex users -",
        )
        for rule in expected:
            self.assertIn(f'"{rule}"', rule_block)
        self.assertLess(rule_block.index(expected[0]), rule_block.index(expected[1]))

        tmpfiles = shutil.which("systemd-tmpfiles")
        if tmpfiles is None:
            self.skipTest("systemd-tmpfiles is not installed on this test host")
        with tempfile.TemporaryDirectory(prefix="grabowski-cache-coldstart-") as tmp:
            scratch = Path(tmp)
            root = scratch / "root"
            (root / "etc").mkdir(parents=True)
            # --root resolves users/groups inside this isolated synthetic fixture;
            # never mutate the real cache, passwd, group, or running service.
            uid, gid = os.getuid(), os.getgid()
            (root / "etc/passwd").write_text(
                f"root:x:0:0:root:/root:/bin/sh\nalex:x:{uid}:{gid}:alex:/home/alex:/bin/sh\n"
            )
            (root / "etc/group").write_text(
                f"root:x:0:\nusers:x:{gid}:alex\n"
            )
            config = scratch / "cache-tmpfiles.conf"
            config.write_text("\n".join(expected) + "\n")
            directories = (
                root / "home/alex/.cache",
                root / "home/alex/.cache/nix",
            )
            self.assertTrue(all(not directory.exists() for directory in directories))
            argv = [tmpfiles, "--root=" + str(root), "--create", str(config)]
            for _ in range(2):
                completed = subprocess.run(
                    argv, capture_output=True, text=True, timeout=30, check=False
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                for directory in directories:
                    self.assertTrue(directory.is_dir(), str(directory))
                    stats = directory.stat()
                    self.assertEqual((stats.st_uid, stats.st_gid), (uid, gid))
                    self.assertEqual(stats.st_mode & 0o777, 0o755)


    def test_operator_writable_paths_exist_on_fresh_home_before_sandbox(self):
        production = (MODULES / "grabowski-production.nix").read_text()
        rules = production.split("systemd.tmpfiles.rules = lib.optionals admit [", 1)[1].split("];", 1)[0]
        operator = production.split("systemd.services.grabowski-operator = lib.mkIf admit {", 1)[1]
        expected = (
            ("d /home/alex/.local 0755 alex users -", 0o755),
            ("d /home/alex/.local/state 0700 alex users -", 0o700),
            ("d /home/alex/.local/state/chronik 0700 alex users -", 0o700),
            ("d /home/alex/.local/state/chronik/data 0755 alex users -", 0o755),
            ("d /home/alex/.local/state/grabowski 0700 alex users -", 0o700),
            ("d /home/alex/.local/state/bureau 0700 alex users -", 0o700),
            ("d /home/alex/repos 0755 alex users -", 0o755),
            ("d /home/alex/grabowski-workspace 0700 alex users -", 0o700),
            ("d /home/alex/worktrees 0700 alex users -", 0o700),
        )
        # The operator's real writable home paths must all be provisioned.
        self.assertIn("ProtectHome = false;", operator)
        for line, _mode in expected:
            absolute = line.split()[1]
            self.assertIn(f'"{line}"', rules)
            if absolute in {
                "/home/alex/.local/state/grabowski",
                "/home/alex/.local/state/chronik/data",
                "/home/alex/.local/state/bureau",
                "/home/alex/repos",
                "/home/alex/grabowski-workspace",
                "/home/alex/worktrees",
            }:
                self.assertIn(f'"-{absolute}"', operator)
        self.assertLess(rules.index(expected[0][0]), rules.index(expected[1][0]))
        self.assertLess(rules.index(expected[1][0]), rules.index(expected[2][0]))

        tmpfiles = shutil.which("systemd-tmpfiles")
        if tmpfiles is None:
            self.skipTest("systemd-tmpfiles not installed on test host")
        # Real systemd-tmpfiles --root; never create/change a real user home.
        with tempfile.TemporaryDirectory(prefix="grabowski-fresh-home-") as tmp:
            root = Path(tmp) / "root"
            (root / "etc").mkdir(parents=True)
            uid, gid = os.getuid(), os.getgid()
            (root / "etc/passwd").write_text(
                f"root:x:0:0:root:/root:/bin/sh\n"
                f"alex:x:{uid}:{gid}:alex:/home/alex:/bin/sh\n"
            )
            (root / "etc/group").write_text(
                f"root:x:0:\nusers:x:{gid}:alex\n"
            )
            config_file = Path(tmp) / "operator-tmpfiles.conf"
            config_file.write_text("\n".join(line for line, _mode in expected) + "\n")
            paths = [(root / line.split()[1].lstrip("/"), mode) for line, mode in expected]
            self.assertTrue(all(not path.exists() for path, _mode in paths))
            for _ in range(2):
                result = subprocess.run(
                    [tmpfiles, f"--root={root}", "--create", str(config_file)],
                    capture_output=True, text=True, check=False, timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                for path, mode in paths:
                    self.assertTrue(path.is_dir(), str(path))
                    info = path.stat()
                    self.assertEqual((info.st_uid, info.st_gid), (uid, gid))
                    self.assertEqual(info.st_mode & 0o777, mode)



class GrabowskiNixEntrypointMetadataRegression(unittest.TestCase):
    """Exercise the real adapter's metadata producer, not source-text anchors."""

    def test_review_helpers_are_required_canonical_integrity_modules(self):
        import importlib.util
        import sys
        from copy import deepcopy
        from unittest.mock import patch

        spec = importlib.util.spec_from_file_location(
            "grabowski_nixos_integrity_mapping_test",
            MODULES / "grabowski-nixos-integrity.py",
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        adapter = importlib.util.module_from_spec(spec)
        with patch.object(sys, "dont_write_bytecode", True):
            spec.loader.exec_module(adapter)
        helpers = (
            "pr_review_gate", "review_evidence_schemas",
            "plain_llm_review_contract", "external_review_plain",
        )
        contract = {
            "mode": "module",
            "module": "grabowski_operator",
            "source": "src/grabowski_runtime.py",
            "expected_tools": [f"tool_{i}" for i in range(209)],
            "supporting_sources": [
                {"module": f"module_{i}", "source": f"src/module_{i}.py"}
                for i in range(136)
            ] + [
                {"module": name, "source": f"tools/{name}.py"}
                for name in helpers
            ],
        }
        modules, _assets = adapter._contract_entries(contract)
        self.assertEqual(len(modules), 141)
        expanded = deepcopy(contract)
        expanded["supporting_sources"].append({"module": "grabowski_chronik_outbox_release",
                                                "source": "src/grabowski_chronik_outbox_release.py"})
        updated, _ = adapter._contract_entries(expanded)
        self.assertEqual(len(updated), 142)
        self.assertEqual(updated["grabowski_chronik_outbox_release"],
                         adapter.SITE_RELATIVE + "/grabowski_chronik_outbox_release.py")
        for name in helpers:
            self.assertEqual(modules[name], adapter.SITE_RELATIVE + "/" + name + ".py")

        for index, replacement in (
            (0, {"module": "module_0", "source": "tools/module_0.py"}),
            (136, {"module": helpers[0], "source": "tools/external_review_plain.py"}),
            (136, {"module": helpers[0], "source": "src/pr_review_gate.py"}),
            (136, {"module": "unrelated", "source": "src/unrelated.py"}),
            (136, {"module": "module_0", "source": "src/module_0.py"}),
        ):
            with self.subTest(replacement=replacement):
                altered = deepcopy(contract)
                altered["supporting_sources"][index] = replacement
                with self.assertRaises(ValueError):
                    adapter._contract_entries(altered)

    def test_verified_entrypoint_contract_is_exposed_and_mismatch_is_rejected(self):
        import hashlib
        import importlib.util
        import json
        import platform
        import sys
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch

        spec = importlib.util.spec_from_file_location(
            "grabowski_nixos_integrity_under_test",
            MODULES / "grabowski-nixos-integrity.py",
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        adapter = importlib.util.module_from_spec(spec)
        with patch.object(sys, "dont_write_bytecode", True):
            spec.loader.exec_module(adapter)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            module_relative = adapter.REQUIRED_MODULE
            module_path = root / module_relative
            module_path.parent.mkdir(parents=True)
            module_bytes = b"synthetic immutable module bytes"
            module_path.write_bytes(module_bytes)
            wrapper = root / "bin/grabowski-operator"
            wrapper.parent.mkdir(parents=True)
            wrapper.write_bytes(b"synthetic wrapper")
            contract_bytes = b'{"kind":"synthetic pinned entrypoint contract"}'
            contract = json.loads(contract_bytes)
            digest = hashlib.sha256(contract_bytes).hexdigest()
            pinned_lock = b"synthetic pinned lock"
            agent_sha = "a" * 64
            release_bytes = json.dumps({
                "release_id": adapter.PINNED_RELEASE,
                "source_revision": adapter.PINNED_REVISION,
                "runtime_lock_sha256": adapter.PINNED_LOCK_SHA256,
                "entrypoint": "bin/grabowski-operator",
            }).encode()
            doc = {
                "schema_version": 1,
                "kind": "grabowski-nixos-immutable-runtime-integrity",
                "release_id": adapter.PINNED_RELEASE,
                "repo_head": adapter.PINNED_REVISION,
                "runtime_lock_sha256": adapter.PINNED_LOCK_SHA256,
                "entrypoint_contract_sha256": digest,
                "entrypoint_contract": contract,
                "module_sha256s": {"grabowski_mcp": hashlib.sha256(module_bytes).hexdigest()},
                "runtime_asset_sha256s": {},
                "agent_instructions_sha256": agent_sha,
                "python_executable": str(Path("/proc/self/exe").resolve(strict=True)),
                "python_version": platform.python_version(),
                "python_implementation": platform.python_implementation(),
            }
            for matches in (True, False):
                with self.subTest(contract_matches=matches):
                    current_doc = dict(doc)
                    if not matches:
                        current_doc["entrypoint_contract_sha256"] = "0" * 64
                    files = {
                        adapter.MANIFEST_RELATIVE: json.dumps(current_doc).encode(),
                        adapter.CONTRACT_RELATIVE: contract_bytes,
                        adapter.LOCK_RELATIVE: pinned_lock,
                        adapter.RELEASE_RELATIVE: release_bytes,
                        module_relative: module_bytes,
                    }

                    def fixture_hash(payload):
                        if payload == pinned_lock:
                            return adapter.PINNED_LOCK_SHA256
                        return hashlib.sha256(payload).hexdigest()

                    with (
                        patch.object(adapter, "store_root", return_value=root),
                        patch.object(adapter, "_read", side_effect=lambda _root, path, **_kw: files[path]),
                        patch.object(adapter, "_sha", side_effect=fixture_hash),
                        patch.object(adapter, "_contract_entries", return_value=({"grabowski_mcp": module_relative}, {})),
                        patch.object(adapter.importlib.util, "find_spec", return_value=SimpleNamespace(origin=str(module_path))),
                        # Model the trusted direct interpreter, not a Nix python.withPackages shim.
                        patch.object(adapter.sys, "executable", str(Path("/proc/self/exe").resolve(strict=True))),
                    ):
                        result = adapter.deployment_metadata(
                            module_path, expected_agent_sha256=agent_sha
                        )
                    if matches:
                        self.assertEqual(result["completion_status"], "complete")
                        self.assertTrue(result["provenance_valid"])
                        self.assertEqual(result["entrypoint_contract_sha256"], digest)
                        self.assertIs(result["entrypoint_contract_identity_valid"], True)

                        # In the installed pinned Nix runtime, run the unchanged
                        # durable-result consumer rather than duplicating its gate.
                        # Source-only CI lacks this separately built runtime.
                        try:
                            import grabowski_mcp as pinned_consumer
                        except ImportError:
                            pinned_consumer = None
                        if pinned_consumer is not None:
                            serving = {
                                "matches_deployed_manifest": True,
                                "process_release_id": adapter.PINNED_RELEASE,
                                "process_repo_head": adapter.PINNED_REVISION,
                            }
                            with (
                                patch.object(pinned_consumer, "_deployment_metadata", return_value=result),
                                patch.object(pinned_consumer.grabowski_serving_process, "identity", return_value=serving),
                            ):
                                binding, blocker = pinned_consumer._grip_result_readback_runtime_preflight()
                            self.assertIsNone(blocker)
                            self.assertEqual(binding["entrypoint_contract_sha256"], digest)
                    else:
                        self.assertEqual(result["completion_status"], "incomplete")
                        self.assertIs(result["entrypoint_contract_identity_valid"], False)
                        self.assertIsNone(result["entrypoint_contract_sha256"])

if __name__ == "__main__":
    unittest.main()
