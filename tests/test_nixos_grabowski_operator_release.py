"""Exercise the native profile transaction without privileged production effects."""
from __future__ import annotations

import importlib.util
import hashlib
import json
import os
import stat
from contextlib import ExitStack, nullcontext, redirect_stderr
from io import StringIO
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "nixos/system/modules/grabowski-operator-release.py"
# Production imports the same helper from the root-owned immutable recipe.
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("native_operator_release", SOURCE)
assert spec is not None and spec.loader is not None
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class NativeReleaseTests(unittest.TestCase):
    def setUp(self):
        # Never observe the host's real veto, even when testing on a held host.
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        fake = patch.object(release, "RESTART_HOLD", Path(temp.name) / "hold")
        fake.start()
        self.addCleanup(fake.stop)

    def test_restart_hold_is_serialized_idempotent_and_does_not_activate(self):
        guard = release.RESTART_HOLD
        original = Path.lstat
        def owned(path):
            info = original(path)
            return SimpleNamespace(st_mode=info.st_mode, st_uid=0)
        with ExitStack() as stack:
            stack.enter_context(patch.object(Path, "lstat", owned))
            stack.enter_context(patch.object(release, "trial_pending", return_value=False))
            lock = stack.enter_context(patch.object(release, "activation_lock",
                                                    side_effect=lambda: nullcontext(123)))
            manager = stack.enter_context(patch.object(release, "manager"))
            for hold in (True, True, False, False):
                result = release.set_restart_hold(hold)
                self.assertEqual(result["status"], "restart_held" if hold else "restart_hold_removed")
                self.assertEqual(guard.is_dir(), hold)
            self.assertEqual(lock.call_count, 4)
            manager.assert_not_called()

    def test_busy_or_unreconciled_trial_cannot_acknowledge_hold(self):
        with patch.object(release, "activation_lock", side_effect=BlockingIOError):
            with self.assertRaises(BlockingIOError):
                release.set_restart_hold(True)
        with patch.object(release, "activation_lock", return_value=nullcontext(123)), \
                patch.object(release, "trial_pending", return_value=True):
            with self.assertRaises(RuntimeError):
                release.set_restart_hold(True)
        self.assertFalse(release.restart_held())

    def test_invalid_hold_is_not_an_authorization(self):
        release.RESTART_HOLD.symlink_to("missing")
        with self.assertRaises(ValueError):
            release.activate({}, "update-auto")

    def test_hold_defers_repeated_timer_and_direct_updates(self):
        with ExitStack() as stack:
            stack.enter_context(patch.object(release, "restart_held", return_value=True))
            stack.enter_context(patch.object(release.os, "geteuid", return_value=1000))
            stack.enter_context(patch.object(release, "committed_package", return_value=Path("/pkg")))
            stack.enter_context(patch.object(release, "trial_dropin_pending", return_value=False))
            stack.enter_context(patch.object(release, "assert_serving"))
            execute = stack.enter_context(patch.object(release.os, "execve"))
            prepare = stack.enter_context(patch.object(release, "expected_package"))
            for _ in range(2):
                with self.assertRaises(SystemExit) as result:
                    release.active_command({}, "app-release")
                self.assertEqual(result.exception.code, 75)
            for mode in ("update-auto", "update", "rollback"):
                self.assertEqual(release.activate({}, mode)["status"], "restart_held")
            prepare.assert_not_called()
            execute.assert_not_called()

    def test_root_cli_distinguishes_skipped_from_completed_trial(self):
        # systemctl start waits for this oneshot. Returning 0 for a veto
        # would record a completed release task for the pending package.
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            store = Path(temp).resolve()
            recipe = store / "recipe"
            recipe.mkdir()
            config = store / "config"
            config.write_text(json.dumps({"recipe": str(recipe)}))
            stack.enter_context(patch.object(release, "STORE", store))
            stack.enter_context(patch.object(release, "trusted_regular", return_value=config.read_bytes()))
            stack.enter_context(patch.object(release, "trusted_directory"))
            stack.enter_context(patch.object(release.os, "geteuid", return_value=0))
            stack.enter_context(patch.object(sys, "path", list(sys.path)))
            stack.enter_context(patch("builtins.print"))
            activate = stack.enter_context(patch.object(release, "activate"))
            for mode in ("update-auto", "update", "rollback"):
                with self.subTest(mode=mode), patch.object(sys, "argv", ["release", str(config), mode]):
                    activate.return_value = {"status": "restart_held"}
                    self.assertEqual(release.main(), 75)
                    activate.return_value = {"status": "activated"}
                    self.assertEqual(release.main(), 0)
            with patch.object(sys, "argv", ["release", str(config), "hold"]), \
                    patch.object(release, "set_restart_hold", return_value={"status": "restart_held"}):
                self.assertEqual(release.main(), 0)

    def test_queued_job_rechecks_under_lock_before_any_trial_effect(self):
        for mode in ("update-auto", "update", "rollback"):
            with self.subTest(mode=mode), ExitStack() as stack:
                for name, value in {
                    "invocation_id": "a" * 32, "system_state": "running",
                    "application_system": {}, "profile_state": None,
                    "expected_package": Path("/prepared"), "activation_lock": nullcontext(123),
                }.items():
                    stack.enter_context(patch.object(release, name, return_value=value))
                stack.enter_context(patch.object(release, "restart_held", side_effect=[False, True]))
                trial = stack.enter_context(patch.object(release, "reconcile_trial"))
                manager = stack.enter_context(patch.object(release, "manager"))
                self.assertEqual(release.activate({}, mode)["status"], "restart_held")
                trial.assert_not_called()
                manager.assert_not_called()

    def fixture_package(self, store, short, lock="a" * 64, contract_data=None):
        revision = short + "0" * 32
        if contract_data is None:
            contract_data = {"schema_version": 4, "mode": "module", "module": "grabowski_operator",
                             "source": "src/grabowski_runtime.py", "expected_tools": ["one"],
                             "supporting_sources": [{"module": "grabowski_tasks", "source": "src/grabowski_tasks.py"}]}
        raw = json.dumps(contract_data, sort_keys=True)
        contract = hashlib.sha256(raw.encode()).hexdigest()
        package = store / ("0" * 32 + "-grabowski-operator-" + short)
        rid = f"{short}-nixos-lock{lock[:12]}-contract{contract[:12]}"
        meta = {"schema_version": 1, "source_revision": revision,
                "release_id": rid, "runtime_lock_sha256": lock,
                "entrypoint": "bin/grabowski-operator", "transport": "streamable-http",
                "host": "127.0.0.1", "port": 18181}
        manifest = {"schema_version": 1, "kind": "grabowski-nixos-immutable-runtime-integrity",
                    "release_id": rid, "repo_head": revision,
                    "runtime_lock_sha256": lock, "entrypoint_contract_sha256": contract,
                    "entrypoint_contract": contract_data}
        for relative, content in ((release.MANIFEST, json.dumps(manifest)),
                                  (release.RELEASE, json.dumps(meta)),
                                  (release.CONTRACT, raw),
                                  (release.SCHEMA, "schema = 1\n")):
            path = package / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        return package

    def test_expected_package_validates_nix_path_info_before_compatibility(self):
        revision = "a" * 40
        package = Path("/nix/store/candidate")
        drv = "/nix/store/candidate.drv"
        config = {"base": "/nix/store/base", "recipe": "/recipe",
                  "nix": "/bin/nix", "ca_file": "/ca"}
        pin = SimpleNamespace(
            OPERATOR_SITES={"operator.nix": None}, OPERATOR="operator.nix",
            read_pin=lambda files: SimpleNamespace(revision=revision),
            download_archive=lambda rev: b"archive",
            prepare_operator=lambda files, *args: files,
        )
        verified = {"deriver": drv, "ultimate": True}
        cases = (
            ({str(package): None}, False),  # Nix 2.35.6 unrealized output
            ({}, False),
            (None, False),
            ([], False),
            ({str(package): []}, False),
            ({str(package): {}}, False),
            ({str(package): {"deriver": "/other.drv", "ultimate": True}}, False),
            ({str(package): {"deriver": drv, "ultimate": False}}, False),
            ({str(package): {"deriver": drv, "ultimate": 1}}, False),
            ({str(package): verified}, True),
        )
        for info, valid in cases:
            with self.subTest(info=info), \
                 patch.dict(sys.modules, {"grabowski_source_pin": pin}), \
                 patch.object(release, "trusted_regular", return_value=b"recipe"), \
                 patch.object(release, "observe_main", return_value=revision), \
                 patch.object(release, "run",
                              side_effect=[str(package), drv, json.dumps(info)]), \
                 patch.object(release, "compatible",
                              return_value={"revision": revision}) as compatible:
                if valid:
                    self.assertEqual(release.expected_package(config), package)
                    compatible.assert_called_once_with(package, Path(config["base"]))
                else:
                    with self.assertRaisesRegex(release.ReleaseRealizationError,
                                                "expected local Nix derivation is not realized"):
                        release.expected_package(config)
                    compatible.assert_not_called()

    def test_desired_package_observation_has_no_realization_or_activation(self):
        revision = "a" * 40
        package = "/nix/store/" + "b" * 32 + "-grabowski-operator-" + revision[:8]
        drv = "/nix/store/" + "c" * 32 + "-grabowski-operator-" + revision[:8] + ".drv"
        config = {"base": "/nix/store/base", "recipe": "/recipe",
                  "nix": "/bin/nix", "ca_file": "/ca"}
        pin = SimpleNamespace(
            OPERATOR_SITES={"operator.nix": None}, OPERATOR="operator.nix",
            read_pin=lambda files: SimpleNamespace(revision=revision),
            download_archive=lambda rev: b"archive",
            prepare_operator=lambda files, *args: files,
        )
        with patch.dict(sys.modules, {"grabowski_source_pin": pin}), \
             patch.object(release, "trusted_regular", return_value=b"recipe"), \
             patch.object(release, "observe_main", return_value=revision), \
             patch.object(release, "run", side_effect=[package, drv]) as run, \
             patch.object(release, "compatible") as compatible:
            result = release.expected_package(config, observe_only=True)
            self.assertEqual(result["package_path"], package)
            self.assertEqual(result["deriver"], drv)
            self.assertEqual(result["operator_revision"], revision)
            self.assertFalse(result["activation_authorized"])
            self.assertEqual(run.call_count, 2)
            self.assertTrue(all("eval" in call.args[1] for call in run.call_args_list))
            compatible.assert_not_called()

    def test_observer_failure_logs_only_fixed_diagnostics(self):
        for output, expected in (
            (b'{"state":"failed","error_type":"ClientSnapshotError"}', "snapshot-verification"),
            (b'{"state":"failed","error_type":"SensitiveProviderMessage"}', "unclassified"),
            (b'{"state":"failed","error_type":"RuntimeError","detail":"private-value"}', "unavailable"),
            (b'private-value', "unavailable"),
            (b"x" * 4097, "unavailable"),
            (b"[" * 1500 + b"]" * 1500, "unavailable"),
            (b'{"state":"failed","error_type":[]}', "unavailable"),
        ):
            with self.subTest(expected=expected), redirect_stderr(StringIO()) as log:
                result = subprocess.CompletedProcess(["systemd-run"], 1, output, b"private-stderr")
                with patch.object(release.subprocess, "run", return_value=result):
                    with self.assertRaises(RuntimeError):
                        release.run({}, ["systemd-run"], snapshot_observer=True)
                self.assertEqual(log.getvalue(), "Grabowski signed health observer failed: " + expected + "\n")

    def test_boot_observer_rejection_is_exact_private_and_still_fatal(self):
        message = b"nixos day2 activation error: boot state lacks a matching native staging receipt\n"
        for phase, code, error, expected in (
            ("boot-observer", 1, message, "staging-missing"),
            ("boot-observer", 1, message + b"private", "nonzero-exit"),
            ("boot-observer", 2, message, "nonzero-exit"),
            ("protected-main", 1, message, "nonzero-exit"),
        ):
            result = subprocess.CompletedProcess(["private"], code, b"private", error)
            with self.subTest(phase=phase, code=code, expected=expected), redirect_stderr(StringIO()) as log:
                with patch.object(release.subprocess, "run", return_value=result) as invoke:
                    with self.assertRaises(RuntimeError):
                        release.run({}, ["private"], phase=phase)
                    invoke.assert_called_once()
                self.assertEqual(log.getvalue(), f"Grabowski release failed: phase={phase} cause={expected}\n")

    def test_command_timeout_reports_actual_budget_once_and_preserves_exception(self):
        failure = subprocess.TimeoutExpired(["private"], 60, stderr=b"private")
        with redirect_stderr(StringIO()) as log, patch.object(release.subprocess, "run", side_effect=failure) as call:
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                release.observe_main({"git": "/private/git"}, {})
            self.assertIs(caught.exception, failure)
            call.assert_called_once()
            self.assertEqual(call.call_args.kwargs["timeout"], 60)
            self.assertEqual(log.getvalue(), "Grabowski release failed: phase=protected-main cause=timeout limit_s=60\n")

    def test_release_launch_and_output_bounds_do_not_disclose_command(self):
        with redirect_stderr(StringIO()) as log:
            with patch.object(release.subprocess, "run", side_effect=OSError("private")):
                with self.assertRaises(OSError):
                    release.run({}, ["private"], phase="nix-output")
            oversized = subprocess.CompletedProcess(["private"], 0, b"x" * (1024 * 1024 + 1), b"private")
            with patch.object(release.subprocess, "run", return_value=oversized):
                with self.assertRaises(RuntimeError):
                    release.run({}, ["private"], phase="nix-path-info")
                with self.assertRaises(RuntimeError):
                    release.run({}, ["private"], phase="untrusted")
            self.assertEqual(log.getvalue().splitlines(), [
                "Grabowski release failed: phase=nix-output cause=launch-error",
                "Grabowski release failed: phase=nix-path-info cause=output-limit",
            ])

    def test_generic_command_failure_does_not_log_observer_diagnostic(self):
        result = subprocess.CompletedProcess(["systemctl"], 1, b'private-value', b'private-stderr')
        with redirect_stderr(StringIO()) as log, patch.object(release.subprocess, "run", return_value=result):
            with self.assertRaises(RuntimeError):
                release.run({}, ["systemctl"])
        self.assertEqual(log.getvalue(), "")

    def test_health_logs_fixed_phase_without_exception_details(self):
        package = Path("/nix/store/package")
        config = {"base": str(package), "curl": "/bin/curl", "systemd_run": "/bin/systemd-run", "snapshot": "/snapshot"}
        cases = [
            ("serving-before", [RuntimeError("private-value")], [], []),
            ("package-identity", [None], [ValueError("private-value")], []),
            ("listener", [None], [{"release_id": "test"}], [RuntimeError("private-value")]),
            ("signed-observer", [None], [{"release_id": "test"}], ["", RuntimeError("private-value")]),
            ("observer-result", [None], [{"release_id": "test"}], ["", '{"state":"failed"}']),
            ("serving-after", [None, RuntimeError("private-value")], [{"release_id": "test"}],
             ["", '{"state":"renewed","schema_contract_matches":true}']),
        ]
        for phase, serving, compatible, commands in cases:
            with self.subTest(phase=phase), redirect_stderr(StringIO()) as log, \
                 patch.object(release, "assert_serving", side_effect=serving), \
                 patch.object(release, "compatible", side_effect=compatible), \
                 patch.object(release, "manager", return_value="grabowski-operator-release@update.service"), \
                 patch.object(release, "run", side_effect=commands):
                with self.assertRaises((RuntimeError, ValueError)):
                    release.health(config, package)
                self.assertEqual(log.getvalue(), "Grabowski native application health failed: phase=" + phase + "\n")

    def test_health_observer_uses_native_unprivileged_service(self):
        package = Path("/nix/store/candidate")
        config = {"base": "/nix/store/base", "curl": "/bin/curl",
                  "systemd_run": "/bin/systemd-run", "snapshot": "/snapshot"}
        for mode in ("update", "rollback"):
            owner = f"grabowski-operator-release@{mode}.service"
            with self.subTest(mode=mode), \
                 patch.object(release, "assert_serving") as serving, \
                 patch.object(release, "compatible", return_value={"release_id": "candidate-id"}), \
                 patch.object(release, "manager", return_value=owner) as manager, \
                 patch.object(release, "run", side_effect=["", '{"state":"renewed","schema_contract_matches":true}']) as run:
                release.health(config, package)
                manager.assert_called_once_with(config, "whoami", str(os.getpid()))
                self.assertEqual(serving.call_count, 2)
                args, kwargs = run.call_args
                argv = args[1]
                self.assertEqual(argv[0], "/bin/systemd-run")
                for flag in ("--system", "--wait", "--collect", "--pipe", "--uid=alex",
                             "--property=PartOf=" + owner, "--property=Type=exec",
                             "--property=RuntimeMaxSec=90s", "--property=JobTimeoutSec=15s",
                             "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
                             "--property=ProtectSystem=strict", "--property=PrivateTmp=yes",
                             "--property=ReadWritePaths=/run /home/alex/.local/state/grabowski",
                             "--setenv=HOME=/home/alex", "--setenv=XDG_RUNTIME_DIR=/run/user/1000",
                             "--setenv=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"):
                    self.assertIn(flag, argv)
                self.assertEqual(argv[argv.index("--")+1:],
                                 [str(package / "bin/python3"), "-I", "-B", "/snapshot",
                                  "--expected-release-id", "candidate-id", "--runtime-manifest",
                                  str(package / release.MANIFEST), "--health-only"])
                self.assertEqual(kwargs, {"timeout": 120, "snapshot_observer": True})

    def test_health_rejects_foreign_observer_owner(self):
        package = Path("/nix/store/candidate")
        config = {"base": "/nix/store/base", "curl": "/bin/curl",
                  "systemd_run": "/bin/systemd-run", "snapshot": "/snapshot"}
        with redirect_stderr(StringIO()), patch.object(release, "assert_serving"), \
             patch.object(release, "compatible", return_value={"release_id": "candidate-id"}), \
             patch.object(release, "manager", return_value="foreign.service"), \
             patch.object(release, "run", return_value="") as run:
            with self.assertRaisesRegex(RuntimeError, "owning release unit"):
                release.health(config, package)
            self.assertEqual(run.call_count, 1)

    def test_application_abi_is_not_release_revision(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory)
            base = self.fixture_package(store, "01234567")
            target = self.fixture_package(store, "89abcdef")
            self.assertEqual(release.compatible(target, base, store=store, uid=base.stat().st_uid)["revision"],
                             "89abcdef" + "0" * 32)
            (target / release.SCHEMA).write_text("schema = 2\n")
            with self.assertRaisesRegex(ValueError, "system-owned runtime ABI"):
                release.compatible(target, base, store=store, uid=base.stat().st_uid)

    def test_real_additive_contract_acceptance_preserves_exact_release_and_boot_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory)
            base = self.fixture_package(store, "01234567")
            contract = json.loads((base / release.CONTRACT).read_text())
            contract["supporting_sources"].append({"module": "grabowski_chronik_outbox_release",
                                                   "source": "src/grabowski_chronik_outbox_release.py"})
            target = self.fixture_package(store, "89abcdef", contract_data=contract)
            uid = base.stat().st_uid
            identity = release.compatible(target, base, store=store, uid=uid)
            self.assertNotEqual(identity["abi"][1], release.package_identity(base, store=store, uid=uid)["abi"][1])
            self.assertEqual(identity["revision"], "89abcdef" + "0" * 32)
            with self.assertRaisesRegex(ValueError, "system-owned runtime ABI"):
                release.compatible(target, base, store=store, uid=uid, exact_contract=True)
            contract["expected_tools"].append("new")
            incompatible = self.fixture_package(store, "fedcba98", contract_data=contract)
            with self.assertRaisesRegex(ValueError, "system-owned runtime ABI"):
                release.compatible(incompatible, base, store=store, uid=uid)
            (target / release.CONTRACT).write_text("{}")
            with self.assertRaisesRegex(ValueError, "entrypoint contract binding"):
                release.compatible(target, base, store=store, uid=uid)

    def test_profile_only_selects_owner_controlled_native_generations(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            uid = parent.stat().st_uid
            profile = parent / "grabowski-operator"
            self.assertIsNone(release.profile_state(profile, uid=uid))
            first = parent / "grabowski-operator-1-link"
            second = parent / "grabowski-operator-2-link"
            first.symlink_to("/nix/store/first")
            second.symlink_to("/nix/store/second")
            profile.symlink_to(second.name)
            self.assertEqual(release.profile_state(profile, uid=uid), (2, Path("/nix/store/second")))
            self.assertEqual(release.previous_generation(profile, 2, uid=uid), (1, Path("/nix/store/first")))
            profile.unlink()
            profile.symlink_to("/tmp/foreign")
            with self.assertRaises(ValueError):
                release.profile_state(profile, uid=uid)

    def test_dropin_retains_exact_rootbroker_peer_and_ingress_rebind(self):
        package = Path("/nix/store/" + "0" * 32 + "-grabowski-operator-01234567")
        result = release.dropin(package, Path("/nix/store/rebind.py"), invocation="a" * 32)
        self.assertIn(f"ExecStart=\nExecStart={package}/bin/grabowski-operator\n", result)
        self.assertIn(f"ExecStartPost=\nExecStartPost={package}/bin/python3 -I -B", result)
        with self.assertRaises(ValueError):
            release.dropin(Path("/tmp/foreign"), Path("/nix/store/rebind.py"))

    def test_dropin_directory_traversable_under_release_umask(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "unit.d" / "trial.conf"
            real_fstat = os.fstat

            class RootOwnedStat:
                def __init__(self, fd):
                    self._stat = real_fstat(fd)

                st_uid = 0

                def __getattr__(self, name):
                    return getattr(self._stat, name)

            previous = os.umask(0o077)
            try:
                with patch.object(release.os, "fstat", RootOwnedStat):
                    release.write_dropin(path, "[Service]\n")
                    self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o755)
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
                    path.unlink()
                    path.parent.chmod(0o700)
                    release.write_dropin(path, "[Service]\n")
                    self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o755)
            finally:
                os.umask(previous)

    def test_dropin_refuses_writable_or_symlink_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            writable = parent / "writable"
            writable.mkdir()
            writable.chmod(0o777)
            with self.assertRaises(ValueError):
                release.write_dropin(writable / "trial.conf", "[Service]\n")
            link = parent / "link"
            link.symlink_to(writable, target_is_directory=True)
            with self.assertRaises(OSError):
                release.write_dropin(link / "trial.conf", "[Service]\n")
            self.assertFalse((writable / "trial.conf").exists())

    def transaction(self, *, reject=False, rollback=False, automatic=False, post_commit_reject=False, existing_candidate=False, failed_operator=False, same_candidate=False, staged=False, testboot=False, reject_staged=False, drift_after_health=False):
        serving = Path("/nix/store/" + "0" * 32 + "-grabowski-operator-01234567")
        candidate = Path("/nix/store/" + "1" * 32 + "-grabowski-operator-89abcdef")
        if same_candidate:
            candidate = serving
        system = {"boot_state": {"current": "/nix/store/system",
                                 "profile": "/nix/store/system", "approved": "/nix/store/system"}}
        if staged:
            system["boot_state"]["profile"] = "/nix/store/staged-system"
        if testboot:
            system["boot_state"]["current"] = system["boot_state"]["profile"] = "/nix/store/testboot-system"
        config = {"base": str(serving), "rebind": "/nix/store/rebind.py"}
        events = []
        profile = [(2, serving)]
        generations = {2: serving, **({3: candidate} if existing_candidate else {})}
        def profile_command(config, *args, **kwargs):
            events.append(("profile", args))
            if args[0] == "--set":
                profile[0] = (3, candidate)
                generations[3] = candidate
            elif args[0] == "--delete-generations":
                for number in args[1:]:
                    generations.pop(int(number), None)
            elif args[0] == "--switch-generation":
                profile[0] = (2, serving) if args[1] == "2" else (1, candidate)
        def assert_serving(config, package):
            if failed_operator and package == serving:
                raise RuntimeError("previous operator is failed")
            if post_commit_reject and package == candidate and profile[0] == (3, candidate):
                raise RuntimeError("post-commit verification rejected")
        def health(config, package):
            events.append(("health", package))
            if same_candidate:
                assert_serving(config, package)
            if reject and package == candidate:
                raise RuntimeError("trial rejected")
        def observe_system():
            if drift_after_health and ("health", candidate) in events:
                return dict(system, boot_state=dict(system["boot_state"], profile="/nix/store/drift"))
            return system
        def check_staged(package, snapshot):
            self.assertEqual(snapshot, system)
            if staged or testboot:
                events.append(("staged-abi", package))
                if reject_staged:
                    raise ValueError("incompatible next boot ABI")
        with tempfile.TemporaryDirectory() as temp:
            with ExitStack() as stack:
                mocks = {
                    "invocation_id": lambda: "a" * 32,
                    "activation_lock": lambda: events.append(("lock",)) or nullcontext(123),
                    "application_system": observe_system,
                    "require_next_boot_compatibility": check_staged,
                    "system_state": lambda c: "running",
                    "trial_action": lambda c: "restart" if failed_operator else "try-restart",
                    "selected_package": lambda c: serving,
                    "committed_package": lambda c: serving,
                    "assert_serving": assert_serving,
                    "profile_state": lambda: profile[0],
                    "native_generations": lambda p: dict(generations),
                    "expected_package": lambda c: events.append(("prepare",)) or candidate,
                    "previous_generation": lambda *a: (1, candidate),
                    "compatible": lambda *a: {},
                    "pin_trial_candidate": lambda *a: events.append(("pin", a[1])),
                    "release_trial_pin": lambda: events.append(("unpin",)),
                    "write_dropin": lambda *a: events.append(("trial",)),
                    "remove_trial": lambda *a: True,
                    "profile_command": profile_command,
                    "manager": lambda c, *args, **kw: "active" if args[0] == "show" else events.append(("manager", args)),
                    "health": health,
                }
                stack.enter_context(patch.object(release, "TRIAL", Path(temp) / "trial"))
                stack.enter_context(patch.object(release, "TRIAL_GC_ROOT", Path(temp) / "pin"))
                for name, effect in mocks.items():
                    stack.enter_context(patch.object(release, name, side_effect=effect))
                if same_candidate and failed_operator:
                    with self.assertRaisesRegex(RuntimeError, "previous operator is failed"):
                        release.activate(config, "rollback" if rollback else "update")
                elif reject_staged:
                    with self.assertRaisesRegex(ValueError, "incompatible next boot ABI"):
                        release.activate(config, "update")
                elif reject or post_commit_reject or drift_after_health:
                    message = ("trial rejected" if reject else "post-commit verification rejected"
                               if post_commit_reject else "system generation changed during application trial")
                    with self.assertRaisesRegex(RuntimeError, message):
                        release.activate(config, "update")
                else:
                    result = release.activate(config, "rollback" if rollback else "update-auto" if automatic else "update")
                    self.assertEqual(result["status"], "already_current" if same_candidate else "activated")
                    if not same_candidate:
                        self.assertFalse(result["system_generation_changed"])
        return events, profile[0], serving, candidate

    def test_automatic_update_holds_rolled_back_profile_before_prepare(self):
        old = Path("/nix/store/old")
        new = Path("/nix/store/new")
        with ExitStack() as stack:
            for name, value in {
                "invocation_id": "a" * 32, "system_state": "running",
                "application_system": {}, "profile_state": (2, old),
                "native_generations": {2: old, 3: new},
            }.items():
                stack.enter_context(patch.object(release, name, return_value=value))
            prepare = stack.enter_context(patch.object(release, "expected_package"))
            lock = stack.enter_context(patch.object(release, "activation_lock"))
            result = release.activate({}, "update-auto")
            self.assertEqual(result["status"], "rollback_held")
            prepare.assert_not_called()
            lock.assert_not_called()

    def test_queued_automatic_update_cannot_overtake_rollback_under_lock(self):
        old = Path("/nix/store/old")
        new = Path("/nix/store/new")
        candidate = Path("/nix/store/next")
        with ExitStack() as stack:
            for name, value in {
                "invocation_id": "a" * 32, "system_state": "running",
                "application_system": {}, "native_generations": {2: old, 3: new},
                "expected_package": candidate, "activation_lock": nullcontext(123),
            }.items():
                stack.enter_context(patch.object(release, name, return_value=value))
            stack.enter_context(patch.object(release, "profile_state",
                                             side_effect=[(3, new), (2, old)]))
            trial = stack.enter_context(patch.object(release, "reconcile_trial"))
            change = stack.enter_context(patch.object(release, "profile_command"))
            result = release.activate({}, "update-auto")
            self.assertEqual(result["status"], "rollback_held")
            trial.assert_not_called()
            change.assert_not_called()

    def test_automatic_update_without_forward_history_uses_existing_transaction(self):
        # The existing transaction fixture exercises the complete healthy
        # trial and profile commit path, not a second automatic implementation.
        events, current, old, new = self.transaction(automatic=True)
        self.assertIn(("health", new), events)
        self.assertEqual(current, (3, new))

    def test_application_system_uses_running_closure_not_approved_or_staged_code(self):
        booted = Path("/nix/store/" + "a" * 32 + "-nixos-system-heim-pc-26.11")
        snapshot = {"boot_id": "boot", "boot_state": {"current": str(booted)}}
        with patch.object(Path, "resolve", autospec=True, return_value=booted) as resolve, \
             patch.object(release, "run", return_value=json.dumps(snapshot)) as run:
            self.assertEqual(release.application_system(), snapshot)
            self.assertEqual([str(call.args[0]) for call in resolve.call_args_list],
                             ["/run/current-system", "/run/booted-system"])
            run.assert_called_once_with({}, [str(booted / "sw/bin/heim-pc-nixos-activation-executor"),
                                             "observe-application-release"], timeout=120, phase="boot-observer")
            run.reset_mock()
            resolve.side_effect = [booted, Path("/nix/store/foreign")]
            with self.assertRaisesRegex(ValueError, "reconciled booted system"):
                release.application_system()
            run.assert_not_called()

    def test_only_shared_immutable_generator_permits_additive_comparison(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Path(temp)
            current, staged = store / "current", store / "staged"
            system = {"boot_state": {"current": str(current), "profile": str(staged),
                                     "approved": str(current)}}
            fallback = Path("/nix/store/" + "2" * 32 + "-grabowski-operator-01234567")
            unit = staged / "etc/systemd/system/grabowski-operator.service"
            unit.parent.mkdir(parents=True)
            unit.write_text(f"ExecStart={fallback}/bin/grabowski-operator\n")
            name = "etc/systemd/system-generators/grabowski-native-release"
            checker = store / ("a" * 32 + "-grabowski-native-release-generator")
            checker.touch()
            for closure in (current, staged):
                (closure / name).parent.mkdir(parents=True)
                (closure / name).symlink_to(checker)
            candidate = store / "candidate"
            with patch.object(release, "STORE", store), \
                 patch.object(release, "trusted_regular", side_effect=lambda path: path.read_bytes()), \
                 patch.object(release, "compatible") as compatible:
                release.require_next_boot_compatibility(candidate, system)
                compatible.assert_called_once_with(candidate, fallback, exact_contract=False)
                compatible.reset_mock()
                system["boot_state"].update(profile=str(current), approved=str(staged))
                compatible.side_effect = ValueError("incompatible ABI")
                with self.assertRaisesRegex(ValueError, "incompatible ABI"):
                    release.require_next_boot_compatibility(candidate, system)
                compatible.assert_called_once_with(candidate, fallback, exact_contract=False)
                compatible.reset_mock(side_effect=True)
                different = store / ("b" * 32 + "-grabowski-native-release-generator")
                different.touch()
                (staged / name).unlink()
                (staged / name).symlink_to(different)
                release.require_next_boot_compatibility(candidate, system)
                compatible.assert_called_once_with(candidate, fallback, exact_contract=True)

    def test_staged_system_uses_immutable_fallback_for_abi_check(self):
        candidate = Path("/nix/store/" + "1" * 32 + "-grabowski-operator-89abcdef")
        fallback = Path("/nix/store/" + "2" * 32 + "-grabowski-operator-01234567")
        with tempfile.TemporaryDirectory() as temp:
            store = Path(temp)
            staged = store / "staged-system"
            unit = staged / "etc/systemd/system/grabowski-operator.service"
            unit.parent.mkdir(parents=True)
            system = {"boot_state": {"profile": str(staged), "current": "/nix/store/current",
                                     "approved": "/nix/store/current"}}
            valid = f"[Service]\nExecStart={fallback}/bin/grabowski-operator\n"
            with patch.object(release, "STORE", store), \
                 patch.object(release, "trusted_regular", side_effect=lambda path: path.read_bytes()), \
                 patch.object(release, "compatible") as compatible:
                unit.write_text(valid)
                release.require_next_boot_compatibility(candidate, system)
                compatible.assert_called_once_with(candidate, fallback, exact_contract=True)
                # After the OneShot is consumed, the other ABI belongs to the
                # still-pinned Approved fallback, not the running testboot.
                compatible.reset_mock()
                system["boot_state"].update(profile="/nix/store/current", approved=str(staged))
                release.require_next_boot_compatibility(candidate, system)
                compatible.assert_called_once_with(candidate, fallback, exact_contract=True)
                compatible.side_effect = ValueError("incompatible next boot ABI")
                with self.assertRaisesRegex(ValueError, "incompatible next boot ABI"):
                    release.require_next_boot_compatibility(candidate, system)
                compatible.reset_mock()
                unit.write_text(valid + "ExecStart=/untrusted\n")
                with self.assertRaisesRegex(ValueError, "canonical operator fallback"):
                    release.require_next_boot_compatibility(candidate, system)
                compatible.assert_not_called()
                unit.unlink()
                with self.assertRaises(FileNotFoundError):
                    release.require_next_boot_compatibility(candidate, system)

    def test_staged_application_trial_requires_compatible_abi_and_stable_boot_state(self):
        events, state, serving, candidate = self.transaction(staged=True)
        self.assertEqual(state, (3, candidate))
        self.assertLess(events.index(("staged-abi", candidate)), events.index(("pin", candidate)))
        rejected, state, serving, _ = self.transaction(staged=True, reject_staged=True)
        self.assertEqual(state, (2, serving))
        self.assertNotIn("profile", [event[0] for event in rejected])
        self.assertNotIn("trial", [event[0] for event in rejected])
        drifted, state, serving, _ = self.transaction(staged=True, drift_after_health=True)
        self.assertEqual(state, (2, serving))
        self.assertNotIn("profile", [event[0] for event in drifted])
        self.assertEqual(drifted[-2:], [("unpin",), ("health", serving)])

    def test_testboot_application_update_and_rollback_preserve_boot_fallback(self):
        for rollback, expected_generation in ((False, 3), (True, 1)):
            events, state, _, candidate = self.transaction(testboot=True, rollback=rollback)
            self.assertEqual(state, (expected_generation, candidate))
            self.assertLess(events.index(("staged-abi", candidate)), events.index(("pin", candidate)))
        rejected, state, serving, _ = self.transaction(testboot=True, reject_staged=True)
        self.assertEqual(state, (2, serving))
        self.assertNotIn("profile", [event[0] for event in rejected])
        self.assertNotIn("trial", [event[0] for event in rejected])
        drifted, state, serving, _ = self.transaction(testboot=True, drift_after_health=True)
        self.assertEqual(state, (2, serving))
        self.assertNotIn("profile", [event[0] for event in drifted])
        self.assertEqual(drifted[-2:], [("unpin",), ("health", serving)])

    def test_commit_only_after_authenticated_candidate_health(self):
        events, state, serving, candidate = self.transaction()
        self.assertEqual(state, (3, candidate))
        self.assertLess(events.index(("prepare",)), events.index(("lock",)))
        self.assertLess(events.index(("lock",)), events.index(("pin", candidate)))
        self.assertLess(events.index(("pin", candidate)), events.index(("trial",)))
        self.assertLess(events.index(("health", candidate)), events.index(("profile", ("--set", str(candidate)))))

    def test_failed_trial_does_not_change_profile_and_recovers_old_release(self):
        with redirect_stderr(StringIO()) as log:
            events, state, serving, candidate = self.transaction(reject=True)
        self.assertIn("Grabowski native application trial failed: phase=candidate-health", log.getvalue())
        self.assertEqual(state, (2, serving))
        self.assertNotIn("profile", [event[0] for event in events])
        self.assertEqual(events[-2:], [("unpin",), ("health", serving)])

    def test_logging_failure_does_not_prevent_trial_rollback(self):
        class ClosedJournal:
            def write(self, text):
                raise BrokenPipeError("journal unavailable")

        with redirect_stderr(ClosedJournal()):
            events, state, serving, _ = self.transaction(reject=True)
        self.assertEqual(state, (2, serving))
        self.assertEqual(events[-2:], [("unpin",), ("health", serving)])

    def test_failed_commit_removes_new_generation_after_forward_pruning(self):
        for existing in (False, True):
            with self.subTest(existing=existing):
                events, state, serving, candidate = self.transaction(
                    post_commit_reject=True, existing_candidate=existing,
                )
                self.assertEqual(state, (2, serving))
                self.assertIn(("profile", ("--switch-generation", "2")), events)
                self.assertEqual(
                    events.count(("profile", ("--delete-generations", "3"))),
                    2 if existing else 1,
                )

    def test_forward_history_pruned_only_after_healthy_trial(self):
        events, state, serving, candidate = self.transaction(existing_candidate=True)
        self.assertEqual(state, (3, candidate))
        self.assertLess(events.index(("health", candidate)), events.index(("profile", ("--delete-generations", "3"))))
        self.assertLess(events.index(("profile", ("--delete-generations", "3"))), events.index(("profile", ("--set", str(candidate)))))
        rejected, state, serving, _ = self.transaction(existing_candidate=True, reject=True)
        self.assertEqual(state, (2, serving))
        self.assertNotIn("profile", [event[0] for event in rejected])

    def test_rollback_of_failed_operator_can_start_previous_generation(self):
        events, state, serving, candidate = self.transaction(rollback=True, failed_operator=True)
        self.assertEqual(state, (1, candidate))
        self.assertIn(("manager", ("--job-mode=fail", "restart", release.UNIT)), events)
        self.assertLess(events.index(("health", candidate)), events.index(("profile", ("--switch-generation", "1"))))

    def test_current_package_noop_requires_serving_health(self):
        for rollback in (False, True):
            for failed in (False, True):
                with self.subTest(rollback=rollback, failed=failed):
                    events, state, serving, _ = self.transaction(
                        rollback=rollback, failed_operator=failed, same_candidate=True,
                    )
                    self.assertEqual(state, (2, serving))
                    self.assertIn(("health", serving), events)
                    self.assertNotIn("profile", [event[0] for event in events])
                    self.assertNotIn("trial", [event[0] for event in events])

    def test_trial_action_distinguishes_failed_from_deliberate_stop(self):
        for state, substate, action in (
            ("active", "running", "try-restart"),
            ("failed", "failed", "restart"),
            ("activating", "auto-restart", "restart"),
            ("activating", "auto-restart-queued", "restart"),
            ("inactive", "dead", None),
            ("deactivating", "stop-sigterm", None),
            ("activating", "start", None),
        ):
            with self.subTest(state=state, substate=substate):
                with patch.object(release, "manager", return_value=f"ActiveState={state}\nSubState={substate}"):
                    if action is None:
                        with self.assertRaisesRegex(RuntimeError, "deliberately stopped"):
                            release.trial_action({})
                    else:
                        self.assertEqual(release.trial_action({}), action)

    def test_activation_refuses_non_running_system(self):
        with patch.object(release, "invocation_id", return_value="a" * 32), \
             patch.object(release, "activation_lock", return_value=nullcontext(123)), \
             patch.object(release, "system_state", return_value="starting"), \
             patch.object(release, "application_system") as approved:
            with self.assertRaisesRegex(RuntimeError, "running system manager"):
                release.activate({}, "update")
        approved.assert_not_called()

    def test_prepared_update_refuses_concurrent_system_or_profile_change(self):
        base = Path("/nix/store/system")
        candidate = Path("/nix/store/candidate")
        prior = (1, Path("/nix/store/previous"))
        for systems, profiles, error in (
            ([base, Path("/nix/store/other-system")], [prior],
             "system generation changed during application preparation"),
            ([base, base], [prior, (2, candidate)],
             "application profile changed during candidate preparation"),
        ):
            with self.subTest(error=error), ExitStack() as stack:
                stack.enter_context(patch.object(release, "invocation_id", return_value="a" * 32))
                stack.enter_context(patch.object(release, "activation_lock", return_value=nullcontext(123)))
                stack.enter_context(patch.object(release, "system_state", return_value="running"))
                stack.enter_context(patch.object(release, "application_system", side_effect=systems))
                stack.enter_context(patch.object(release, "profile_state", side_effect=profiles))
                stack.enter_context(patch.object(release, "expected_package", return_value=candidate))
                reconcile = stack.enter_context(patch.object(release, "reconcile_trial"))
                profile = stack.enter_context(patch.object(release, "profile_command"))
                with self.assertRaisesRegex(RuntimeError, error):
                    release.activate({}, "update")
                reconcile.assert_not_called()
                profile.assert_not_called()

    def test_interrupted_trial_recovers_committed_profile_before_unpin(self):
        with tempfile.TemporaryDirectory() as directory:
            trial = Path(directory) / "trial"
            pin = Path(directory) / "pin"
            trial.write_text("# invocation " + "a" * 32 + "\n[Service]\n")
            pin.symlink_to("/nix/store/candidate")
            serving = Path("/nix/store/committed")
            events = []
            with patch.object(release, "TRIAL", trial), \
                 patch.object(release, "TRIAL_GC_ROOT", pin), \
                 patch.object(release, "trusted_regular", side_effect=lambda path, **kw: path.read_bytes()), \
                 patch.object(release, "selected_package", return_value=serving), \
                 patch.object(release, "committed_package", return_value=serving), \
                 patch.object(release, "manager", side_effect=lambda c, *args, **kw: "active" if args[0] == "show" else events.append(args)), \
                 patch.object(release, "assert_serving", side_effect=[RuntimeError("trial still serving"), None]), \
                 patch.object(release, "health", side_effect=lambda c, p: events.append(("health", p))), \
                 patch.object(release, "release_trial_pin", side_effect=lambda: events.append(("unpin",))):
                self.assertFalse(release.reconcile_trial({}, 123, invocation="b" * 32))
                self.assertTrue(trial.exists())
                self.assertTrue(release.reconcile_trial({}, 123))
            self.assertFalse(trial.exists())
            self.assertEqual(events, [("daemon-reload",), ("--job-mode=fail", "try-restart", release.UNIT),
                                      ("unpin",), ("health", serving)])

    def test_restore_committed_preserves_stopped_service(self):
        package = Path("/nix/store/committed")
        with patch.object(release, "manager", side_effect=[None, "inactive"]) as manager, \
             patch.object(release, "committed_package", return_value=package), \
             patch.object(release, "selected_package", return_value=package), \
             patch.object(release, "release_trial_pin") as unpin, \
             patch.object(release, "health") as health:
            release.restore_committed_service({}, 123)
        self.assertEqual([call.args[1] for call in manager.call_args_list],
                         ["daemon-reload", "show"])
        unpin.assert_called_once()
        health.assert_not_called()

    def test_restore_committed_restarts_failed_trial_not_healthy_service(self):
        for state in ("failed", "active"):
            with self.subTest(state=state):
                package = Path("/nix/store/committed")
                with patch.object(release, "manager", side_effect=[None, state] + ([None] if state == "failed" else []) + ["active"]) as manager, \
                     patch.object(release, "selected_package", return_value=package), \
                     patch.object(release, "committed_package", return_value=package), \
                     patch.object(release, "release_trial_pin"), \
                     patch.object(release, "assert_serving"), patch.object(release, "health") as health:
                    release.restore_committed_service({}, 123)
                self.assertEqual(any("restart" in call.args for call in manager.call_args_list),
                                 state == "failed")
                health.assert_called_once_with({}, package)

    def test_cleanup_waits_for_shared_lock_only_while_system_running(self):
        for state in (b"running", b"degraded", b"starting", b"maintenance", b"stopping", b"offline"):
            with self.subTest(state=state):
                with patch.object(release, "invocation_id", return_value="a" * 32), \
                     patch.object(release, "trial_pending", return_value=True), \
                     patch.object(release.subprocess, "run", return_value=type("Result", (), {"stdout": state})()), \
                     patch.object(release, "activation_lock", return_value=nullcontext(123)) as lock, \
                     patch.object(release, "reconcile_trial") as reconcile:
                    release.cleanup({"systemctl": "/run/current-system/sw/bin/systemctl"})
                if state not in {b"stopping", b"offline"}:
                    lock.assert_called_once_with(wait=True)
                    reconcile.assert_called_once()
                else:
                    lock.assert_not_called()
                    reconcile.assert_not_called()

    def test_periodic_mcp_work_reports_pending_trial(self):
        with patch.object(release.os, "geteuid", return_value=1000), \
             patch.object(release, "committed_package", return_value=Path("/nix/store/committed")), \
             patch.object(release, "trial_dropin_pending", return_value=True), \
             patch.object(release.os, "execve") as execute:
            for operation in ("snapshot", "app-release", "chronik-release"):
                with self.subTest(operation=operation):
                    with self.assertRaises(SystemExit) as result:
                        release.active_command({}, operation)
                    self.assertEqual(result.exception.code, 75)
            execute.assert_not_called()

    def test_generator_projects_only_committed_compatible_ingress_interpreter(self):
        base = Path("/nix/store/" + "a" * 32 + "-grabowski-operator-11111111")
        package = Path("/nix/store/" + "b" * 32 + "-grabowski-operator-22222222")
        config = {"base": str(base), "rebind": "/nix/store/test-rebind"}
        for profile, valid in (((2, package), True), ((2, package), False), (None, True)):
            with self.subTest(profile=profile, valid=valid), tempfile.TemporaryDirectory() as tmp, \
                 patch.object(release, "profile_state", return_value=profile), \
                 patch.object(release, "compatible", side_effect=None if valid else ValueError("ABI")), \
                 patch.object(release, "write_dropin") as write, \
                 patch.object(release, "assert_serving") as serving:
                normal = Path(tmp)
                directory = normal / (release.UNIT + ".d")
                directory.mkdir()
                release.generator(config, normal)
                link = directory / "ingress-python"
                if profile and valid:
                    self.assertEqual(link.readlink(), package / "bin/python3")
                    self.assertIn(str(package / "bin/grabowski-operator"), write.call_args.args[1])
                else:
                    self.assertFalse(link.is_symlink())
                    write.assert_not_called()
                serving.assert_not_called()

    def test_offline_ntfy_uses_committed_package_during_outage_or_trial(self):
        package = Path("/nix/store/committed")
        with patch.object(release.os, "geteuid", return_value=1000), \
             patch.object(release, "committed_package", return_value=package), \
             patch.object(release, "compatible", return_value={"release_id": "test"}), \
             patch.object(release, "trial_dropin_pending", return_value=True), \
             patch.object(release, "assert_serving", side_effect=RuntimeError("operator unavailable")) as serving, \
             patch.object(release.os, "execve") as execute:
            release.active_command({"base": str(package), "snapshot": "snapshot", "hygiene": "hygiene", "recovery": "recovery", "appReleaseRefresh": "app-refresh"}, "ntfy")
        serving.assert_not_called()
        self.assertEqual(execute.call_args.args[0], str(package / "bin/python3"))
        self.assertEqual(execute.call_args.args[1][-2:], ["-m", "grabowski_ntfy_dispatch"])

    def test_task_reconcile_uses_committed_package_and_bounded_refresh(self):
        package = Path("/nix/store/committed")
        with patch.object(release.os, "geteuid", return_value=1000), \
             patch.object(release, "committed_package", return_value=package), \
             patch.object(release, "compatible", return_value={"release_id": "test"}), \
             patch.object(release, "trial_dropin_pending", return_value=True), \
             patch.object(release, "assert_serving") as serving, \
             patch.object(release.os, "execve") as execute:
            release.active_command({
                "base": str(package), "snapshot": "snapshot",
                "hygiene": "hygiene", "recovery": "recovery", "appReleaseRefresh": "app-refresh",
            }, "task-reconcile")
        serving.assert_not_called()
        executable = str(package / "bin/python3")
        self.assertEqual(execute.call_args.args[0], executable)
        self.assertEqual(execute.call_args.args[1], [
            executable, "-I", "-B", "-m", "grabowski_task_reconcile",
            "--mode", "refresh", "--batch-size", "50",
        ])

    def test_native_app_refresh_uses_only_committed_serving_package(self):
        package = Path("/nix/store/committed")
        config = {"base": str(package), "snapshot": "snapshot", "hygiene": "hygiene",
                  "recovery": "recovery", "appReleaseRefresh": "app-refresh"}
        with patch.object(release.os, "geteuid", return_value=1000), \
             patch.object(release, "committed_package", return_value=package), \
             patch.object(release, "compatible", return_value={"release_id": "test"}), \
             patch.object(release, "trial_dropin_pending", return_value=False), \
             patch.object(release, "assert_serving") as serving, \
             patch.object(release, "profile_state", return_value=(3, package)), \
             patch.object(release, "native_generations", return_value={3: package}), \
             patch.object(release.os, "execve") as execute:
            release.active_command(config, "app-release")
        serving.assert_called_once_with(config, package)
        executable = str(package / "bin/python3")
        self.assertEqual(execute.call_args.args[1], [executable, "-I", "-B", "app-refresh"])

    def test_chronik_release_converge_uses_committed_serving_package(self):
        package = Path("/nix/store/committed")
        config = {"base": str(package), "snapshot": "snapshot", "hygiene": "hygiene",
                  "recovery": "recovery", "appReleaseRefresh": "app-refresh",
                  "chronikReleaseConverge": "chronik-converge"}
        with patch.object(release.os, "geteuid", return_value=1000), \
             patch.object(release, "committed_package", return_value=package), \
             patch.object(release, "compatible", return_value={"release_id": "test"}), \
             patch.object(release, "trial_dropin_pending", return_value=False), \
             patch.object(release, "assert_serving") as serving, \
             patch.object(release, "profile_state", return_value=(3, package)), \
             patch.object(release.os, "execve") as execute:
            release.active_command(config, "chronik-release")
            serving.assert_called_once_with(config, package)
            executable = str(package / "bin/python3")
            self.assertEqual(execute.call_args.args[1], [executable, "-I", "-B", "chronik-converge"])
            execute.reset_mock()
            # An older immutable configuration without the job never executes None.
            with self.assertRaises(ValueError):
                release.active_command({k: v for k, v in config.items()
                                        if k != "chronikReleaseConverge"}, "chronik-release")
            execute.assert_not_called()

    def test_periodic_app_release_respects_native_rollback_hold(self):
        package = Path("/nix/store/committed")
        with ExitStack() as stack:
            for name, value in {
                "committed_package": package, "trial_dropin_pending": False,
                "assert_serving": None, "profile_state": (2, package),
                "native_generations": {2: package, 3: Path("/nix/store/forward")},
            }.items():
                stack.enter_context(patch.object(release, name, return_value=value))
            stack.enter_context(patch.object(release.os, "geteuid", return_value=1000))
            execute = stack.enter_context(patch.object(release.os, "execve"))
            with self.assertRaises(SystemExit) as result:
                release.active_command({}, "app-release")
            self.assertEqual(result.exception.code, 75)
            execute.assert_not_called()

    def test_health_failure_does_not_retain_completed_trial_pin(self):
        package = Path("/nix/store/committed")
        events = []
        with patch.object(release, "manager", side_effect=[None, "active", "active"]), \
             patch.object(release, "committed_package", return_value=package), \
             patch.object(release, "selected_package", return_value=package), \
             patch.object(release, "assert_serving"), \
             patch.object(release, "release_trial_pin", side_effect=lambda: events.append("unpin")), \
             patch.object(release, "health", side_effect=RuntimeError("observer unavailable")):
            with self.assertRaisesRegex(RuntimeError, "observer unavailable"):
                release.restore_committed_service({}, 123)
        self.assertEqual(events, ["unpin"])

    def test_cleanup_does_not_wait_on_day2_for_residual_gc_pin(self):
        with patch.object(release, "invocation_id", return_value="a" * 32), \
             patch.object(release, "trial_pending", return_value=True), \
             patch.object(release.subprocess, "run", return_value=type("Result", (), {"stdout": b"running"})()), \
             patch.object(release, "activation_lock", side_effect=BlockingIOError), \
             patch.object(release, "reconcile_trial") as reconcile:
            release.cleanup({"systemctl": "/run/current-system/sw/bin/systemctl"})
        reconcile.assert_not_called()

    def test_compatible_profile_is_application_authority_across_system_updates(self):
        base, selected = Path("/nix/store/fallback"), Path("/nix/store/selected")
        with patch.object(release, "profile_state", return_value=(2, selected)), \
             patch.object(release, "compatible") as compatible:
            self.assertEqual(release.committed_package({"base": str(base)}), selected)
            compatible.assert_called_once_with(selected, base)
        with patch.object(release, "profile_state", return_value=(2, selected)), \
             patch.object(release, "compatible", side_effect=ValueError("incompatible")):
            self.assertEqual(release.committed_package({"base": str(base)}), base)

    def test_rollback_uses_native_previous_generation_after_trial(self):
        events, state, _, candidate = self.transaction(rollback=True)
        self.assertEqual(state, (1, candidate))
        self.assertLess(events.index(("health", candidate)), events.index(("profile", ("--switch-generation", "1"))))


if __name__ == "__main__":
    unittest.main()
