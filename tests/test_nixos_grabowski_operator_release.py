"""Exercise the native profile transaction without privileged production effects."""
from __future__ import annotations

import importlib.util
import json
import os
import stat
from contextlib import ExitStack, nullcontext
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "nixos/system/modules/grabowski-operator-release.py"
spec = importlib.util.spec_from_file_location("native_operator_release", SOURCE)
assert spec is not None and spec.loader is not None
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class NativeReleaseTests(unittest.TestCase):
    def fixture_package(self, store, short, lock="a" * 64):
        revision = short + "0" * 32
        contract = "b" * 64
        package = store / ("0" * 32 + "-grabowski-operator-" + short)
        rid = f"{short}-nixos-lock{lock[:12]}-contract{contract[:12]}"
        meta = {"schema_version": 1, "source_revision": revision,
                "release_id": rid, "runtime_lock_sha256": lock,
                "entrypoint": "bin/grabowski-operator", "transport": "streamable-http",
                "host": "127.0.0.1", "port": 18181}
        manifest = {"schema_version": 1, "kind": "grabowski-nixos-immutable-runtime-integrity",
                    "release_id": rid, "repo_head": revision,
                    "runtime_lock_sha256": lock, "entrypoint_contract_sha256": contract}
        for relative, content in ((release.MANIFEST, json.dumps(manifest)),
                                  (release.RELEASE, json.dumps(meta)),
                                  (release.SCHEMA, "schema = 1\n")):
            path = package / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        return package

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

    def transaction(self, *, reject=False, rollback=False):
        serving = Path("/nix/store/" + "0" * 32 + "-grabowski-operator-01234567")
        candidate = Path("/nix/store/" + "1" * 32 + "-grabowski-operator-89abcdef")
        system = Path("/nix/store/system")
        config = {"base": str(serving), "rebind": "/nix/store/rebind.py"}
        events = []
        profile = [(2, serving)]
        def profile_command(config, *args, **kwargs):
            events.append(("profile", args))
            profile[0] = (1, candidate) if rollback else (3, candidate)
        def health(config, package):
            events.append(("health", package))
            if reject and package == candidate:
                raise RuntimeError("trial rejected")
        with tempfile.TemporaryDirectory() as temp:
            with ExitStack() as stack:
                mocks = {
                    "invocation_id": lambda: "a" * 32,
                    "activation_lock": lambda: nullcontext(123),
                    "approved_system": lambda: system,
                    "selected_package": lambda c: serving,
                    "assert_serving": lambda *a: None,
                    "profile_state": lambda: profile[0],
                    "expected_package": lambda c: candidate,
                    "previous_generation": lambda *a: (1, candidate),
                    "compatible": lambda *a: {},
                    "pin_trial_candidate": lambda *a: events.append(("pin", a[1])),
                    "release_trial_pin": lambda: events.append(("unpin",)),
                    "write_dropin": lambda *a: events.append(("trial",)),
                    "remove_trial": lambda *a: True,
                    "profile_command": profile_command,
                    "manager": lambda c, *args, **kw: events.append(("manager", args)),
                    "health": health,
                }
                stack.enter_context(patch.object(release, "TRIAL", Path(temp) / "trial"))
                stack.enter_context(patch.object(release, "TRIAL_GC_ROOT", Path(temp) / "pin"))
                for name, effect in mocks.items():
                    stack.enter_context(patch.object(release, name, side_effect=effect))
                if reject:
                    with self.assertRaisesRegex(RuntimeError, "trial rejected"):
                        release.activate(config, "update")
                else:
                    result = release.activate(config, "rollback" if rollback else "update")
                    self.assertEqual(result["status"], "activated")
                    self.assertFalse(result["system_generation_changed"])
        return events, profile[0], serving, candidate

    def test_commit_only_after_authenticated_candidate_health(self):
        events, state, serving, candidate = self.transaction()
        self.assertEqual(state, (3, candidate))
        self.assertLess(events.index(("pin", candidate)), events.index(("trial",)))
        self.assertLess(events.index(("health", candidate)), events.index(("profile", ("--set", str(candidate)))))

    def test_failed_trial_does_not_change_profile_and_recovers_old_release(self):
        events, state, serving, candidate = self.transaction(reject=True)
        self.assertEqual(state, (2, serving))
        self.assertNotIn("profile", [event[0] for event in events])
        self.assertEqual(events[-2:], [("health", serving), ("unpin",)])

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
                 patch.object(release, "manager", side_effect=lambda c, *args, **kw: "active" if args[0] == "show" else events.append(args)), \
                 patch.object(release, "assert_serving", side_effect=RuntimeError("trial still serving")), \
                 patch.object(release, "health", side_effect=lambda c, p: events.append(("health", p))), \
                 patch.object(release, "release_trial_pin", side_effect=lambda: events.append(("unpin",))):
                self.assertFalse(release.reconcile_trial({}, 123, invocation="b" * 32))
                self.assertTrue(trial.exists())
                self.assertTrue(release.reconcile_trial({}, 123))
            self.assertFalse(trial.exists())
            self.assertEqual(events, [("daemon-reload",), ("--job-mode=fail", "try-restart", release.UNIT),
                                      ("health", serving), ("unpin",)])

    def test_restore_committed_preserves_stopped_service(self):
        with patch.object(release, "manager", side_effect=[None, "inactive"]) as manager, \
             patch.object(release, "health") as health:
            release.restore_committed_service({}, 123)
        self.assertEqual([call.args[1] for call in manager.call_args_list],
                         ["daemon-reload", "show"])
        health.assert_not_called()

    def test_restore_committed_restarts_failed_trial_not_healthy_service(self):
        for state in ("failed", "active"):
            with self.subTest(state=state):
                package = Path("/nix/store/committed")
                with patch.object(release, "manager", side_effect=[None, state] + ([None] if state == "failed" else []) + ["active"]) as manager, \
                     patch.object(release, "selected_package", return_value=package), \
                     patch.object(release, "assert_serving"), patch.object(release, "health") as health:
                    release.restore_committed_service({}, 123)
                self.assertEqual(any("restart" in call.args for call in manager.call_args_list),
                                 state == "failed")
                health.assert_called_once_with({}, package)

    def test_cleanup_waits_for_shared_lock_only_while_system_running(self):
        for state in (b"running", b"stopping"):
            with self.subTest(state=state):
                with patch.object(release, "invocation_id", return_value="a" * 32), \
                     patch.object(release, "trial_pending", return_value=True), \
                     patch.object(release.subprocess, "run", return_value=type("Result", (), {"stdout": state})()), \
                     patch.object(release, "activation_lock", return_value=nullcontext(123)) as lock, \
                     patch.object(release, "reconcile_trial") as reconcile:
                    release.cleanup({"systemctl": "/run/current-system/sw/bin/systemctl"})
                if state == b"running":
                    lock.assert_called_once_with(wait=True)
                    reconcile.assert_called_once()
                else:
                    lock.assert_not_called()
                    reconcile.assert_not_called()

    def test_periodic_work_reports_pending_trial(self):
        with patch.object(release.os, "geteuid", return_value=1000), \
             patch.object(release, "trial_pending", return_value=True):
            with self.assertRaisesRegex(RuntimeError, "trial pending"):
                release.active_command({}, "snapshot")

    def test_rollback_uses_native_previous_generation_after_trial(self):
        events, state, _, candidate = self.transaction(rollback=True)
        self.assertEqual(state, (1, candidate))
        self.assertLess(events.index(("health", candidate)), events.index(("profile", ("--switch-generation", "1"))))


if __name__ == "__main__":
    unittest.main()
