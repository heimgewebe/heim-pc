from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
import stat
import tempfile
import unittest
from unittest.mock import patch

SOURCE_FILE = Path(__file__).resolve().parents[1] / "nixos/system/modules/heim-pc-restic-recovery-probe.py"
SPEC = importlib.util.spec_from_file_location("heim_pc_restic_root_probe_test_module", SOURCE_FILE)
assert SPEC is not None and SPEC.loader is not None
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


def snapshot_row(timestamp: datetime) -> dict[str, object]:
    return {
        "id": "a" * 64,
        "hostname": probe.HOST,
        "time": timestamp.isoformat().replace("+00:00", "Z"),
        "tags": [probe.TAG],
        "paths": ["/etc", "/persist", "/home/alex"],
    }


class RootOwnedResticProbeTests(unittest.TestCase):
    def test_snapshot_requires_host_tag_complete_paths_and_fresh_timestamp(self) -> None:
        now = int(datetime.now(timezone.utc).timestamp())
        valid = snapshot_row(datetime.fromtimestamp(now - 600, timezone.utc))
        with patch.object(probe, "_restic", return_value=json.dumps([valid])):
            self.assertEqual(probe._snapshot(now), (valid["id"], now - 600))
        for bad in (
            {**valid, "hostname": "foreign"},
            {**valid, "tags": ["smoke"]},
            {**valid, "paths": ["/etc"]},
            {**valid, "time": "malformed"},
            snapshot_row(datetime.fromtimestamp(now - 25 * 3600, timezone.utc)),
        ):
            with self.subTest(bad=bad):
                with patch.object(probe, "_restic", return_value=json.dumps([bad])):
                    with self.assertRaises(RuntimeError):
                        probe._snapshot(now)

    def test_root_stage_restore_compares_exact_bytes_and_cleans_up(self) -> None:
        payload = b"root-owned proof\n"
        observed_stages = []

        def restic(*args, **kwargs):
            del kwargs
            if args[0] == "ls":
                return json.dumps({"message_type": "node", "path": probe.SOURCE,
                                   "type": "file", "size": len(payload)}) + "\n"
            if args[0] == "restore":
                stage = Path(args[args.index("--target") + 1])
                observed_stages.append(stage)
                restored = stage / probe.SOURCE.lstrip("/")
                restored.parent.mkdir(parents=True)
                restored.write_bytes(payload)
                return ""
            if args[0] == "dump":
                return payload
            raise AssertionError(args)

        with tempfile.TemporaryDirectory() as state:
            with patch.object(probe, "STATE", Path(state)):
                with patch.object(probe, "_restic", side_effect=restic):
                    digest = probe._restore_digest("a" * 64)
                self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
            self.assertTrue(observed_stages)
            self.assertFalse(observed_stages[0].exists())
            self.assertEqual(list(Path(state).iterdir()), [])

    def test_corrupt_dump_prevents_success(self) -> None:
        good = b"file contents"
        def restic(*args, **kwargs):
            del kwargs
            if args[0] == "ls":
                return json.dumps({"message_type":"node", "path": probe.SOURCE,
                                   "type":"file", "size":len(good)})
            if args[0] == "restore":
                path = Path(args[args.index("--target") + 1]) / probe.SOURCE.lstrip("/")
                path.parent.mkdir(parents=True)
                path.write_bytes(good)
                return ""
            if args[0] == "dump":
                return b"bad!" + good
            raise AssertionError(args)
        with tempfile.TemporaryDirectory() as state:
            with patch.object(probe, "STATE", Path(state)), patch.object(probe, "_restic", side_effect=restic):
                with self.assertRaisesRegex(RuntimeError, "restored bytes differ"):
                    probe._restore_digest("a" * 64)

    def test_symlink_restore_rejected_even_with_matching_size(self) -> None:
        payload = b"locked"
        def restic(*args, **kwargs):
            del kwargs
            if args[0] == "ls":
                return json.dumps({"message_type":"node","path":probe.SOURCE,
                                   "type":"file","size":len(payload)})
            if args[0] == "restore":
                stage = Path(args[args.index("--target") + 1])
                path = stage / probe.SOURCE.lstrip("/")
                path.parent.mkdir(parents=True)
                target = stage / "target"
                target.write_bytes(payload)
                path.symlink_to(target)
                return ""
            raise AssertionError(args)
        with tempfile.TemporaryDirectory() as state:
            with patch.object(probe, "STATE", Path(state)), patch.object(probe, "_restic", side_effect=restic):
                with self.assertRaisesRegex(RuntimeError, "restore type or size"):
                    probe._restore_digest("a" * 64)

    def test_restored_parent_symlink_cannot_escape_private_stage(self) -> None:
        payload = b"outside-stage"
        with tempfile.TemporaryDirectory() as private:
            root = Path(private)
            stage = root / "stage"
            stage.mkdir()
            outside = root / "outside"
            (outside / "secrets" / "restic").mkdir(parents=True)
            (outside / "secrets" / "restic" / "heim-pc-excludes").write_bytes(payload)
            (stage / "persist").symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(RuntimeError, "restore type or size"):
                probe._read_regular_restored_bytes(
                    str(stage), probe.SOURCE, len(payload)
                )

    def test_direct_descriptor_read_rejects_symlink_or_hardlink(self) -> None:
        with tempfile.TemporaryDirectory() as private:
            root = Path(private)
            stage = root / "stage"
            stage.mkdir()
            restored = stage / probe.SOURCE.lstrip("/")
            restored.parent.mkdir(parents=True)
            payload = b"fixed"
            target = root / "target"
            target.write_bytes(payload)
            restored.symlink_to(target)
            with self.assertRaisesRegex(RuntimeError, "restore type or size"):
                probe._read_regular_restored_bytes(str(stage), probe.SOURCE, len(payload))
            restored.unlink()
            os.link(target, restored)
            with self.assertRaisesRegex(RuntimeError, "restore type or size"):
                probe._read_regular_restored_bytes(str(stage), probe.SOURCE, len(payload))

    def test_backup_timer_requires_completed_successful_service_invocation(self) -> None:
        now = int(probe.time.time())
        keys = (
            "LoadState", "Result", "ExecMainStatus", "ExecMainCode",
            "ExecMainStartTimestamp", "ExecMainExitTimestamp",
            "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic",
            "InvocationID",
        )
        show = [
            "systemctl", "--timestamp=unix", "show",
            *[part for key in keys for part in ("-p", key)],
            "restic-backups-heim-pc.service",
        ]
        good = {
            "LoadState": "loaded", "Result": "success",
            "ExecMainStatus": "0", "ExecMainCode": "1",
            "ExecMainStartTimestamp": f"@{now - 120}",
            "ExecMainExitTimestamp": f"@{now - 60}",
            "ExecMainStartTimestampMonotonic": "27174979444",
            "ExecMainExitTimestampMonotonic": "27211406222",
            "InvocationID": "a" * 32,
        }
        cases = (
            ("real_completed_backup", good, True),
            ("never_executed", {**good, "ExecMainCode": "0",
                                "ExecMainExitTimestampMonotonic": "0"}, False),
            ("missing_completion_time", {**good, "ExecMainExitTimestampMonotonic": "0"}, False),
            ("missing_exit_code", {key: value for key, value in good.items()
                                   if key != "ExecMainCode"}, False),
            ("failed_exit", {**good, "ExecMainStatus": "1"}, False),
            ("signalled", {**good, "ExecMainCode": "2"}, False),
            ("failed_result", {**good, "Result": "exit-code"}, False),
            ("unloaded", {**good, "LoadState": "not-found"}, False),
            ("non_numeric_time", {**good, "ExecMainExitTimestampMonotonic": ""}, False),
            ("future_exit", {**good, "ExecMainExitTimestamp": f"@{now + 600}"}, False),
            ("no_start", {**good, "ExecMainStartTimestamp": "n/a"}, False),
            ("no_invocation", {**good, "InvocationID": ""}, False),
            ("inverted_monotonic", {**good, "ExecMainStartTimestampMonotonic": "27211406222"}, False),
            ("duplicate_result", {**good, "Other": "success"}, False),
        )
        for case, fields, should_succeed in cases:
            with self.subTest(case=case):
                output = "\n".join(f"{key}={value}" for key, value in fields.items()) + "\n"
                with patch.object(probe, "_command", side_effect=["", "", output]) as command:
                    if should_succeed:
                        self.assertEqual(probe._backup_timer_ready(), (
                            "a" * 32, now - 120, now - 60, 27174979444, 27211406222))
                    else:
                        with self.assertRaisesRegex(RuntimeError, "has not succeeded"):
                            probe._backup_timer_ready()
                    self.assertEqual(command.call_count, 3)
                    self.assertEqual(command.call_args_list[2].args[0], show)

    def test_snapshot_must_belong_to_completed_backup_run(self) -> None:
        now = int(probe.time.time())
        row = snapshot_row(datetime.fromtimestamp(now - 600, timezone.utc))
        run = ("a" * 32, now - 1200, now - 300, 1_000_000, 10_000_000)
        with patch.object(probe, "_restic", return_value=json.dumps([row])):
            with patch.object(probe, "_require_backup_snapshot_in_journal") as journal:
                self.assertEqual(probe._snapshot_for_backup_run(now, run),
                                 (row["id"], now - 600))
                journal.assert_called_once_with(row["id"], run)
                with self.assertRaisesRegex(RuntimeError, "not from the successful"):
                    probe._snapshot_for_backup_run(
                        now, ("b" * 32, now - 200, now - 100, 1_000_000, 10_000_000))
                journal.assert_called_once()

    def test_snapshot_journal_marker_is_bound_to_real_service_invocation(self) -> None:
        now = int(probe.time.time())
        run = ("a" * 32, now - 1200, now - 300, 1_000_000, 10_000_000)
        full_id = "cef8366c" + "1" * 56
        event = {
            "_SYSTEMD_INVOCATION_ID": run[0],
            "_SYSTEMD_UNIT": "restic-backups-heim-pc.service",
            "MESSAGE": "snapshot cef8366c saved",
            "__REALTIME_TIMESTAMP": str((now - 600) * 1_000_000 + 19),
            "__MONOTONIC_TIMESTAMP": "5500000",
        }
        expected_command = [
            "journalctl", "--system", "--no-pager", "--output=json", "-n", "300",
            "_SYSTEMD_INVOCATION_ID=" + run[0],
        ]
        cases = (
            ("actual_journal_marker", [event], True),
            ("no_markers", [{**event, "MESSAGE": "processed files"}], False),
            ("wrong_snapshot", [{**event, "MESSAGE": "snapshot deadbeef saved"}], False),
            ("wrong_invocation", [{**event, "_SYSTEMD_INVOCATION_ID": "b" * 32}], False),
            ("other_unit", [{**event, "_SYSTEMD_UNIT": "foreign.service"}], False),
            ("before_start", [{**event, "__REALTIME_TIMESTAMP":
                               str((now - 1300) * 1_000_000)}], False),
            ("after_exit", [{**event, "__REALTIME_TIMESTAMP":
                             str((now - 200) * 1_000_000)}], False),
            ("before_mono", [{**event, "__MONOTONIC_TIMESTAMP": "999999"}], False),
            ("after_mono", [{**event, "__MONOTONIC_TIMESTAMP": "11000000"}], False),
            ("non_numeric_mono", [{**event, "__MONOTONIC_TIMESTAMP": "+5500000"}], False),
            ("missing_realtime", [{k: v for k, v in event.items()
                                   if k != "__REALTIME_TIMESTAMP"}], False),
            ("double_marker", [event, event], False),
            ("foreign_row", [event, {**event, "_SYSTEMD_UNIT": "foreign.service"}], False),
            ("no_rows", [], False),
        )
        for label, rows, should_succeed in cases:
            with self.subTest(label=label):
                output = "\n".join(json.dumps(row) for row in rows)
                with patch.object(probe, "_command", return_value=output) as call:
                    if should_succeed:
                        probe._require_backup_snapshot_in_journal(full_id, run)
                    else:
                        with self.assertRaises(RuntimeError):
                            probe._require_backup_snapshot_in_journal(full_id, run)
                    call.assert_called_once_with(expected_command, timeout=30)
        with patch.object(probe, "_command", return_value="{broken") as call:
            with self.assertRaisesRegex(RuntimeError, "journal evidence is malformed"):
                probe._require_backup_snapshot_in_journal(full_id, run)
            call.assert_called_once_with(expected_command, timeout=30)

    def test_garbage_collected_backup_receipt_uses_trusted_journal(self) -> None:
        now = int(probe.time.time())
        service = "restic-backups-heim-pc.service"
        boot = "a" * 32
        invocation = "b" * 32
        start_us, end_us = (now - 600) * 1000000, (now - 60) * 1000000
        start_mono, end_mono = 1000000, 541000000

        def manager(message, marker, stamp, mono, pid="1", boot_id=boot):
            return {"_PID": pid, "_SYSTEMD_UNIT": "init.scope", "UNIT": service,
                    "MESSAGE": message, "MESSAGE_ID": marker, "_BOOT_ID": boot_id,
                    "__REALTIME_TIMESTAMP": str(stamp),
                    "__MONOTONIC_TIMESTAMP": str(mono)}

        started = manager("Starting " + service + "...",
                          "7d4958e842da4a758f6c1cdc7b36dcc5", start_us, start_mono)
        finished = manager("Finished " + service + ".",
                           "39f53479d3a045ac8e11786248231fbf", end_us, end_mono)
        snapshot = {"_SYSTEMD_UNIT": service, "_BOOT_ID": boot,
                    "_SYSTEMD_INVOCATION_ID": invocation,
                    "MESSAGE": "snapshot 81afdf3e saved",
                    "__REALTIME_TIMESTAMP": str(start_us + 2000000),
                    "__MONOTONIC_TIMESTAMP": str(start_mono + 2000000)}
        gc_fields = {
            "LoadState": "loaded", "Result": "success", "ExecMainStatus": "0",
            "ExecMainCode": "0", "InvocationID": "",
            "ExecMainStartTimestamp": "", "ExecMainExitTimestamp": "",
            "ExecMainStartTimestampMonotonic": "0",
            "ExecMainExitTimestampMonotonic": "0",
        }
        show = "\n".join(k + "=" + v for k, v in gc_fields.items())
        cases = [
            ("valid", [started, finished], [snapshot], True),
            ("newer_start", [started, finished, started], [snapshot], False),
            ("newer_failure", [started, finished, manager(
                "Failed to start " + service + ".", "", end_us + 1000000,
                end_mono + 1000000)], [snapshot], False),
            ("spoof_pid1", [{**started, "_PID": "222"}, finished], [snapshot], False),
            ("wrong_manager_message_id", [started, {**finished, "MESSAGE_ID": "bad"}],
             [snapshot], False),
            ("missing_completion", [started], [snapshot], False),
            ("missing_snapshot", [started, finished], [], False),
            ("duplicate_snapshot", [started, finished], [snapshot, snapshot], False),
            ("foreign_boot", [started, finished],
             [{**snapshot, "_BOOT_ID": "c" * 32}], False),
            ("snapshot_after_finish", [started, finished],
             [{**snapshot, "__MONOTONIC_TIMESTAMP": str(end_mono + 1)}], False),
            ("invalid_invocation", [started, finished],
             [{**snapshot, "_SYSTEMD_INVOCATION_ID": ""}], False),
        ]
        for label, manager_rows, snapshot_rows, accepted in cases:
            with self.subTest(label=label):
                manager_log = "\n".join(json.dumps(row) for row in manager_rows)
                snapshot_log = "\n".join(json.dumps(row) for row in snapshot_rows)
                calls = ["", "", show, manager_log, snapshot_log]
                with patch.object(probe, "_command", side_effect=calls) as cmd:
                    if accepted:
                        self.assertEqual(
                            probe._backup_timer_ready(),
                            (invocation, now - 600, now - 60, start_mono, end_mono),
                        )
                        self.assertEqual(cmd.call_count, 5)
                    else:
                        with self.assertRaises(RuntimeError):
                            probe._backup_timer_ready()
        with patch.object(probe, "_command",
                          side_effect=["", "", show, "{bad json"]):
            with self.assertRaisesRegex(RuntimeError, "journal is malformed"):
                probe._backup_timer_ready()

    def test_recovery_rejects_changed_systemd_invocation_before_publishing(self) -> None:
        expected = ("a" * 32, 100, 200, 100000, 300000)
        with patch.object(probe, "_backup_timer_ready", return_value=expected), \
                patch.object(probe, "_journal_backup_run") as journal:
            probe._require_backup_run_unchanged(expected)
            journal.assert_not_called()  # unchanged completed service: normal path
        with patch.object(probe, "_backup_timer_ready",
                          return_value=("b" * 32, 100, 200, 100000, 300000)):
            with self.assertRaisesRegex(RuntimeError, "invocation changed"):
                probe._require_backup_run_unchanged(expected)
        with patch.object(probe, "_backup_timer_ready", side_effect=RuntimeError(
                "native Restic system backup service has not succeeded")), \
                patch.object(probe, "_journal_backup_run", return_value=expected) as journal:
            probe._require_backup_run_unchanged(expected)
            journal.assert_called_once_with(allow_pending=True)
        # One multi-ExecStart systemd service has separate main-process and
        # PID1 manager start/finish timestamps, but one trusted invocation ID.
        manager_times = ("a" * 32, 90, 205, 80000, 310000)
        with patch.object(probe, "_backup_timer_ready", side_effect=RuntimeError(
                "native Restic system backup service has not succeeded")), \
                patch.object(probe, "_journal_backup_run", return_value=manager_times) as journal:
            probe._require_backup_run_unchanged(expected)
            journal.assert_called_once_with(allow_pending=True)
        for stale in (
            ("a" * 32, 110, 205, 80000, 310000),  # PID1 start after ExecMain
            ("a" * 32, 90, 190, 80000, 310000),   # PID1 finish before ExecMain
            ("a" * 32, 90, 205, 110000, 310000),  # invalid monotonic start
            ("a" * 32, 90, 205, 80000, 290000),   # invalid monotonic finish
            ("b" * 32, 90, 205, 80000, 310000),   # newer completed invocation
        ):
            with self.subTest(journal_candidate=stale), \
                    patch.object(probe, "_backup_timer_ready", side_effect=RuntimeError(
                        "native Restic system backup service has not succeeded")), \
                    patch.object(probe, "_journal_backup_run", return_value=stale):
                with self.assertRaisesRegex(RuntimeError, "invocation changed"):
                    probe._require_backup_run_unchanged(expected)
        with patch.object(probe, "_backup_timer_ready", side_effect=RuntimeError(
                "backup timer is disabled")), \
                patch.object(probe, "_journal_backup_run") as journal:
            with self.assertRaisesRegex(RuntimeError, "timer is disabled"):
                probe._require_backup_run_unchanged(expected)
            journal.assert_not_called()

    def test_pending_new_backup_does_not_invalidate_proven_last_completed(self) -> None:
        # The scheduled backup starts *during* a 19 minute root Restic check.
        # It waits for the old proof's exclusive Restic repository lock, so
        # there is no newer completed snapshot at root publication.
        now = int(probe.time.time())
        unit = "restic-backups-heim-pc.service"
        boot = "a" * 32
        prior = "b" * 32
        running = "c" * 32
        start_us = (now - 1200) * 1_000_000
        finish_us = (now - 900) * 1_000_000
        pending_us = (now - 300) * 1_000_000
        def manager(message: str, marker: str, when: int, mono: int) -> dict:
            return {"_PID": "1", "_SYSTEMD_UNIT": "init.scope",
                    "UNIT": unit, "MESSAGE": message, "MESSAGE_ID": marker,
                    "_BOOT_ID": boot, "__REALTIME_TIMESTAMP": str(when),
                    "__MONOTONIC_TIMESTAMP": str(mono)}
        start_marker = "7d4958e842da4a758f6c1cdc7b36dcc5"
        finish_marker = "39f53479d3a045ac8e11786248231fbf"
        start = manager("Starting " + unit + "...", start_marker, start_us, 1000000)
        finish = manager("Finished " + unit + ".", finish_marker, finish_us, 301000000)
        pending = manager("Starting " + unit + "...", start_marker, pending_us, 901000000)
        saved = {"_SYSTEMD_UNIT": unit, "_BOOT_ID": boot,
                 "_SYSTEMD_INVOCATION_ID": prior, "MESSAGE": "snapshot 28e3840f saved",
                 "__REALTIME_TIMESTAMP": str(start_us + 20_000_000),
                 "__MONOTONIC_TIMESTAMP": str(21_000_000)}
        new_saved = {**saved, "_SYSTEMD_INVOCATION_ID": running,
                     "MESSAGE": "snapshot deacf00d saved",
                     "__REALTIME_TIMESTAMP": str(pending_us + 10_000_000),
                     "__MONOTONIC_TIMESTAMP": str(911000000)}
        active = {"LoadState": "loaded", "ActiveState": "activating",
                  "Result": "success", "ExecMainCode": "0",
                  "ExecMainStatus": "0", "InvocationID": running,
                  "ExecMainStartTimestamp": f"@{now - 300}"}
        show = "\n".join(f"{key}={value}" for key, value in active.items()) + "\n"
        expected = (prior, now - 1200, now - 900, 1000000, 301000000)
        def journal(rows: list[dict]) -> str:
            return "\n".join(json.dumps(row) for row in rows)
        with patch.object(probe, "_command", side_effect=[
                journal([start, finish, pending]), show, journal([saved])]):
            self.assertEqual(probe._journal_backup_run(allow_pending=True), expected)
        with patch.object(probe, "_command", side_effect=[
                journal([start, finish, pending]), show, journal([saved, new_saved])]):
            with self.assertRaisesRegex(RuntimeError, "newer snapshot"):
                probe._journal_backup_run(allow_pending=True)
        with patch.object(probe, "_command", side_effect=[
                journal([start, finish, pending]),
                show.replace("ActiveState=activating", "ActiveState=inactive"),
                journal([saved])]):
            with self.assertRaises(RuntimeError):
                probe._journal_backup_run(allow_pending=True)
        with patch.object(probe, "_command", return_value=journal([start, finish, pending])):
            with self.assertRaisesRegex(RuntimeError, "latest successful"):
                probe._journal_backup_run()

    def test_root_receipt_atomic_write_and_no_secret_content(self) -> None:
        record = {"schema_version":1,"kind":"heim_pc.nixos_restic_recovery_root_proof",
                  "restore_sha256":"b"*64}
        with tempfile.TemporaryDirectory() as state:
            with patch.object(probe, "STATE", Path(state)), patch.object(probe, "PROOF", Path(state)/"proof.json"):
                result = Path(state)/"proof.json"
                result.write_bytes(b"previous valid proof")
                previous_inode = result.stat().st_ino
                probe._write_proof(record)
                self.assertNotEqual(result.stat().st_ino, previous_inode)
                self.assertEqual(json.loads(result.read_text()), record)
                self.assertEqual(stat.S_IMODE(result.stat().st_mode), 0o644)
                self.assertEqual(list(Path(state).iterdir()), [result])

    def test_old_proof_available_during_check_but_revoked_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as state:
            existing = Path(state) / "proof.json"
            old_proof = b'{"previous":"root-verified-snapshot"}\\n'
            existing.write_bytes(old_proof)
            def fail_after_observing_old_proof(*args, **kwargs):
                self.assertEqual(existing.read_bytes(), old_proof)
                raise RuntimeError("simulated integrity check failure")

            root_state = SimpleNamespace(
                lstat=lambda: SimpleNamespace(
                    st_mode=stat.S_IFDIR | 0o700, st_uid=0
                )
            )
            with (
                patch.object(probe.sys, "argv", ["root-proof.py"]),
                patch.object(probe, "STATE", root_state),
                patch.object(probe, "PROOF", existing),
                patch.object(probe.os, "geteuid", return_value=0),
                patch.object(probe, "_mount_identity", return_value="/dev/sda1"),
                patch.object(
                    probe, "_backup_timer_ready",
                    return_value=("a" * 32, 100, 200, 100000, 300000),
                ),
                patch.object(
                    probe, "_snapshot_for_backup_run",
                    return_value=("b" * 64, 150),
                ),
                patch.object(probe, "_restore_digest", return_value="c" * 64),
                patch.object(probe, "_restore_commonthing_artifacts",
                             side_effect=probe.CommonthingUnavailable("product absent")),
                patch.object(probe, "_next_check_part", return_value=6),
                patch.object(
                    probe, "_restic",
                    side_effect=fail_after_observing_old_proof,
                ) as restic,
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "simulated integrity check failure"
                ):
                    probe.main()
                self.assertEqual(restic.call_args.args[:2], ("check", "--read-data-subset=6/10"))
            self.assertFalse(existing.exists())

    def test_failed_oneshot_cleanup_revokes_even_when_python_was_killed(self) -> None:
        # Evaluate the Nix-embedded ExecStopPost shell branch in a private
        # directory, never touching the real repository or recovery proof.
        nix = (SOURCE_FILE.parent / "restic-seagate-backup.nix").read_text()
        marker = 'ExecStopPost = "${pkgs.writeShellScript "heim-pc-restic-revoke-failed-proof" ' + "''"
        self.assertEqual(nix.count(marker), 1)
        shell = nix.split(marker, 1)[1].split("      ''}\";", 1)[0]
        self.assertIn("$SERVICE_RESULT", shell)
        self.assertIn("$EXIT_CODE", shell)
        self.assertIn("$EXIT_STATUS", shell)
        self.assertIn("/var/lib/heim-pc-restic-recovery-probe/proof.json", shell)
        self.assertIn("/var/lib/heim-pc-restic-recovery-probe/commonthing-artifact-proof.json", shell)
        command = shutil.which("rm")
        self.assertIsNotNone(command)
        cases = (
            ("success", "exited", "0", False),
            ("success", "killed", "TERM", True),
            ("signal", "killed", "TERM", True),
            ("signal", "killed", "KILL", True),
            ("timeout", "killed", "KILL", True),
            ("exit-code", "exited", "1", True),
            ("success", "exited", "1", True),
        )
        with tempfile.TemporaryDirectory() as state:
            proof = Path(state) / "proof.json"
            commonthing = Path(state) / "commonthing-artifact-proof.json"
            runnable = shell.replace("${pkgs.coreutils}/bin/rm", str(command)).replace(
                "/var/lib/heim-pc-restic-recovery-probe/proof.json", str(proof)
            ).replace("/var/lib/heim-pc-restic-recovery-probe/commonthing-artifact-proof.json", str(commonthing))
            self.assertNotIn("${pkgs.coreutils}", runnable)
            for result, exit_code, exit_status, revoke in cases:
                with self.subTest(result=result, exit_code=exit_code, exit_status=exit_status):
                    proof.write_bytes(b"previous genuinely verified proof")
                    commonthing.write_bytes(b"previous specific artifact proof")
                    completed = subprocess.run(
                        ["/bin/sh", "-c", runnable],
                        env={"SERVICE_RESULT": result,
                             "EXIT_CODE": exit_code,
                             "EXIT_STATUS": exit_status},
                        capture_output=True, timeout=5,
                    )
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    self.assertEqual(proof.exists(), not revoke)
                    self.assertEqual(commonthing.exists(), not revoke)

    def test_non_root_execution_rejected_before_touching_proof(self) -> None:
        with patch.object(probe.os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(RuntimeError, "root-only"):
                probe.main()



class CommonthingArtifactRestoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = int(probe.time.time())
        self.snapshot_time = self.now - 600
        self.snapshot = "b" * 64
        self.invocation = "a" * 32
        self.archive = "/home/alex/merges/weltgewebe-production-backups"
        self.name = "weltgewebe-postgres-fixture"
        self.cipher = b"synthetic encrypted fixture bytes\n"
        self.plain_sha = "c" * 64
        self.cipher_sha = hashlib.sha256(self.cipher).hexdigest()
        self.stages = []

    @staticmethod
    def kv(values: dict) -> bytes:
        return ("\n".join(f"{key}={value}" for key, value in values.items()) + "\n").encode()

    def files(self) -> dict[str, bytes]:
        created = datetime.fromtimestamp(self.snapshot_time - 300, timezone.utc).isoformat()
        pulled = datetime.fromtimestamp(self.snapshot_time - 100, timezone.utc).isoformat()
        cipher = self.name + ".sql.gz.age"
        plain = self.name + ".sql.gz"
        age = self.kv({
            "contract": "weltgewebe-postgres-backup-age-v1",
            "created_at": created, "file": cipher, "sha256": self.cipher_sha,
            "bytes": len(self.cipher), "format": "age-encryption.org/v1",
            "plaintext_file": plain, "plaintext_sha256": self.plain_sha,
            "recipients": "fixture", "publication_sequence": 1, "git_commit": "d" * 40,
        })
        plaintext = self.kv({
            "contract": "weltgewebe-postgres-backup-v1", "created_at": created,
            "file": plain, "sha256": self.plain_sha, "bytes": 100,
            "tables": "domain_accounts,domain_nodes,domain_edges,sessions,passkey_credentials,_sqlx_migrations",
            "publication_sequence": 1, "git_commit": "d" * 40,
        })
        pull = self.kv({
            "contract": "weltgewebe-offhost-backup-pull-v2", "pulled_at": pulled,
            "remote_host": "commonserver-backup", "file": cipher,
            "sha256": self.cipher_sha, "encryption": "age",
            "plaintext_sha256": self.plain_sha, "recipients": "fixture", "result": "ok",
        })
        return {f"{self.archive}/{name}": data for name, data in (
            ("latest-pull.receipt", pull), (cipher, self.cipher),
            (self.name + ".age.sha256.manifest", age),
            (self.name + ".sha256.manifest", plaintext),
        )}

    def exercise(self, state: Path, files: dict[str, bytes], *,
                 bad_path: str | None = None, mode: str = "") -> dict:
        def restic(*args, **kwargs):
            if args[0] == "ls":
                path = args[-1]
                if path not in files:
                    return ""
                size = len(files[path])
                if path == bad_path and mode == "oversize":
                    size = 10**12
                return json.dumps({"message_type": "node", "path": path,
                                   "type": "file", "size": size})
            if args[0] == "restore":
                self.assertEqual(args[1], self.snapshot)
                self.assertIn("--verify", args)
                stage = Path(args[args.index("--target") + 1])
                self.stages.append(stage)
                paths = [args[i + 1] for i, value in enumerate(args) if value == "--include"]
                self.assertTrue(paths)
                for path in paths:
                    self.assertIn(path, files)
                    restored = stage / path.lstrip("/")
                    restored.parent.mkdir(parents=True, exist_ok=True)
                    if path == bad_path and mode == "missing":
                        continue
                    if path == bad_path and mode == "symlink":
                        other = stage / "outside"
                        other.write_bytes(files[path])
                        restored.symlink_to(other)
                    elif path == bad_path and mode == "corrupt":
                        restored.write_bytes(b"x" * len(files[path]))
                    else:
                        restored.write_bytes(files[path])
                return ""
            raise AssertionError(args)
        with patch.object(probe, "STATE", state), patch.object(probe, "_restic", side_effect=restic):
            return probe._restore_commonthing_artifacts(
                self.snapshot, self.snapshot_time, self.invocation,
            )

    def assert_proof(self, proof: dict, files: dict[str, bytes]) -> None:
        self.assertEqual(set(proof), {
            "schema_version", "kind", "result", "host", "root_execution", "repository",
            "repository_id", "backup_uuid", "snapshot_host", "snapshot_tag",
            "backup_invocation_id", "snapshot_id", "snapshot_created_at", "observed_at",
            "restore_mode", "restic_restore_exit_code", "verified_by",
            "source_latest_age_pull_receipt_sha256", "restored_files",
        })
        self.assertEqual(proof["kind"], "commonthing.restic-artifact-restore.v2")
        self.assertEqual(proof["snapshot_id"], self.snapshot)
        self.assertEqual(proof["backup_invocation_id"], self.invocation)
        self.assertEqual(proof["result"], "pass")
        self.assertEqual(proof["repository_id"], probe.REPOSITORY_ID)
        self.assertEqual(proof["backup_uuid"], probe.BACKUP_UUID)
        expected = {path: (len(data), hashlib.sha256(data).hexdigest()) for path, data in files.items()}
        self.assertEqual({row["archive_path"]: (row["bytes"], row["sha256"])
                          for row in proof["restored_files"]}, expected)
        self.assertEqual(proof["source_latest_age_pull_receipt_sha256"],
                         expected[f"{self.archive}/latest-pull.receipt"][1])
        self.assertNotIn("gzip_verified", proof)
        self.assertNotIn("decrypted_plaintext_sha256", proof)

    def test_exact_native_artifact_proof_and_cleanup(self) -> None:
        files = self.files()
        with tempfile.TemporaryDirectory() as state:
            self.assert_proof(self.exercise(Path(state), files), files)
            self.assertEqual(list(Path(state).iterdir()), [])
        self.assertTrue(self.stages)
        self.assertTrue(all(not stage.exists() for stage in self.stages))

    def test_missing_corrupt_symlink_and_oversize_artifact_rejected(self) -> None:
        cipher = f"{self.archive}/{self.name}.sql.gz.age"
        for mode in ("missing", "corrupt", "symlink", "oversize"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as state:
                with self.assertRaises((RuntimeError, ValueError)):
                    self.exercise(Path(state), self.files(), bad_path=cipher, mode=mode)
                self.assertEqual(list(Path(state).iterdir()), [])

    def test_unsafe_stale_and_inconsistent_metadata_rejected(self) -> None:
        pull = f"{self.archive}/latest-pull.receipt"
        plain = f"{self.archive}/{self.name}.sha256.manifest"
        age = f"{self.archive}/{self.name}.age.sha256.manifest"
        cases = [
            (pull, b"file=" + self.name.encode() + b".sql.gz.age", b"file=../../outside.sql.gz.age"),
            (pull, b"result=ok", b"result=failed"),
            (pull, b"result=ok", b"result=ok\nresult=ok"),
            (pull, b"pulled_at=" + datetime.fromtimestamp(self.snapshot_time - 100, timezone.utc).isoformat().encode(),
             b"pulled_at=2000-01-01T00:00:00Z"),
            (plain, b"publication_sequence=1", b"publication_sequence=2"),
            (age, b"sha256=" + self.cipher_sha.encode(), b"sha256=" + b"0" * 64),
        ]
        for path, old, new in cases:
            files = self.files()
            self.assertIn(old, files[path])
            files[path] = files[path].replace(old, new)
            with self.subTest(path=path, old=old), tempfile.TemporaryDirectory() as state:
                with self.assertRaises((RuntimeError, ValueError)):
                    self.exercise(Path(state), files)
                self.assertEqual(list(Path(state).iterdir()), [])


    def test_specific_proof_failure_does_not_invalidate_host(self) -> None:
        self.exercise_main(product_error=True, host_error=False)

    def test_host_failure_revokes_both_proofs(self) -> None:
        self.exercise_main(product_error=False, host_error=True)

    def test_success_publishes_separate_exact_native_proof(self) -> None:
        self.exercise_main(product_error=False, host_error=False)

    def test_product_restore_skips_when_host_budget_is_nearly_exhausted(self) -> None:
        self.exercise_main(product_error=True, host_error=False, budget_exhausted=True)

    def test_product_restore_skips_when_snapshot_near_expiry(self) -> None:
        self.exercise_main(product_error=True, host_error=False, freshness_exhausted=True)

    def exercise_main(self, *, product_error: bool, host_error: bool,
                      budget_exhausted: bool = False, freshness_exhausted: bool = False) -> None:
        files = self.files()
        with tempfile.TemporaryDirectory() as state:
            path = Path(state)
            record = self.exercise(path, files)
            host_file = path / "proof.json"
            product_file = path / probe.COMMONTHING_PROOF_NAME
            host_file.write_bytes(b"old host")
            product_file.write_bytes(b"old product")
            root_state = SimpleNamespace(lstat=lambda: SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o700, st_uid=0))
            writes = []
            observation_time = self.snapshot_time + probe.MAX_AGE_SECONDS - 60 if freshness_exhausted else self.now
            def write(data, *, path=None):
                target = host_file if path is None else path
                writes.append(target)
                target.write_text(json.dumps(data))
            def check(*args, **kwargs):
                self.assertEqual(args[0], "check")
                self.assertEqual(host_file.read_bytes(), b"old host")
                self.assertTrue(product_file.exists())
                if host_error:
                    raise RuntimeError("integrity check failed")
                return ""
            with (
                patch.object(probe, "STATE", root_state),
                patch.object(probe, "PROOF", host_file),
                patch.object(probe.os, "geteuid", return_value=0),
                patch.object(probe.sys, "argv", ["root-probe"]),
                patch.object(probe, "_mount_identity", return_value="/dev/sda1"),
                patch.object(probe, "_backup_timer_ready",
                             return_value=(self.invocation, self.now-800, self.now-400, 100, 200)),
                patch.object(probe, "_snapshot_for_backup_run", return_value=(self.snapshot, self.snapshot_time)),
                patch.object(probe, "_restore_digest", return_value="e" * 64),
                patch.object(probe.time, "time", side_effect=[self.now, observation_time, observation_time]),
                patch.object(probe.time, "monotonic", side_effect=[0, 71 * 60 if budget_exhausted else 1]),
                patch.object(probe, "_restore_commonthing_artifacts",
                             side_effect=probe.CommonthingUnavailable("product unavailable") if product_error else None,
                             return_value=record) as product_restore,
                patch.object(probe, "_next_check_part", return_value=1),
                patch.object(probe, "_require_backup_run_unchanged"),
                patch.object(probe, "_commit_check_part"),
                patch.object(probe, "_write_proof", side_effect=write),
                patch.object(probe, "_restic", side_effect=check),
            ):
                if host_error:
                    with self.assertRaisesRegex(RuntimeError, "integrity check failed"):
                        probe.main()
                else:
                    self.assertEqual(probe.main(), 0)
            if host_error or budget_exhausted or freshness_exhausted:
                product_restore.assert_not_called()
            else:
                product_restore.assert_called_once_with(self.snapshot, self.snapshot_time, self.invocation)
            if host_error:
                self.assertFalse(host_file.exists())
                self.assertFalse(product_file.exists())
                self.assertEqual(writes, [])
            else:
                self.assertEqual(json.loads(host_file.read_text())["kind"],
                                 "heim_pc.nixos_restic_recovery_root_proof")
                self.assertEqual(product_file.exists(), not product_error)
                self.assertEqual(writes, [host_file] if product_error else [host_file, product_file])
                if not product_error:
                    self.assert_proof(json.loads(product_file.read_text()), files)

    def test_native_restic_failures_revoke_host_and_product_proofs(self) -> None:
        for failure in (RuntimeError("native restic restore failed"),
                        RuntimeError("root-owned Restic restore type or size mismatch")):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as state:
                path = Path(state)
                host_file = path / "proof.json"
                product_file = path / probe.COMMONTHING_PROOF_NAME
                host_file.write_bytes(b"old host")
                product_file.write_bytes(b"old product")
                root_state = SimpleNamespace(lstat=lambda: SimpleNamespace(
                    st_mode=stat.S_IFDIR | 0o700, st_uid=0))
                with (
                    patch.object(probe, "STATE", root_state),
                    patch.object(probe, "PROOF", host_file),
                    patch.object(probe.os, "geteuid", return_value=0),
                    patch.object(probe.sys, "argv", ["root-probe"]),
                    patch.object(probe, "_mount_identity", return_value="/dev/sda1"),
                    patch.object(probe, "_backup_timer_ready",
                                 return_value=(self.invocation, self.now-800, self.now-400, 100, 200)),
                    patch.object(probe, "_snapshot_for_backup_run", return_value=(self.snapshot, self.snapshot_time)),
                    patch.object(probe, "_restore_digest", return_value="e" * 64),
                    patch.object(probe, "_restore_commonthing_artifacts", side_effect=failure),
                    patch.object(probe, "_next_check_part", return_value=1),
                    patch.object(probe, "_restic", return_value="") as check,
                    patch.object(probe, "_commit_check_part") as commit,
                    patch.object(probe, "_write_proof") as write,
                ):
                    with self.assertRaises(type(failure)):
                        probe.main()
                    check.assert_called_once_with("check", "--read-data-subset=1/10", "--retry-lock", "45m", timeout=65 * 60)
                    commit.assert_not_called()
                    write.assert_not_called()
                self.assertFalse(host_file.exists())
                self.assertFalse(product_file.exists())

    def test_native_restic_command_error_is_not_product_unavailability(self) -> None:
        with patch.object(probe, "_restic", side_effect=RuntimeError("native restic ls failed")):
            with self.assertRaisesRegex(RuntimeError, "native restic ls failed") as caught:
                probe._commonthing_snapshot_size(self.snapshot, self.archive + "/latest-pull.receipt", 4096)
            self.assertNotIsInstance(caught.exception, probe.CommonthingUnavailable)
        with patch.object(probe, "_restic", return_value=""):
            with self.assertRaises(probe.CommonthingUnavailable):
                probe._commonthing_snapshot_size(self.snapshot, self.archive + "/latest-pull.receipt", 4096)
        with patch.object(probe, "_restic", return_value="{invalid json"):
            with self.assertRaises(ValueError) as caught:
                probe._commonthing_snapshot_size(self.snapshot, self.archive + "/latest-pull.receipt", 4096)
            self.assertNotIsInstance(caught.exception, probe.CommonthingUnavailable)

    def test_product_only_timeout_is_not_native_integrity_failure(self) -> None:
        with patch.object(probe, "_restic", side_effect=subprocess.TimeoutExpired(["restic", "restore"], 240)):
            with self.assertRaisesRegex(probe.CommonthingUnavailable, "timed out"):
                probe._commonthing_restic("restore", self.snapshot, timeout=240)

    def test_stale_snapshot_and_manifest_disagreement_are_product_conditions(self) -> None:
        with patch.object(probe.time, "time", return_value=self.snapshot_time + probe.MAX_AGE_SECONDS + 1):
            with self.assertRaisesRegex(probe.CommonthingUnavailable, "snapshot is not fresh"):
                probe._restore_commonthing_artifacts(self.snapshot, self.snapshot_time, self.invocation)
        cipher = f"{self.archive}/{self.name}.sql.gz.age"
        with tempfile.TemporaryDirectory() as state:
            with self.assertRaisesRegex(probe.CommonthingUnavailable, "ciphertext digest mismatch"):
                self.exercise(Path(state), self.files(), bad_path=cipher, mode="corrupt")

    def test_only_owned_private_stale_stages_are_cleaned(self) -> None:
        with tempfile.TemporaryDirectory() as state:
            root = Path(state)
            stale = root / "commonthing-restic-restore-abcdefgh"
            stale.mkdir(mode=0o700)
            target = root / "untouched"
            target.mkdir()
            (target / "sentinel").write_text("keep")
            (stale / "nested-link").symlink_to(target)
            link = root / "commonthing-restic-restore-ijklmnop"
            link.symlink_to(target)
            unsafe = root / "commonthing-restic-restore-qrstuvwx"
            unsafe.mkdir(mode=0o755)
            unsafe.chmod(0o755)
            wrong_name = root / "commonthing-restic-restore-unrelated"
            wrong_name.mkdir(mode=0o700)
            with patch.object(probe, "STATE", root):
                probe._cleanup_commonthing_stages()
            self.assertFalse(stale.exists())
            self.assertTrue(link.is_symlink())
            self.assertTrue(unsafe.exists())
            self.assertTrue(wrong_name.exists())
            self.assertEqual((target / "sentinel").read_text(), "keep")

    def test_insufficient_disk_reserve_refuses_before_restore(self) -> None:
        files = self.files()
        with tempfile.TemporaryDirectory() as state:
            with patch.object(probe.shutil, "disk_usage", return_value=SimpleNamespace(free=0)):
                with self.assertRaisesRegex(RuntimeError, "disk reserve"):
                    self.exercise(Path(state), files)
            self.assertEqual(self.stages, [])
            self.assertEqual(list(Path(state).iterdir()), [])


    def test_real_disposable_restic_repository_restore(self) -> None:
        restic = shutil.which("restic")
        if restic is None:
            self.skipTest("Restic unavailable")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / "repository"
            state = root / "state"
            state.mkdir()
            self.archive = str(root / "archive")
            files = self.files()
            for name, payload in files.items():
                target = Path(name)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(payload)
            env = dict(os.environ, RESTIC_PASSWORD="disposable-test-only")
            def cmd(*args):
                return subprocess.run(
                    [restic, "--repo", str(repo), *args], env=env, check=True,
                    capture_output=True, timeout=60, text=True,
                ).stdout
            cmd("init")
            cmd("backup", self.archive)
            rows = json.loads(cmd("snapshots", "--json"))
            self.assertEqual(len(rows), 1)
            self.snapshot = rows[0]["id"]
            self.snapshot_time = int(datetime.fromisoformat(rows[0]["time"]).timestamp())
            # No production repo or identity is used by this test fixture.
            def native(*args, **kwargs):
                return cmd(*args)
            with (patch.object(probe, "STATE", state),
                  patch.object(probe, "COMMONTHING_ARCHIVE", Path(self.archive)),
                  patch.object(probe, "_restic", side_effect=native)):
                proof = probe._restore_commonthing_artifacts(
                    self.snapshot, self.snapshot_time, self.invocation,
                )
            self.assert_proof(proof, files)
            self.assertEqual(list(state.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
