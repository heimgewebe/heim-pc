"""Bounded passive incident recorder: offline and opt-in Nix profile tests."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import incident_recorder as rec

BOOT = "a" * 32
NOW = 1_795_900_000


def row(i=1, **overrides):
    data = {
        "MESSAGE_ID": rec.FAILURE_ID, "USER_UNIT": "example.service",
        "UNIT_RESULT": "exit-code", "_SYSTEMD_USER_UNIT": "init.scope",
        "_UID": "1000", "_COMM": "systemd", "_BOOT_ID": BOOT,
        "__CURSOR": "cursor-" + str(i),
        "__REALTIME_TIMESTAMP": str((NOW - 30) * 1_000_000 + i),
        "_SYSTEMD_INVOCATION_ID": "b" * 32, "MESSAGE": "private text",
    }
    return {**data, **overrides}


def initial():
    return {"schema_version": 1, "events": [], "gap_count": 0,
            "evicted_events": 0, "last_scan": None, "last_gap": None}


class IncidentRecorderTests(unittest.TestCase):
    def test_manager_filter_and_metadata_projection(self):
        e = rec.event_from_row(row(), 1000)
        self.assertEqual(e["scope"], "user")
        self.assertEqual(e["unit"], "example.service")
        self.assertIsNone(e["unit_invocation_id"])
        self.assertNotIn("private text", json.dumps(e))
        self.assertNotIn("cursor-1", json.dumps(e))
        self.assertIsNone(rec.event_from_row(row(_UID="1001"), 1000))
        self.assertIsNone(rec.event_from_row(row(_COMM="other"), 1000))
        self.assertIsNone(rec.event_from_row(row(USER_UNIT=["a", "b"]), 1000))
        e = rec.event_from_row(row(_PID="1", UNIT="system.service",
                                   INVOCATION_ID="c" * 32), 1000)
        self.assertEqual(e["scope"], "system")
        self.assertEqual(e["unit_invocation_id"], "c" * 32)

    def test_failed_unit_invocation_uses_matching_manager_scope(self):
        user_id, system_id = "d" * 32, "e" * 32
        event = rec.event_from_row(row(
            USER_INVOCATION_ID=user_id, INVOCATION_ID=system_id
        ), 1000)
        self.assertEqual(event["scope"], "user")
        self.assertEqual(event["unit_invocation_id"], user_id)

        event = rec.event_from_row(row(
            _PID="1", UNIT="system.service",
            INVOCATION_ID=system_id, USER_INVOCATION_ID=user_id,
        ), 1000)
        self.assertEqual(event["scope"], "system")
        self.assertEqual(event["unit_invocation_id"], system_id)

        for invalid in (None, "", "not-an-id", [user_id]):
            with self.subTest(scope="user", invalid=invalid):
                event = rec.event_from_row(row(
                    USER_INVOCATION_ID=invalid, INVOCATION_ID=system_id
                ), 1000)
                self.assertIsNone(event["unit_invocation_id"])
            with self.subTest(scope="system", invalid=invalid):
                event = rec.event_from_row(row(
                    _PID="1", UNIT="system.service",
                    INVOCATION_ID=invalid, USER_INVOCATION_ID=user_id,
                ), 1000)
                self.assertIsNone(event["unit_invocation_id"])
        self.assertIsNone(rec.event_from_row(
            row(_UID="1001", USER_INVOCATION_ID=user_id), 1000
        ))

    def test_scan_bounds_and_invalid_metadata(self):
        text = "\n".join(json.dumps(row(i)) for i in range(rec.MAX_SCAN + 1))
        events, gaps, invalid = rec.parse_scan(text, 1000, NOW - 60, NOW)
        self.assertEqual(len(events), rec.MAX_SCAN)
        self.assertEqual(gaps, ["scan_limit_reached"])
        self.assertEqual(invalid, 0)
        events, gaps, invalid = rec.parse_scan(
            json.dumps(row(__REALTIME_TIMESTAMP="1")) + "\n{broken",
            1000, NOW - 60, NOW,
        )
        self.assertEqual(events, [])
        self.assertEqual(gaps, ["invalid_metadata"])
        self.assertEqual(invalid, 2)

    def test_closest_preceding_same_boot_only(self):
        e = rec.event_from_row(row(), 1000)
        stamp = e["realtime_us"]
        obj = {"runtime_identity": {"system_closure": "/nix/store/sample"},
               "observation_complete": True,
               "memory": {"available_bytes": 1000, "total_bytes": 2000},
               "pressure": {"some": {"avg10": 0.1}, "full": {"avg10": 0}},
               "top_processes": [{"name": "private text"}]}
        samples = [
            (BOOT, stamp - 10_000_000, obj, "a" * 64),
            (BOOT, stamp - 30_000_000, obj, "b" * 64),
            (BOOT, stamp + 1, obj, "c" * 64),
            ("b" * 32, stamp - 1, obj, "d" * 64),
        ]
        result = rec.preceding_sample(e, samples, None)
        self.assertEqual(result["sample_sha256"], "a" * 64)
        self.assertEqual(result["age_us"], 10_000_000)
        self.assertEqual(result["memory"]["available_bytes"], 1000)
        self.assertNotIn("private text", json.dumps(result))
        self.assertEqual(rec.preceding_sample(e, samples[2:], None)["status"],
                         "no_recent_preceding_same_boot_sample")
        self.assertEqual(rec.preceding_sample(e, [], "memory_history_unavailable")["status"],
                         "memory_history_unavailable")

    def test_dedup_retention_and_gap_persistence(self):
        state = initial()
        events = [rec.event_from_row(row(i), 1000) for i in range(rec.MAX_EVENTS + 2)]
        state = rec.update(state, events, [], None, NOW - 60, NOW,
                           ["scan_limit_reached"], 0)
        self.assertEqual(len(state["events"]), rec.MAX_EVENTS)
        self.assertEqual(state["evicted_events"], 2)
        self.assertEqual(state["gap_count"], 1)
        state2 = rec.update(state, events[-10:], [], None, NOW - 60, NOW + 60, [], 0)
        self.assertEqual(state2["events"], state["events"])
        self.assertEqual(state2["last_scan"]["new_events"], 0)
        self.assertEqual(state2["last_gap"], state["last_gap"])

    def test_window_explicit_gaps_and_overlap(self):
        self.assertEqual(rec.scan_window(None, NOW), (NOW - 600, ["initial_window"]))
        self.assertEqual(rec.scan_window(NOW - 60, NOW), (NOW - 120, []))
        self.assertEqual(rec.scan_window(NOW - 90000, NOW),
                         (NOW - 86400, ["catchup_limited"]))
        self.assertEqual(rec.scan_window(NOW + 1, NOW), (NOW - 600, ["clock_regressed"]))

    def test_atomic_state_and_failed_query_preserves_prior_state(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            root.chmod(0o750)
            p = root / "incidents.json"
            fake = subprocess.CompletedProcess([], 0, json.dumps(row()), "")
            with patch.object(rec.subprocess, "run", return_value=fake):
                result = rec.run(root, root / "missing", "/bin/journalctl", 1000, now=NOW)
            self.assertEqual(result["new_events"], 1)
            self.assertEqual(p.stat().st_mode & 0o777, 0o640)
            state = rec.read_state(p)
            self.assertEqual(state["events"][0]["memory_context"]["status"],
                             "memory_history_unavailable")
            old = p.read_bytes()
            with patch.object(rec.subprocess, "run", side_effect=subprocess.TimeoutExpired("journalctl", 15)):
                with self.assertRaises(subprocess.TimeoutExpired):
                    rec.run(root, root / "missing", "/bin/journalctl", 1000, now=NOW + 60)
            self.assertEqual(p.read_bytes(), old)
            p.unlink()
            p.symlink_to(root / "missing")
            with self.assertRaises(OSError):
                rec.read_state(p)

    def test_history_file_parsing_bounds_and_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "history"
            payload = {"schema_version": 1, "runtime_identity": {"boot_id": BOOT},
                       "observed_at": "2026-11-29T10:00:00+00:00"}
            p.write_text(json.dumps(payload) + "\ninvalid\n")
            samples, gap = rec.history_samples(p)
            self.assertEqual(len(samples), 1)
            self.assertIsNone(gap)
            self.assertEqual(samples[0][0], BOOT)
            self.assertEqual(len(samples[0][3]), 64)
            p.chmod(0o666)
            self.assertEqual(rec.history_samples(p)[1], "memory_history_unreadable")

    def test_kernel_oom_victim_only_and_no_raw_message(self):
        victim = {"_TRANSPORT": "kernel", "_BOOT_ID": BOOT, "__CURSOR": "kernel-cursor",
                  "__REALTIME_TIMESTAMP": str((NOW - 20) * 1_000_000),
                  "MESSAGE": "Out of memory: Killed process 123 (private process) total-vm:99kB, anon-rss:42kB, file-rss:3kB, shmem-rss:0kB"}
        e = rec.oom_event_from_row(victim)
        self.assertEqual(e["event_type"], "oom_kill")
        self.assertEqual(e["victim_pid"], 123)
        self.assertEqual(e["constraint"], "non_memcg_or_unknown")
        self.assertEqual(e["victim_rss"], {"anon_rss_bytes": 43008, "file_rss_bytes": 3072, "shmem_rss_bytes": 0})
        self.assertNotIn("private process", json.dumps(e))
        self.assertNotIn("kernel-cursor", json.dumps(e))
        fake = rec.oom_event_from_row({**victim, "MESSAGE": "Out of memory: Killed process 123 (anon-rss:9kB)"})
        self.assertEqual(fake["victim_rss"], {})
        self.assertIsNone(rec.oom_event_from_row({**victim, "_TRANSPORT": "journal"}))
        self.assertIsNone(rec.oom_event_from_row({**victim, "MESSAGE": "oom-kill:constraint=CONSTRAINT_NONE"}))
        self.assertIsNone(rec.oom_event_from_row({**victim, "MESSAGE": "Out of memory: Killed process 0 (bad)"}))
        c = rec.oom_event_from_row({**victim, "MESSAGE": victim["MESSAGE"].replace("Out of memory", "Memory cgroup out of memory")})
        self.assertEqual(c["constraint"], "memory_cgroup")

    def test_kernel_scan_retains_newest_and_explicit_gaps(self):
        rows = [{"_TRANSPORT": "kernel", "_BOOT_ID": BOOT, "__CURSOR": f"c{i}",
                 "__REALTIME_TIMESTAMP": str((NOW - 20) * 1_000_000 + i),
                 "MESSAGE": f"Out of memory: Killed process {i+1} (test)"}
                for i in reversed(range(rec.MAX_SCAN + 1))]
        events, gaps, invalid = rec.parse_oom_scan("\n".join(map(json.dumps, rows)), NOW - 60, NOW)
        self.assertEqual(len(events), rec.MAX_SCAN)
        self.assertEqual(events[0]["victim_pid"], rec.MAX_SCAN + 1)
        self.assertEqual(events[-1]["victim_pid"], 2)
        self.assertEqual(gaps, ["scan_limit_reached"])
        self.assertEqual(invalid, 0)
        events, gaps, invalid = rec.parse_oom_scan("{bad", NOW - 60, NOW)
        self.assertEqual((events, gaps, invalid), ([], ["invalid_metadata"], 1))

    def test_kernel_query_failure_does_not_block_systemd_or_advance_checkpoint(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            root.chmod(0o750)
            p = root / "incidents.json"
            system = subprocess.CompletedProcess([], 0, json.dumps(row()), "")
            empty = subprocess.CompletedProcess([], 1, "", "")
            error = subprocess.CompletedProcess([], 1, "", "journal access failed")
            with patch.object(rec.subprocess, "run", side_effect=[system, empty]):
                rec.run(root, root / "missing", "/bin/journalctl", 1000, now=NOW)
            self.assertEqual(rec.read_state(p)["last_oom_scan"], NOW)
            system2 = subprocess.CompletedProcess([], 0, json.dumps(row(2)), "")
            with patch.object(rec.subprocess, "run", side_effect=[system2, error]):
                scan = rec.run(root, root / "missing", "/bin/journalctl", 1000, now=NOW + 60)
            state = rec.read_state(p)
            self.assertEqual(scan["new_events"], 1)
            self.assertFalse(scan["kernel_oom"]["query_succeeded"])
            self.assertIn("kernel_oom:query_failed", scan["gaps"])
            self.assertEqual(state["last_oom_scan"], NOW)
            self.assertEqual(state["last_scan"]["until_unix"], NOW + 60)
            self.assertEqual(len(state["events"]), 2)
            with patch.object(rec.subprocess, "run", side_effect=[system2, subprocess.TimeoutExpired("journalctl", 6)]):
                rec.run(root, root / "missing", "/bin/journalctl", 1000, now=NOW + 120)
            self.assertEqual(rec.read_state(p)["last_oom_scan"], NOW)

    def test_kernel_warning_preserves_checkpoint_and_reports_gap(self):
        warning = subprocess.CompletedProcess([], 0, "", "journal diagnostic")
        with patch.object(rec.subprocess, "run", return_value=warning):
            events, scan, checkpoint = rec.scan_kernel_oom("/journalctl", NOW - 60, NOW)
        self.assertEqual(events, [])
        self.assertIn("journal_diagnostic", scan["gaps"])
        self.assertEqual(checkpoint, NOW - 60)

    def test_kernel_event_correlates_and_deduplicates_in_existing_state(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            root.chmod(0o750)
            p = root / "incidents.json"
            history = root / "history"
            from datetime import datetime, timezone
            sample = {"schema_version": 1, "runtime_identity": {"boot_id": BOOT},
                      "observed_at": datetime.fromtimestamp(NOW - 25, timezone.utc).isoformat(),
                      "observation_complete": True}
            history.write_text(json.dumps(sample) + "\n")
            old = rec.update(initial(), [], [], None, NOW - 120, NOW - 60, [], 0)
            old.pop("last_oom_scan")  # schema-v1 state from previous release
            rec.write_state(p, old)
            kernel = subprocess.CompletedProcess([], 0, json.dumps({
                "_TRANSPORT": "kernel", "_BOOT_ID": BOOT, "__CURSOR": "oom-cursor",
                "__REALTIME_TIMESTAMP": str((NOW - 20) * 1000000),
                "MESSAGE": "Memory cgroup out of memory: Killed process 123 (private)"}), "")
            system = subprocess.CompletedProcess([], 0, "", "")
            with patch.object(rec.subprocess, "run", side_effect=[system, kernel]):
                rec.run(root, history, "/bin/journalctl", 1000, now=NOW)
            state = rec.read_state(p)
            self.assertEqual(len(state["events"]), 1)
            e = state["events"][0]
            self.assertEqual(e["memory_context"]["status"], "preceding_sample")
            self.assertEqual(e["memory_context"]["age_us"], 5000000)
            self.assertEqual(state["last_oom_scan"], NOW)
            with patch.object(rec.subprocess, "run", side_effect=[system, kernel]):
                scan = rec.run(root, history, "/bin/journalctl", 1000, now=NOW + 30)
            self.assertEqual(scan["new_events"], 0)

    def test_pstore_projection_actual_layout_no_raw_data_or_mutation(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            group = root / "1788629783" / "001"
            group.mkdir(parents=True)
            p = group / "dmesg.txt"
            raw = b"private secret token\nKernel panic - not syncing: private reason\nOops: 1\n"
            p.write_bytes(raw)
            (group / "dmesg-efi_pstore-178862978301001").write_bytes(b"private fragment")
            before = p.stat()
            result = rec.scan_pstore(root, now=NOW)
            self.assertEqual(result["status"], "observed")
            self.assertEqual(result["gaps"], [])
            self.assertEqual(result["records"], [{
                "source": "1788629783/001/dmesg.txt", "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw), "archive_mtime_ns": before.st_mtime_ns,
                "event_class": "marker_present", "markers": ["panic", "oops"],
            }])
            self.assertNotIn("private", json.dumps(result))
            self.assertEqual(p.read_bytes(), raw)
            self.assertEqual(p.stat().st_mtime_ns, before.st_mtime_ns)
            self.assertEqual(rec.scan_pstore(root, now=NOW + 60)["records"], result["records"])
            p.write_bytes(b"unclassified archive")
            self.assertEqual(rec.scan_pstore(root, now=NOW)["records"][0]["event_class"], "unknown")

    def test_pstore_empty_missing_and_failed_read(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.assertEqual(rec.scan_pstore(root, now=NOW)["status"], "empty")
            self.assertEqual(rec.scan_pstore(root / "missing", now=NOW)["gaps"], ["archive_unavailable"])
            group = root / "1788629783" / "001"
            group.mkdir(parents=True)
            self.assertIn("archive_record_missing", rec.scan_pstore(root, now=NOW)["gaps"])
            (group / "dmesg.txt").write_bytes(b"not readable")
            with patch.object(rec, "bounded_read", side_effect=PermissionError("private reason")):
                result = rec.scan_pstore(root, now=NOW)
            self.assertEqual(result["status"], "incomplete")
            self.assertEqual(result["records"], [])
            self.assertIn("archive_record_unreadable_unsafe_or_oversized", result["gaps"])
            self.assertNotIn("private reason", json.dumps(result))

    def test_pstore_rejects_oversized_symlink_hardlink_and_untrusted_directory(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            group = root / "1788629783" / "001"
            group.mkdir(parents=True)
            p = group / "dmesg.txt"
            p.write_bytes(b"x" * (rec.MAX_PSTORE_BYTES + 1))
            self.assertEqual(rec.scan_pstore(root, now=NOW)["records"], [])
            self.assertIn("archive_record_unreadable_unsafe_or_oversized", rec.scan_pstore(root, now=NOW)["gaps"])
            p.unlink()
            target = root / "private"
            target.write_bytes(b"private")
            p.symlink_to(target)
            self.assertEqual(rec.scan_pstore(root, now=NOW)["records"], [])
            p.unlink()
            os.link(target, p)
            self.assertEqual(rec.scan_pstore(root, now=NOW)["records"], [])
            p.unlink()
            p.write_bytes(b"valid")
            group.chmod(0o777)
            self.assertEqual(rec.scan_pstore(root, now=NOW)["records"], [])
            group.chmod(0o755)
            p.chmod(0o666)
            self.assertEqual(rec.scan_pstore(root, now=NOW)["records"], [])
            p.chmod(0o644)
            self.assertEqual(rec.scan_pstore(root, now=NOW)["records"][0]["bytes"], 5)

    def test_pstore_changed_archive_and_unsafe_layout_are_explicit_gaps(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            group = root / "1788629783" / "001"
            group.mkdir(parents=True)
            p = group / "dmesg.txt"
            p.write_bytes(b"before")
            original = rec.bounded_read

            def changed(path, limit, **kwargs):
                raw = original(path, limit, **kwargs)
                path.write_bytes(b"after change")
                return raw

            with patch.object(rec, "bounded_read", side_effect=changed):
                result = rec.scan_pstore(root, now=NOW)
            self.assertEqual(result["records"], [])
            self.assertIn("archive_changed_during_read", result["gaps"])
            (group.parent / "002").symlink_to(group, target_is_directory=True)
            (root / "unexpected private filename").mkdir()
            result = rec.scan_pstore(root, now=NOW)
            self.assertEqual(len(result["records"]), 1)
            self.assertIn("archive_record_unreadable_unsafe_or_oversized", result["gaps"])
            self.assertIn("unsupported_archive_layout", result["gaps"])
            self.assertNotIn("private filename", json.dumps(result))

    def test_pstore_scan_bounds_and_existing_state_integration(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            archive = root / "pstore"
            group = archive / "1788629783" / "001"
            group.mkdir(parents=True)
            (group / "dmesg.txt").write_bytes(b"historical marker-free record")
            state_dir = root / "state"
            state_dir.mkdir(mode=0o750)
            state_dir.chmod(0o750)
            system = subprocess.CompletedProcess([], 0, json.dumps(row()), "")
            kernel = subprocess.CompletedProcess([], 1, "", "")
            with patch.object(rec.subprocess, "run", side_effect=[system, kernel]):
                rec.run(state_dir, root / "missing", "/journalctl", 1000, now=NOW, pstore_root=archive)
            state = rec.read_state(state_dir / "incidents.json")
            self.assertEqual(len(state["events"]), 1)
            self.assertEqual(state["pstore"]["status"], "observed")
            for i in range(2, rec.MAX_PSTORE_RECORDS + 2):
                g = group.parent / str(i).zfill(3)
                g.mkdir()
                (g / "dmesg.txt").write_bytes(b"record")
            bounded = rec.scan_pstore(archive, now=NOW)
            self.assertEqual(len(bounded["records"]), rec.MAX_PSTORE_RECORDS)
            self.assertIn("record_limit_reached", bounded["gaps"])
            with patch.object(rec, "MAX_PSTORE_ENTRIES", 1):
                limited = rec.scan_pstore(archive, now=NOW)
            self.assertEqual(limited["records"], [])
            self.assertIn("entry_limit_reached", limited["gaps"])

    def test_journal_query_uses_allowlist_and_separate_manager_match(self):
        args = rec.journal_args("/journalctl", 1000, 1, 2)
        self.assertIn("_PID=1", args)
        self.assertIn("+", args)
        self.assertIn("_UID=1000", args)
        self.assertIn("-n", args)
        self.assertIn("INVOCATION_ID", rec.FIELDS.split(","))
        self.assertIn("USER_INVOCATION_ID", rec.FIELDS.split(","))
        self.assertNotIn("_SYSTEMD_INVOCATION_ID", rec.FIELDS.split(","))
        self.assertNotIn("MESSAGE", rec.FIELDS.split(","))
        self.assertNotIn("_CMDLINE", rec.FIELDS.split(","))


@unittest.skipUnless(os.environ.get("HEIM_PC_INCIDENT_NIX_TEST") == "1",
                     "opt-in locked Nix profile evaluation")
class IncidentProfileTests(unittest.TestCase):
    def test_only_grabowski_production_profile_enables_recorder(self):
        for profile, expected in [
            ("heim-pc-seagate-grabowski-headless-candidate", True),
            ("heim-pc-vm", False),
        ]:
            with self.subTest(profile=profile):
                result = subprocess.run([
                    "nix", "--extra-experimental-features", "nix-command flakes",
                    "eval", "--offline", "--json", "--apply",
                    'c: { service = c.systemd.services ? heim-pc-incident-recorder; timer = c.systemd.timers ? heim-pc-incident-recorder; }',
                    f"./nixos/system#nixosConfigurations.{profile}.config",
                ], cwd=ROOT, capture_output=True, text=True, timeout=120, check=True)
                self.assertEqual(json.loads(result.stdout), {"service": expected, "timer": expected})

    def test_production_service_uses_immutable_command_and_bounded_state(self):
        result = subprocess.run([
            "nix", "--extra-experimental-features", "nix-command flakes",
            "eval", "--offline", "--json", "--apply",
            'c: let s = c.systemd.services.heim-pc-incident-recorder.serviceConfig; '
            'in { inherit (s) ExecStart User Group StateDirectory StateDirectoryMode '
            'NoNewPrivileges CapabilityBoundingSet ProtectSystem MemoryMax TimeoutStartSec; }',
            "./nixos/system#nixosConfigurations.heim-pc-seagate-grabowski-headless-candidate.config",
        ], cwd=ROOT, capture_output=True, text=True, timeout=120, check=True)
        s = json.loads(result.stdout)
        self.assertIn("/nix/store/", s["ExecStart"])
        self.assertIn("incident_recorder.py", s["ExecStart"])
        self.assertEqual(s["User"], "root")
        self.assertEqual(s["Group"], "grabowski")
        self.assertEqual(s["StateDirectory"], "heim-pc/incidents")
        self.assertEqual(s["StateDirectoryMode"], "0750")
        self.assertTrue(s["NoNewPrivileges"])
        self.assertEqual(s["CapabilityBoundingSet"], "")
        self.assertEqual(s["ProtectSystem"], "strict")
        self.assertEqual(s["MemoryMax"], "128M")
        self.assertEqual(s["TimeoutStartSec"], "25s")


if __name__ == "__main__":
    unittest.main()
