"""Bounded passive incident recorder: offline and opt-in Nix profile tests."""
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

    def test_journal_query_uses_allowlist_and_separate_manager_match(self):
        args = rec.journal_args("/journalctl", 1000, 1, 2)
        self.assertIn("_PID=1", args)
        self.assertIn("+", args)
        self.assertIn("_UID=1000", args)
        self.assertIn("-n", args)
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
