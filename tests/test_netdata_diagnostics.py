"""Regression tests for the actual NixOS-packaged Netdata diagnostic."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / "nixos/system/modules/netdata-diagnostics.py"
spec = importlib.util.spec_from_file_location("netdata_diagnostics", SOURCE)
monitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(monitor)

CPU = "sensors.temperature_k10temp-pci-00c3_temp1_Tctl_input"
DISK = "btrfs.device_errors_fixture"
COUNTERS = ["write_errs", "read_errs", "flush_errs", "corruption_errs", "generation_errs"]
NOW = 1800000000


def state():
    return {"schema_version": 1, "active": {}, "counters": {}, "pending": [], "failures": 0}


def counter_key():
    return DISK + ":corruption_errs"


class SmartTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.log = root / "example-private.nvme.csv"
        self.public = root / "samples.json"
        for name, value in (("SMART_DIR", root), ("SMART_SAMPLES", self.public), ("NVME_MODELS", {"wd": "example"})):
            p = patch.object(monitor, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.s = state()

    def publish(self):
        self.public.write_text(json.dumps(monitor.smart_snapshot()))

    def sample(self, warning, media):
        self.log.write_text(f"2026-12-27 10:16:26;\tcritical-warning;{warning};"
                            f"\tmedia-errors;{media};\tnum-err-log-entries;380;\n")
        self.publish()
        return self.log.stat().st_mtime_ns + 1000000000

    def test_session_needs_no_raw_access_and_gets_only_two_counters(self):
        now = self.sample(1, 4)
        self.assertEqual(json.loads(self.public.read_text()),
                         {"wd": [1, 4, self.log.stat().st_mtime]})
        with patch.object(monitor, "SMART_DIR", None):
            self.assertEqual(monitor.check_smart(self.s, now), [])
        self.assertEqual(self.s["smart"]["wd"]["media"], 4)

    def test_short_or_invalid_publication_never_clears_an_episode(self):
        now = self.sample(1, 3)
        monitor.check_smart(self.s, now)
        for data in ("", "{", "null", '{"wd":[false,2,1]}', '{"wd":[0,-1,1]}'):
            self.public.write_text(data)
            self.assertEqual(monitor.check_smart(self.s, now + 10**9), [])
            self.assertEqual(self.s["smart"]["wd"]["warning"], 1)
            self.assertEqual(monitor.check_smart(self.s, now + 5000 * 10**9),
                             ["smart_unavailable_wd"])
        self.assertEqual([e["key"] for e in self.s["pending"]],
                         ["smartd_wd_critical_warning", "smartd_wd_media_errors"])

    def test_warning_changes_deduplication_and_counter_reset(self):
        for i, (warning, media) in enumerate([(0, 0), (1, 0), (1, 0), (3, 0),
                                               (1, 0), (0, 1), (0, 0), (1, 1)]):
            now = self.sample(warning, media)
            self.assertEqual(monitor.check_smart(self.s, now + i), [])
        pending = self.s["pending"]
        self.assertEqual(len(pending), 5)
        self.assertEqual(len({p["event"] for p in pending}), 5)
        self.assertEqual(pending[0]["fields"]["alarm"], "smartd_wd_critical_warning_1")
        self.assertNotIn("private", json.dumps(self.s))

    def test_rotation_gap_preserves_warning_and_expires(self):
        now = self.sample(1, 0)
        monitor.check_smart(self.s, now)
        self.log.unlink()
        self.publish()
        self.assertEqual(monitor.check_smart(self.s, now + 1800 * 10**9), [])
        self.assertEqual(monitor.check_smart(self.s, now + 5000 * 10**9),
                         ["smart_unavailable_wd"])
        self.assertEqual(monitor.check_smart(self.s, self.sample(1, 0)), [])
        self.assertEqual(len(self.s["pending"]), 1)

    def test_invalid_stale_and_ambiguous_never_clear_or_invent_health(self):
        now = self.sample(1, 4)
        for data in ("partial", "t;critical-warning;1;media-errors;-1;\n",
                     "t;critical-warning;1;critical-warning;0;media-errors;0;\n"):
            self.log.write_text(data)
            self.publish()
            self.assertTrue(monitor.check_smart(self.s, now + 10**9))
        now = self.sample(0, 0)
        self.assertTrue(monitor.check_smart(self.s, now + 5000 * 10**9))
        (self.log.parent / "example-other.nvme.csv").touch()
        self.publish()
        self.assertTrue(monitor.check_smart(self.s, now))
        self.assertEqual(self.s["pending"], [])


class WatchTelemetryTests(unittest.TestCase):
    def setUp(self):
        self.charts = {
            CPU: {"context": "system.hw.sensor.temperature.input", "update_every": 10},
            DISK: {"context": "btrfs.device_errors"},
        }
        self.temp = 90
        self.counter = 334
        self.stale = False
        self.null_last = False
        self.incomplete = False
        self.patches = [
            patch.object(monitor, 'NVME_MODELS', {}),
            patch.object(monitor, "request", lambda path: {"charts": self.charts}),
            patch.object(monitor, "alarms", lambda: []),
            patch.object(monitor, "history", self.history),
            patch.object(monitor.time, "time", lambda: NOW),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def history(self, chart, *args, **kwargs):
        age = 100 if self.stale else 0
        if chart == CPU:
            rows = [[NOW - 300 + i * 10 - age,
                     None if self.null_last and i == 30 else self.temp]
                    for i in range(1, 31)]
            return ["time", "input"], rows
        return ["time", *COUNTERS], [[NOW - age, 0, 0, 0, self.counter,
                                      None if self.incomplete else 0]]

    def test_missing_thermal_preserves_episode_and_independent_counter_increase(self):
        s = state()
        self.assertEqual(monitor.poll(s, 1), [])
        self.assertIn("cpu_thermal", s["active"])
        self.temp = 87
        self.assertEqual(monitor.poll(s, 2), [])
        self.assertIn("cpu_thermal", s["active"])
        cpu = self.charts.pop(CPU)
        self.counter = 335
        for i in range(3, 6):
            self.assertEqual(monitor.poll(s, i), ["cpu_tctl_missing"])
        self.assertEqual(s["failures"], 3)
        self.assertIn("cpu_thermal", s["active"])
        self.assertEqual(s["counters"][counter_key()], 335)
        self.assertEqual(sum(e["key"] == "netdata_unavailable" for e in s["pending"]), 1)
        self.assertTrue(any(e["key"] == "btrfs:" + counter_key() for e in s["pending"]))
        self.charts[CPU] = cpu
        self.temp = 80
        self.assertEqual(monitor.poll(s, 6), [])
        self.assertEqual(s["failures"], 0)
        self.assertNotIn("cpu_thermal", s["active"])

    def test_six_second_tctl_keeps_five_minute_coverage(self):
        s = state()
        self.assertEqual(monitor.poll(s, 0), [])
        self.assertIn("cpu_thermal", s["active"])
        self.charts[CPU]["update_every"] = 6
        # Four missed samples at startup; older heat must not affect recovery.
        rows = [[NOW - 6 * i, 90 if i >= 50 else None if i >= 46 else 80]
                for i in reversed(range(70))]

        def history(chart, *args, **kwargs):
            if chart == CPU:
                self.assertEqual(args, (5, 300))
                return ["time", "input"], rows
            return self.history(chart, *args, **kwargs)

        with patch.object(monitor, "history", history):
            self.assertEqual(monitor.poll(s, 1), [])
            self.assertNotIn("cpu_thermal", s["active"])
            rows[:] = [[NOW - 6 * i, 90] for i in reversed(range(40))]
            self.assertEqual(monitor.poll(s, 2), [])
            self.assertIn("cpu_thermal", s["active"])
            rows.pop(0)
            rows.insert(0, [NOW - 300, 80])
            self.assertEqual(monitor.poll(s, 3), ["cpu_tctl_incomplete_or_stale"])
            self.assertIn("cpu_thermal", s["active"])

    def test_missing_btrfs_does_not_hide_heat(self):
        s = state()
        del self.charts[DISK]
        self.assertEqual(monitor.poll(s, 1), ["btrfs_counters_missing"])
        self.assertIn("cpu_thermal", s["active"])
        self.assertEqual(s["failures"], 1)

    def test_stale_incomplete_and_null_measurements_are_not_success(self):
        s = state()
        self.incomplete = True
        self.assertEqual(monitor.poll(s, 1), ["btrfs_counters_incomplete"])
        self.stale = True
        self.assertEqual(set(monitor.poll(s, 2)),
                         {"cpu_tctl_incomplete_or_stale", "btrfs_counters_stale"})
        self.stale = self.incomplete = False
        self.null_last = True
        self.assertEqual(monitor.poll(s, 3), ["cpu_tctl_incomplete_or_stale"])
        self.assertEqual(s["failures"], 3)
        self.null_last = False
        self.assertEqual(monitor.poll(s, 4), [])
        self.assertEqual(s["failures"], 0)

    def test_both_collectors_missing_raise_one_failure_per_episode(self):
        s = state()
        self.charts.clear()
        for i in range(1, 4):
            self.assertEqual(set(monitor.poll(s, i)),
                             {"cpu_tctl_missing", "btrfs_counters_missing"})
        self.assertEqual(s["failures"], 3)
        self.assertEqual(len(s["pending"]), 1)
        self.assertEqual(s["pending"][0]["key"], "netdata_unavailable")


class PodmanTransportTests(unittest.TestCase):
    def test_native_when_netlink_is_available(self):
        with patch.object(monitor.socket, "socket"):
            self.assertEqual(monitor.podman_command(), ["podman", "--remote=false"])

    def test_only_unsupported_family_selects_the_socket(self):
        with patch.object(monitor.socket, "socket",
                          side_effect=PermissionError(monitor.errno.EPERM, "denied")):
            with self.assertRaises(PermissionError):
                monitor.podman_command()

    def activate(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def restricted(self, uid=1000, mode=0o40700, available=True):
        self.activate(patch.object(monitor.socket, "socket",
            side_effect=OSError(monitor.errno.EAFNOSUPPORT, "unsupported")))
        self.activate(patch.object(monitor.os, "geteuid", return_value=1000))
        self.activate(patch.object(Path, "is_dir", return_value=True))
        self.activate(patch.object(Path, "is_socket", return_value=available))
        self.activate(patch.object(Path, "lstat",
            return_value=types.SimpleNamespace(st_uid=uid, st_mode=mode)))

    def test_restricted_ps_and_stats_use_same_pinned_socket(self):
        self.restricted()
        with patch.dict(monitor.os.environ, {"CONTAINER_HOST": "tcp://invalid"}), \
             patch.object(monitor.subprocess, "run", side_effect=[
                 types.SimpleNamespace(returncode=0, stdout="app\n"),
                 types.SimpleNamespace(returncode=0, stdout='[{"name":"app"}]')]) as run:
            self.assertEqual(monitor.podman()["status"], "ok")
        prefix = ["podman", "--remote", "--url", "unix:///run/user/1000/podman/podman.sock"]
        self.assertEqual([x.args[0][:5] for x in run.call_args_list],
                         [prefix + ["ps"], prefix + ["stats"]])

    def test_missing_socket_fails_closed(self):
        self.restricted(available=False)
        with self.assertRaises(RuntimeError):
            monitor.podman_command()

    def test_wrong_owner_fails_closed(self):
        self.restricted(uid=1001)
        with self.assertRaises(RuntimeError):
            monitor.podman_command()

    def test_symlink_fails_closed(self):
        self.restricted(mode=0o120777)
        with self.assertRaises(RuntimeError):
            monitor.podman_command()

    def test_shared_runtime_fails_closed(self):
        self.restricted(mode=0o40777)
        with self.assertRaises(RuntimeError):
            monitor.podman_command()


class DiagnosticStateTests(unittest.TestCase):
    def test_counter_reset_new_increase_has_distinct_event_identity(self):
        s = state()
        for i, value in enumerate([334, 335, 0, 335], 1):
            monitor.advance(s, ({}, False, {counter_key(): value}), i)
        self.assertEqual(len(s["pending"]), 2)
        self.assertNotEqual(s["pending"][0]["event"], s["pending"][1]["event"])

    def test_missing_empty_and_stale_core_metrics(self):
        contexts = ["system.cpu", "system.ram", "system.memory_some_pressure",
                    "system.io_some_pressure", "disk.io", "btrfs.device_errors",
                    "nvidia_smi.gpu_utilization"]
        series = {k: {"context": k, "newest": NOW,
                      "dimensions": {"value": {"latest": 1.0}}} for k in contexts}
        series[CPU] = {"context": "system.hw.sensor.temperature.input", "newest": NOW,
                       "dimensions": {"input": {"latest": 70}}}
        self.assertEqual(monitor.coverage_errors(series, NOW), [])
        del series["system.cpu"]
        series["system.ram"]["dimensions"] = {}
        series["disk.io"]["newest"] = NOW - 91
        self.assertEqual(set(monitor.coverage_errors(series, NOW)),
                         {"coverage:system.cpu", "coverage:system.ram", "coverage:disk.io"})

    def test_empty_noncore_series_marks_snapshot_partial(self):
        chart = "disk.await_fixture"
        metadata = {"context": "disk.await"}
        unit = types.SimpleNamespace(returncode=0, stdout="ActiveState=active\n")
        with patch.object(monitor, "info", return_value={}), \
             patch.object(monitor, "request", return_value={"charts": {chart: metadata}}), \
             patch.object(monitor, "history", return_value=(["time", "reads"], [[NOW, None]])), \
             patch.object(monitor, "coverage_errors", return_value=[]), \
             patch.object(monitor, "alarms", return_value=[]), \
             patch.object(monitor, "podman", return_value={"status": "ok"}), \
             patch.object(monitor.subprocess, "run", return_value=unit):
            result = monitor.snapshot(10)
        self.assertEqual(result["status"], "partial")
        self.assertIn("series:" + chart + ":no_finite_values", result["errors"])


class PublicationRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        models = patch.object(monitor, "NVME_MODELS", {})
        models.start()
        self.addCleanup(models.stop)
        self.root = Path(tmp.name)
        self.path = self.root / "state.json"
        self.calls = []
        self.fail = False
        self.queued = []
        self.counter = 1

        def enqueue(**kwargs):
            if self.fail:
                raise OSError("fixture outbox unavailable")
            self.calls.append(kwargs)
            aid = str(len(self.calls))
            self.queued.append({"alert_id": aid, "producer": "netdata_watch"})
            return {"alert": {"alert_id": aid}}

        outbox = types.SimpleNamespace(enqueue_alert=enqueue,
            list_alerts=lambda **kwargs: {"alerts": self.queued[:100], "invalid_receipts": []})
        dispatch = types.SimpleNamespace(TOPIC_PATH=self.root / "missing_topic")
        p = patch.dict(sys.modules, {"grabowski_alert_outbox": outbox,
                                     "grabowski_ntfy_dispatch": dispatch})
        p.start()
        self.addCleanup(p.stop)
        p = patch.object(monitor, "STATE", self.root)
        p.start()
        self.addCleanup(p.stop)
        p = patch.object(monitor, "read_conditions", lambda: (({}, False,
                              {counter_key(): self.counter}), []))
        p.start()
        self.addCleanup(p.stop)

    def load(self):
        return json.loads(self.path.read_text())

    def test_full_backlog_with_new_event_drains_over_successive_polls(self):
        s = state()
        s["counters"][counter_key()] = 0
        s["pending"] = [{"key": "fixture", "event": str(i),
                         "class": "owner_decision", "fields": {}} for i in range(64)]
        self.path.write_text(json.dumps(s))
        result = monitor.watch()
        self.assertEqual(result["status"], "publication_pending")
        self.assertEqual(result["pending_publication_count"], 1)
        self.assertEqual(len(self.calls), 64)
        self.assertEqual(self.load()["counters"][counter_key()], 1)
        result = monitor.watch()
        self.assertEqual(len(self.calls), 65)
        self.assertEqual(self.load()["pending"], [])
        self.assertEqual(result["delivery_blocker"], "ntfy_topic_missing")
        self.assertEqual(len({(c["correlation_key"], c["deduplication_key"]) for c in self.calls}), 65)

    def test_publication_failure_retains_original_event_then_recovers(self):
        s = state()
        s["counters"][counter_key()] = 0
        self.path.write_text(json.dumps(s))
        self.fail = True
        first = monitor.watch()
        self.assertEqual(first["status"], "publication_pending")
        self.assertEqual(first["publication_error"], "OSError")
        pending = self.load()["pending"]
        self.assertEqual(len(pending), 1)
        self.fail = False
        result = monitor.watch()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0]["deduplication_key"], pending[0]["event"])
        self.assertEqual(self.load()["pending"], [])
        self.assertEqual(result["delivery_blocker"], "ntfy_topic_missing")

    def test_dry_run_has_no_state_or_outbox_effect(self):
        s = state()
        s["counters"][counter_key()] = 0
        self.path.write_text(json.dumps(s))
        before = self.path.read_bytes()
        result = monitor.watch(dry_run=True)
        self.assertEqual(result["status"], "preview")
        self.assertEqual(result["pending_publication_count"], 1)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
