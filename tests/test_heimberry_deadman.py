"""Dead-Man state transitions, no network or production mutation."""
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

PATH = Path(__file__).resolve().parents[1] / "scripts" / "heimberry_deadman.py"
spec = importlib.util.spec_from_file_location("heimberry_deadman", PATH)
assert spec is not None and spec.loader is not None
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)
NOW = datetime(2026, 11, 15, 8, tzinfo=timezone.utc)


class Tests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.state = Path(t.name) / "state.json"
        self.topic = Path(t.name) / "topic"
        self.calls = []
    def sensor(self, kind, age=None):
        return lambda now: {"kind": kind, **({"age_seconds": age} if age is not None else {})}
    def send(self, _topic, kind, reason):
        self.calls.append((kind, reason))
    def step(self, minutes, kind, age=None, *, dry=False, sender=None):
        return watch.run(NOW+timedelta(minutes=minutes), self.state, self.topic,
                         check_only=dry, observer=self.sensor(kind, age),
                         sender=sender or self.send)

    def test_healthy_no_messages(self):
        for x in (0, 5, 10, 30): self.step(x, "healthy", 30)
        self.assertEqual(self.calls, [])

    def test_stale_alert_once_then_recovery(self):
        self.step(0, "stale", 1800)
        self.step(5, "stale", 2100)
        self.step(10, "healthy", 15)
        self.step(15, "healthy", 15)
        self.assertEqual(self.calls, [("ALARM", "stale"), ("RECOVERY", "healthy")])

    def test_transport_problem_needs_20min(self):
        self.step(0, "unobservable")
        self.step(10, "unobservable")
        self.assertFalse(self.calls)
        self.step(21, "unobservable")
        self.assertEqual(self.calls, [("ALARM", "unobservable")])

    def test_long_offline_pc_does_not_instantly_alarm_on_one_ssh_failure(self):
        # The PC can be powered off for hours while Heimberry stays healthy.
        self.step(0, "healthy", 1)
        self.step(90, "unobservable")
        self.assertEqual(self.calls, [])
        self.step(109, "unobservable")
        self.assertEqual(self.calls, [])
        self.step(111, "unobservable")
        self.assertEqual(self.calls, [("ALARM", "unobservable")])

    def test_check_only_no_effects(self):
        x = self.step(0, "stale", 2400, dry=True)
        self.assertEqual(x["transition"], "ALARM")
        self.assertFalse(self.state.exists())
        self.assertFalse(self.calls)

    def test_send_failure_cannot_mark_acknowledged(self):
        def fail(*args): raise OSError("unreachable")
        with self.assertRaises(RuntimeError):
            self.step(0, "stale", 2400, sender=fail)
        self.assertFalse(self.state.exists())
        self.step(5, "stale", 2700)
        self.assertEqual(self.calls, [("ALARM", "stale")])

    def test_invalid_previous_state_is_preserved(self):
        self.state.write_text("invalid")
        with self.assertRaises(ValueError): watch.load(self.state)
        self.assertEqual(self.state.read_text(), "invalid")

    def test_real_probe_parser_bounded(self):
        class Completed:
            returncode = 0
            def __init__(self, raw): self.stdout = raw.encode()
        with patch.object(watch.subprocess, "run", return_value=Completed('{"checked_at_utc":"2026-11-15T07:59:00Z"}')):
            self.assertEqual(watch.observe(NOW)["kind"], "healthy")
        with patch.object(watch.subprocess, "run", return_value=Completed('{"checked_at_utc":"2026-11-15T07:30:00Z"}')):
            self.assertEqual(watch.observe(NOW)["kind"], "stale")
        with patch.object(watch.subprocess, "run", side_effect=OSError("transport")):
            self.assertEqual(watch.observe(NOW)["kind"], "unobservable")

    def test_commonserver_watch_probe_judges_last_run_not_only_start(self):
        class Completed:
            def __init__(self, raw, rc=0): self.stdout, self.returncode = raw.encode(), rc
        stamp = int(NOW.timestamp())
        def show(active="inactive", result="success", start=stamp - 302, exit=stamp - 300):
            fmt = lambda v: "" if v is None else f"@{v}"
            return (f"ActiveState={active}\nResult={result}\n"
                    f"ExecMainStartTimestamp={fmt(start)}\nExecMainExitTimestamp={fmt(exit)}\n")
        for raw, rc, kind in [
            (show(), 0, "healthy"),
            (show(start=stamp - 1802, exit=stamp - 1800), 0, "stale"),
            # The gap closed here: fresh starts, but every run fails.
            (show(result="exit-code"), 0, "failed"),
            (show(result="timeout"), 0, "failed"),
            (show(result="core-dump"), 0, "failed"),
            (show(exit=None), 0, "failed"),
            (show(active="activating", start=stamp - 10, exit=None), 0, "healthy"),
            (show(active="activating", start=stamp - 900, exit=None), 0, "failed"),
            ("ExecMainStartTimestamp=@1\n", 0, "unobservable"),
            (show(result="Erfolg!"), 0, "unobservable"),
            (show() + "Extra=1\n", 0, "unobservable"),
            ("", 255, "unobservable"),
        ]:
            with self.subTest(raw=raw, rc=rc), \
                 patch.object(watch.subprocess, "run", return_value=Completed(raw, rc)) as run:
                self.assertEqual(watch.observe_commonserver_watch(NOW)["kind"], kind)
                argv = run.call_args.args[0]
                self.assertEqual(argv[argv.index("--") + 1], "commonserver")
                self.assertIn("systemctl --user show maulwurf-readiness.service", argv[-1])
                for forbidden in (" start ", "restart", "stop", "enable"):
                    self.assertNotIn(forbidden, argv[-1])

    def test_failing_watcher_alarms_after_twenty_minutes_and_recovers(self):
        self.assertIsNone(self.step(0, "failed")["transition"])
        self.assertIsNone(self.step(15, "failed")["transition"])
        self.assertEqual(self.step(20, "failed")["transition"], "ALARM")
        self.assertIsNone(self.step(25, "failed")["transition"])
        self.assertEqual(self.step(30, "healthy")["transition"], "RECOVERY")
        self.assertEqual(self.calls, [("ALARM", "failed"), ("RECOVERY", "healthy")])

    def test_targets_keep_separate_state_and_messages(self):
        self.assertNotEqual(watch.DEFAULT_STATE["heimberry"],
                            watch.DEFAULT_STATE["commonserver-watch"])
        self.assertEqual(watch.DEFAULT_STATE["heimberry"],
                         Path("/var/lib/heimberry-deadman/state.json"))
        for texts in watch.MESSAGES.values():
            texts["title"].encode("ascii")
        sent = []
        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n): return b""
        self.topic.write_text("a" * 40)
        self.topic.chmod(0o600)
        with patch.object(watch, "urlopen", side_effect=lambda req, timeout: sent.append(req) or Response()):
            watch.send(self.topic, "ALARM", "stale", target="commonserver-watch")
            watch.send(self.topic, "RECOVERY", "healthy")
        self.assertEqual(sent[0].headers["Title"], "Job-Waechter ALARM")
        self.assertIn("maulwurf-readiness", sent[0].data.decode())
        self.assertEqual(sent[1].headers["Title"], "Heimberry RECOVERY")


if __name__ == "__main__":
    unittest.main()
