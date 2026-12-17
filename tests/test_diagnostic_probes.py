"""Local regressions for the two on-demand probes. No browser, journal or network."""
import importlib.util
import tempfile
import unittest
from pathlib import Path


def load_script(name):
    path = Path(__file__).resolve().parents[1] / "scripts" / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


incident = load_script("incident_series")
browser = load_script("commonthing_trace_probe")


def event(n, **fields):
    return dict({"event_id": str(n), "boot_id": "boot", "unit": "x.service",
                 "result": "exit-code", "scope": "user", "uid": 1000,
                 "realtime_us": n * 1_000_000}, **fields)


def report(*events, unit=None):
    return incident.summarize({"schema_version": 1, "events": list(events),
                               "evicted_events": 3, "gap_count": 1}, 120, unit)


class Probes(unittest.TestCase):
    def test_retention_and_first_failure(self):
        r = report(event(122), event(1), event(0), event(2, unit="y.service"),
                   unit="x.service")
        self.assertEqual((r["retained"], r["selected"], r["evicted"], r["gap_count"]),
                         (4, 3, 3, 1))
        self.assertEqual([(s["first_id"], s["last_id"]) for s in r["series"]],
                         [("122", "122"), ("0", "1")])

    def test_separate_identities(self):
        for delta in (dict(boot_id="other"), dict(uid=999), dict(uid=None),
                      dict(scope="system"), dict(result="signal"), dict(unit=None)):
            with self.subTest(delta=delta):
                self.assertEqual(report(event(1), event(2, **delta))["series_count"], 2)

    def test_two_oom_victims(self):
        fields = dict(scope="kernel", event_type="oom_kill", result="oom-kill", unit=None)
        r = report(event(1, victim_pid=7, **fields), event(2, victim_pid=8, **fields))
        self.assertEqual([s["victim_pid"] for s in r["series"]], [8, 7])

    def test_reject_duplicate_id(self):
        with self.assertRaises(ValueError):
            report(event(1), event(1))

    def test_untrusted_cache_rejected_before_launch(self):
        with tempfile.TemporaryDirectory() as d:
            cache = Path(d)
            (cache / "manifest.json").write_text("{}")
            with self.assertRaisesRegex(ValueError, "Manifest"):
                browser.pinned_inputs(cache)


if __name__ == "__main__":
    unittest.main()
