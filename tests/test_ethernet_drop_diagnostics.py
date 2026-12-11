from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "ethernet_drop_diagnostics", ROOT / "scripts" / "ethernet_drop_diagnostics.py"
)
assert SPEC and SPEC.loader
observer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observer)


def trace(core=0, paired=None, unbound=0, unsafe=0):
    return [
        {"type": "printf", "data": "heim-pc-drop-observation-begin\n"},
        {"type": "map", "data": {"@core": core}},
        {"type": "map", "data": {"@paired": paired or {}}},
        {"type": "map", "data": {"@unbound": unbound}},
        {"type": "map", "data": {"@unsafe": unsafe}},
        {"type": "printf", "data": "heim-pc-drop-observation-end\n"},
    ]


def parse(events):
    return observer.parse_trace("\n".join(json.dumps(row) for row in events).encode())


def snapshot(drop=0, boot="boot-a", carrier="1"):
    return {
        "identity": {"boot_id": boot, "host_netns": 10, "ifindex": 2},
        "link": {"carrier": carrier, "operstate": "up"},
        "counters": {key: drop if key == "rx_dropped" else 0 for key in observer.FIELDS},
        "softnet_global": {"dropped": 0, "time_squeeze": 0},
    }


CONTRACT = {"reason_names": {
    74: "SKB_DROP_REASON_UNHANDLED_PROTO",
    71: "SKB_DROP_REASON_CPU_BACKLOG",
    13: "SKB_DROP_REASON_OTHERHOST",
}}


class EthernetDropTests(unittest.TestCase):
    def assess(self, events, delta):
        return observer.assess(snapshot(), snapshot(delta), parse(events), CONTRACT)

    def test_exact_paired_frame_and_link_delta(self):
        report = self.assess(trace(3, {"1, 74": 2, "2, 71": 1}), 3)
        self.assertEqual(report["status"], "observed")
        self.assertTrue(report["coverage"]["complete"])
        self.assertEqual(report["coverage"]["paired_increments"], 3)
        self.assertEqual(set(report["link_delta"]), set(observer.FIELDS))

    def test_no_drops_is_not_observed(self):
        self.assertEqual(self.assess(trace(), 0)["status"], "not_observed")

    def test_drop_gap_is_not_complete(self):
        report = self.assess(trace(1, {"1, 74": 1}), 2)
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["coverage"]["unresolved_link_drops"], 1)

    def test_unbound_increment_is_not_attributed(self):
        report = self.assess(trace(2, {"1, 74": 1}, unbound=1), 2)
        self.assertFalse(report["coverage"]["complete"])
        self.assertEqual(report["coverage"]["unbound_increments"], 1)

    def test_wrong_frame_reason_is_not_attributed(self):
        report = self.assess(trace(1, {"1, 71": 1}), 1)
        self.assertEqual(report["reason_counts"], [])
        self.assertEqual(report["coverage"]["unknown_reason_increments"], 1)

    def test_unknown_reason_remains_unknown(self):
        report = self.assess(trace(1, {"1, 13": 1}), 1)
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["reason_counts"], [])

    def test_unsafe_frame_disqualifies_complete_sample(self):
        self.assertEqual(self.assess(trace(unsafe=1), 0)["status"], "partial")

    def test_inconsistent_aggregate_rejected(self):
        with self.assertRaisesRegex(observer.ObservationError, "inconsistent"):
            self.assess(trace(1, {"1, 74": 2}), 1)

    def test_counter_reset_and_identity_drift_rejected(self):
        with self.assertRaisesRegex(observer.ObservationError, "counter_reset"):
            observer.assess(snapshot(2), snapshot(1), parse(trace()), CONTRACT)
        with self.assertRaisesRegex(observer.ObservationError, "link_identity_changed"):
            observer.assess(snapshot(), snapshot(boot="boot-b"), parse(trace()), CONTRACT)

    def test_missing_aggregate_not_empty_sample(self):
        events = trace()
        del events[1]
        with self.assertRaisesRegex(observer.ObservationError, "trace_not_completed"):
            parse(events)

    def test_missing_end_rejected(self):
        with self.assertRaisesRegex(observer.ObservationError, "trace_not_completed"):
            parse(trace()[:-1])

    def test_internal_identity_map_rejected(self):
        events = trace()
        events.insert(2, {"type": "map", "data": {"@packet": {"42": 123}}})
        with self.assertRaisesRegex(observer.ObservationError, "unexpected_trace_map"):
            parse(events)

    def test_nonempty_map_after_end_rejected(self):
        events = trace() + [{"type": "map", "data": {"@core": 1}}]
        with self.assertRaisesRegex(observer.ObservationError, "trace_map_after_end"):
            parse(events)

    def test_duplicate_reason_alias_rejected(self):
        with self.assertRaisesRegex(observer.ObservationError, "duplicate_trace_reason"):
            parse(trace(2, {"1, 74": 1, "(1, 74)": 1}))

    def test_loss_event_rejected(self):
        events = trace()
        events.insert(2, {"type": "lost_events", "data": 1})
        with self.assertRaisesRegex(observer.ObservationError, "trace_event_or_loss"):
            parse(events)

    def test_fixed_on_demand_unit_source(self):
        module = (ROOT / "nixos/system/modules/networking.nix").read_text()
        start = module.index("systemd.services.heim-pc-ethernet-drop-reasons")
        end = module.index("# Keep the NixOS hardware watchdog", start)
        unit = module[start:end]
        for fragment in (
            "lib.mkIf physicalHost", 'Type = "oneshot"', 'TimeoutStartSec = "30s"',
            'KillMode = "control-group"', "LimitFSIZE = 262144",
            "ethernet_drop_diagnostics.py", "ethernet_drop_reasons.bt",
            'ProtectHome = true', '"AF_NETLINK"',
        ):
            self.assertIn(fragment, unit)
        self.assertNotIn("wantedBy", unit)
        self.assertNotIn("$@", unit)
        self.assertNotIn("systemd.timers.heim-pc-ethernet-drop-reasons", module)


if __name__ == "__main__":
    unittest.main()
