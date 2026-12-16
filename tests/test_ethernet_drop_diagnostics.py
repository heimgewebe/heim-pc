from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch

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
        {"type": "map", "data": {"@rx_control": {"1": core, "2": core, "3": 0}}},
        {"type": "map", "data": {"@paired": paired or {}}},
        {"type": "map", "data": {"@unbound": unbound}},
        {"type": "map", "data": {"@unsafe": {"0": 0, "3": unsafe} if isinstance(unsafe, int) else unsafe}},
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

    def test_exact_optimized_kernel_abi_selection(self):
        typed, optimized = Path("/typed"), Path("/optimized")
        build = bytes.fromhex(observer.OPTIMIZED_RX_BUILD_ID)
        notes = struct.pack("<III", 4, len(build), 3) + b"GNU\0" + build
        contract = {"sha256": observer.OPTIMIZED_RX_BTF_SHA256}

        def read(path, limit):
            return {
                observer.KERNEL_NOTES: notes,
                observer.KPROBE_PMU / "type": b"8\n",
                observer.KPROBE_PMU / "format/retprobe": b"config:0\n",
            }[path]

        with patch.object(observer.os, "uname", return_value=SimpleNamespace(machine="x86_64")), \
                patch.object(observer, "bounded_read", side_effect=read), \
                patch.object(observer, "LIVEPATCH", Path("/nonexistent-test-livepatch")):
            self.assertEqual(observer.select_rx_probe(typed, optimized, contract),
                             (optimized, "verified_x86_64_constprop"))
            self.assertEqual(observer.select_rx_probe(typed, optimized, {"sha256": "other"}),
                             (typed, "typed_btf"))
            with patch.object(observer, "bounded_read", return_value=notes[:-1]):
                with self.assertRaisesRegex(observer.ObservationError, "kernel_notes_invalid"):
                    observer.select_rx_probe(typed, optimized, contract)
            other = struct.pack("<III", 4, 20, 3) + b"GNU\0" + bytes(20)
            with patch.object(observer, "bounded_read", return_value=other):
                self.assertEqual(observer.select_rx_probe(typed, optimized, contract),
                                 (typed, "typed_btf"))
            def invalid_pmu(path, limit):
                if path == observer.KPROBE_PMU / "format/retprobe":
                    return b"config:1\n"
                return read(path, limit)

            with patch.object(observer, "bounded_read", side_effect=invalid_pmu):
                with self.assertRaisesRegex(observer.ObservationError, "optimized_rx_abi_unavailable"):
                    observer.select_rx_probe(typed, optimized, contract)
            with patch.object(observer, "LIVEPATCH", Path(__file__).parent):
                with self.assertRaisesRegex(observer.ObservationError, "optimized_rx_abi_unavailable"):
                    observer.select_rx_probe(typed, optimized, contract)
        with patch.object(observer.os, "uname", return_value=SimpleNamespace(machine="aarch64")):
            self.assertEqual(observer.select_rx_probe(typed, optimized, contract),
                             (typed, "typed_btf"))

    def test_duplicate_build_id_rejected(self):
        note = struct.pack("<III", 4, 4, 3) + b"GNU\0" + bytes(4)
        with self.assertRaisesRegex(observer.ObservationError, "kernel_build_id_unavailable"):
            observer.kernel_build_id(note + note)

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

    def test_unsafe_breakdown_preserves_strict_coverage(self):
        report = self.assess(trace(1, {"1, 74": 1}, unsafe={"0": 0, "3": 2, "5": 3, "10": 1}), 1)
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["coverage"]["unsafe_frames"], 6)
        self.assertEqual(report["coverage"]["unsafe_reasons"]["return_without_entry"], 2)
        self.assertEqual(report["coverage"]["unsafe_reasons"]["delete_packet"], 3)
        self.assertEqual(report["coverage"]["unsafe_reasons"]["unclosed_contexts"], 1)
        self.assertEqual(report["coverage"]["unsafe_reasons"]["delete_depth"], 0)

    def test_invalid_or_missing_unsafe_reason_schema_rejected(self):
        for value in ({"3": 1}, {"0": 1}, {"0": 0, "11": 1}, {"0": 0, "03": 1}, {"0": 0, "3": -1}):
            with self.subTest(value=value), self.assertRaises(observer.ObservationError):
                parse(trace(unsafe=value))

    def test_control_counters_are_independent_of_drop_attribution(self):
        events = trace(1, {"1, 74": 1})
        control = events[2]["data"]["@rx_control"]
        control.update({"1": 700, "2": 700, "3": 696})
        self.assertTrue(self.assess(events, 1)["coverage"]["complete"])
        control["2"] = 699
        self.assertEqual(self.assess(events, 1)["status"], "partial")
        control["2"] = 700
        self.assertEqual(self.assess(events, 2)["status"], "partial")
        del control["3"]
        with self.assertRaisesRegex(observer.ObservationError, "trace_rx_control"):
            parse(events)
        with self.assertRaisesRegex(observer.ObservationError, "trace_not_completed"):
            parse(events[:2] + events[3:])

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

    def test_warning_on_stderr_still_disqualifies_successful_trace(self):
        def warn(*args, stderr, **kwargs):
            stderr.write(b"WARNING: Unnecessary cast\n")
            stderr.flush()
            return SimpleNamespace(wait=lambda timeout: 0)

        with patch.object(observer, "immutable_path", side_effect=lambda path: path), \
                patch.object(observer.subprocess, "Popen", side_effect=warn):
            with self.assertRaisesRegex(observer.ObservationError, "trace_diagnostics_or_loss"):
                observer.run_trace(
                    Path("bpftrace"), Path("probe.bt"),
                    {"ifindex": 2, "host_netns": 1},
                    {"rx_dropped_offset": 0, "reason_max": 129},
                )

    def test_fixed_on_demand_unit_source(self):
        module = (ROOT / "nixos/system/modules/networking.nix").read_text()
        start = module.index("systemd.services.heim-pc-ethernet-drop-reasons")
        end = module.index("# Keep the NixOS hardware watchdog", start)
        unit = module[start:end]
        for fragment in (
            "lib.mkIf physicalHost", 'Type = "oneshot"', 'TimeoutStartSec = "30s"',
            'KillMode = "control-group"', "LimitFSIZE = 262144",
            "ethernet_drop_diagnostics.py", "--probe-optimized",
            "ethernetDropOptimizedProbe", 'ReadOnlyPaths = [ "-/sys/kernel/tracing" "-/sys/kernel/debug/tracing" ];',
            'ProtectHome = true', '"AF_NETLINK"',
        ):
            self.assertIn(fragment, unit)
        self.assertNotIn("wantedBy", unit)
        self.assertNotIn("$@", unit)
        self.assertNotIn("systemd.timers.heim-pc-ethernet-drop-reasons", module)
        self.assertIn("ethernetDropProbe = ../../../scripts/ethernet_drop_reasons.bt;", module)
        self.assertIn("builtins.readFile ethernetDropProbe", module)
        self.assertIn("kprobe:__netif_receive_skb_core.constprop.0", module)
        self.assertIn("kretprobe:__netif_receive_skb_core.constprop.0", module)
        probe = (ROOT / "scripts/ethernet_drop_reasons.bt").read_text()
        self.assertEqual(probe.count("if (!delete("), 12)
        self.assertIn("$open = len(@depth)", probe)
        self.assertIn("@unsafe[10] = sum($open)", probe)
        self.assertIn("kprobe:__netif_receive_skb_core.constprop.0+384", module)
        self.assertIn("@rx_control[3] = sum((int64)1)", module)
        self.assertNotIn("--unsafe", module)
        self.assertEqual(probe.count("if ($d <= 4)"), 4)
        self.assertNotIn("@unsafe =", probe)
        for key in range(11):
            self.assertIn(f"@unsafe[{key}]", probe)


if __name__ == "__main__":
    unittest.main()
