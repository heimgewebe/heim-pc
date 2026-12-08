from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ethernet_rx_recovery", ROOT / "scripts" / "ethernet_rx_recovery.py")
assert SPEC and SPEC.loader
recovery = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recovery)

IFACE = "enp7s0"
LINK = {"interface": IFACE, "gateway": "192.168.178.1", "uuid": "fd661a3c-0b57-3e66-b1be-ea4a535c89bf"}
BEFORE = {"carrier": 1, "changes": 10, "rx": 20, "tx": 40}
AFTER = {**BEFORE, "tx": 43}
STALL = {"status": "rx_stall", "identity": LINK, "after": AFTER, "rx_delta": 0, "tx_delta": 3}
HEALTHY = {"status": "healthy", "identity": LINK}
UNKNOWN = {"status": "inconclusive"}


class DecisionTests(unittest.TestCase):
    def setUp(self):
        self.baseline, _ = recovery.decide(recovery.initial_state(), HEALTHY, 1000)

    def test_requires_positive_baseline_for_same_identity(self):
        state, action = recovery.decide(recovery.initial_state(), STALL, 1000)
        self.assertEqual(action, "no_confirmed_stall")
        different = {**STALL, "identity": {**LINK, "gateway": "192.168.178.2"}}
        self.assertEqual(recovery.decide(self.baseline, different, 1000)[1], "no_confirmed_stall")

    def test_two_separated_samples(self):
        state, action = recovery.decide(self.baseline, STALL, 1000)
        self.assertEqual(action, "first_stall")
        self.assertEqual(recovery.decide(state, STALL, 1010)[1], "wait_for_confirmation")
        self.assertEqual(recovery.decide(state, STALL, 1060)[1], "reactivate")

    def test_stale_or_interrupted_sequence_does_not_activate(self):
        state, _ = recovery.decide(self.baseline, STALL, 1000)
        self.assertEqual(recovery.decide(state, STALL, 1200)[1], "first_stall")
        state, _ = recovery.decide(state, UNKNOWN, 1030)
        self.assertEqual(recovery.decide(state, STALL, 1060)[1], "first_stall")

    def test_failed_attempt_latched_until_positive_probe(self):
        state = {**self.baseline, "attempted": True, "last_attempt": 1000}
        self.assertEqual(recovery.decide(state, STALL, 4000)[1], "attempt_already_used")
        state, _ = recovery.decide(state, UNKNOWN, 4000)
        self.assertTrue(state["attempted"])
        state, _ = recovery.decide(state, HEALTHY, 4000)
        self.assertFalse(state["attempted"])

    def test_recovered_link_still_has_attempt_cooldown(self):
        state = {**self.baseline, "attempted": True, "last_attempt": 1000}
        state, _ = recovery.decide(state, HEALTHY, 1010)
        self.assertEqual(recovery.decide(state, STALL, 1100)[1], "cooldown")
        self.assertEqual(recovery.decide(state, STALL, 1900)[1], "first_stall")


class ProbeTests(unittest.TestCase):
    def observe(self, rc, before=BEFORE, after=AFTER, second_identity=LINK):
        with patch.object(recovery, "identity", side_effect=[LINK, second_identity]), \
             patch.object(recovery, "counters", side_effect=[before, after]), \
             patch.object(recovery, "run", return_value=subprocess.CompletedProcess([], rc)):
            return recovery.probe(IFACE)

    def test_confirmed_rx_stall(self):
        self.assertEqual(self.observe(1)["status"], "rx_stall")

    def test_ping_failure_with_receive_progress_is_not_stall(self):
        self.assertEqual(self.observe(1, after={**AFTER, "rx": 21})["status"], "inconclusive")

    def test_ping_error_or_no_tx_progress_is_not_stall(self):
        self.assertEqual(self.observe(2)["status"], "inconclusive")
        self.assertEqual(self.observe(1, after=BEFORE)["status"], "inconclusive")

    def test_carrier_change_counter_reset_or_identity_change_is_not_stall(self):
        self.assertEqual(self.observe(1, after={**AFTER, "changes": 11})["status"], "inconclusive")
        self.assertEqual(self.observe(1, after={**AFTER, "rx": 1})["status"], "inconclusive")
        self.assertEqual(self.observe(1, second_identity=None)["status"], "inconclusive")

    def test_healthy_requires_rx_progress(self):
        self.assertEqual(self.observe(0, after={**AFTER, "rx": 23})["status"], "healthy")
        self.assertEqual(self.observe(0)["status"], "inconclusive")


class CycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "state.json"
        now = time.monotonic()
        recovery.save_state(self.path, {"healthy_identity": LINK, "first_stall": now - 60,
                                       "attempted": False, "last_attempt": None})

    def test_revalidate_before_dispatch(self):
        with patch.object(recovery, "probe", return_value=STALL), \
             patch.object(recovery, "identity", return_value=LINK), \
             patch.object(recovery, "counters", return_value={**AFTER, "rx": 21}), \
             patch.object(recovery, "run") as action:
            self.assertEqual(recovery.cycle(IFACE, self.path)["decision"], "precondition_changed")
            action.assert_not_called()

    def test_activation_latch_is_persisted_before_effect_and_no_retry_on_failure(self):
        def activate(argv, timeout):
            self.assertTrue(recovery.load_state(self.path)["attempted"])
            self.assertEqual(argv, ["nmcli", "--wait", "30", "connection", "up", "uuid", LINK["uuid"], "ifname", IFACE])
            self.assertEqual(timeout, 35)
            raise subprocess.TimeoutExpired(argv, timeout)
        with patch.object(recovery, "probe", return_value=STALL), \
             patch.object(recovery, "identity", return_value=LINK), \
             patch.object(recovery, "counters", return_value=AFTER), \
             patch.object(recovery, "run", side_effect=activate) as action:
            self.assertEqual(recovery.cycle(IFACE, self.path)["decision"], "recovery_unconfirmed_no_retry")
            self.assertEqual(recovery.cycle(IFACE, self.path)["decision"], "attempt_already_used")
            action.assert_called_once()

    def test_success_requires_local_positive_postflight(self):
        with patch.object(recovery, "probe", side_effect=[STALL, HEALTHY]), \
             patch.object(recovery, "identity", return_value=LINK), \
             patch.object(recovery, "counters", return_value=AFTER), \
             patch.object(recovery, "run", return_value=subprocess.CompletedProcess([], 0)):
            self.assertEqual(recovery.cycle(IFACE, self.path)["decision"], "local_gateway_recovered")
        state = recovery.load_state(self.path)
        self.assertFalse(state["attempted"])
        self.assertIsNotNone(state["last_attempt"])

    def test_corrupt_state_never_dispatches(self):
        self.path.write_text(json.dumps({"attempted": False}))
        with patch.object(recovery, "run") as action:
            with self.assertRaises(ValueError):
                recovery.cycle(IFACE, self.path)
            action.assert_not_called()

    def test_ci_detects_embedded_script(self):
        spec = importlib.util.spec_from_file_location("nix_changed", ROOT / "scripts" / "ci" / "nix_changed.py")
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertTrue(module.path_requires_nix("scripts/ethernet_rx_recovery.py"))


if __name__ == "__main__":
    unittest.main()
