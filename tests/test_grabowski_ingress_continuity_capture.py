from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "grabowski_ingress_continuity_capture",
    ROOT / "nixos" / "system" / "modules" / "grabowski-ingress-continuity-capture.py",
)
assert SPEC and SPEC.loader
capture_module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(capture_module)

BOOT = "boot-a"


def unit(invocation: str, pid: int, enter_us: int, state: str = "active") -> dict[str, str]:
    return {
        "MainPID": str(pid),
        "InvocationID": invocation,
        "ActiveState": state,
        "SubState": "running",
        "Result": "success",
        "NRestarts": "0",
        "ActiveEnterTimestamp": "x",
        "ActiveEnterTimestampMonotonic": str(enter_us),
    }


class Clock:
    def __init__(self) -> None:
        self.value = 1000.0

    def __call__(self) -> float:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.value += seconds


class IngressContinuityCaptureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.state = Path(tempfile.mkdtemp())

    def run_capture(
        self,
        *,
        ingress: dict[str, str],
        tunnel_before: dict[str, str],
        tunnel_after: dict[str, str] | None = None,
        reachable: bool = True,
        messages: list[str] | None = None,
        boot: str = BOOT,
    ) -> dict:
        tunnel_states = [tunnel_before, tunnel_after or tunnel_before]
        clock = Clock()
        seen_since: list[int] = []

        def properties(name: str) -> dict[str, str]:
            if name == capture_module.INGRESS:
                return ingress
            return tunnel_states.pop(0)

        def read(since: int) -> list[str]:
            seen_since.append(since)
            return list(messages if messages is not None else [capture_module.FORWARDED])

        record = capture_module.capture(
            state_dir=self.state,
            port=18180,
            reach_deadline=3,
            dispatch_deadline=30,
            properties=properties,
            probe=lambda _port: 404 if reachable else None,
            messages=read,
            sleep=clock.sleep,
            clock=clock,
            boot=lambda: boot,
            now=lambda: 2_000_000.0,
        )
        self.assertTrue(seen_since)
        return record

    def test_boot_start_is_recorded_but_not_qualifying(self) -> None:
        record = self.run_capture(ingress=unit("ing-1", 10, 9_000_000), tunnel_before=unit("tun-1", 20, 12_000_000))
        self.assertFalse(record["assessment"]["qualifying_natural_restart"])
        self.assertEqual(record["assessment"]["reasons"], ["tunnel_not_older_than_ingress"])
        self.assertEqual(json.loads((self.state / "latest.json").read_text())["record_sha256"], record["record_sha256"])

    def test_natural_restart_with_continuous_tunnel_qualifies(self) -> None:
        self.run_capture(ingress=unit("ing-1", 10, 9_000_000), tunnel_before=unit("tun-1", 20, 12_000_000))
        record = self.run_capture(ingress=unit("ing-2", 30, 50_000_000), tunnel_before=unit("tun-1", 20, 12_000_000))
        self.assertTrue(record["assessment"]["qualifying_natural_restart"], record["assessment"])
        self.assertEqual(record["previous_ingress_invocation_id"], "ing-1")
        self.assertEqual(record["mutations_performed"], [])
        self.assertEqual(len((self.state / "records.jsonl").read_text().splitlines()), 2)

    def test_first_record_after_installation_can_qualify_from_monotonic_order(self) -> None:
        record = self.run_capture(ingress=unit("ing-2", 30, 50_000_000), tunnel_before=unit("tun-1", 20, 12_000_000))
        self.assertTrue(record["assessment"]["qualifying_natural_restart"], record["assessment"])

    def test_tunnel_restarted_with_ingress_is_rejected(self) -> None:
        self.run_capture(ingress=unit("ing-1", 10, 9_000_000), tunnel_before=unit("tun-1", 20, 12_000_000))
        record = self.run_capture(ingress=unit("ing-2", 30, 50_000_000), tunnel_before=unit("tun-2", 40, 49_000_000))
        self.assertIn("tunnel_restarted_with_ingress", record["assessment"]["reasons"])
        self.assertFalse(record["assessment"]["qualifying_natural_restart"])

    def test_tunnel_change_during_window_unreachable_and_no_dispatch_are_reported(self) -> None:
        record = self.run_capture(
            ingress=unit("ing-2", 30, 50_000_000),
            tunnel_before=unit("tun-1", 20, 12_000_000),
            tunnel_after=unit("tun-2", 41, 60_000_000),
            reachable=False,
            messages=[capture_module.UPSTREAM_ERROR + "; posted error response to control plane"],
        )
        reasons = record["assessment"]["reasons"]
        self.assertIn("tunnel_changed_during_observation", reasons)
        self.assertIn("ingress_unreachable", reasons)
        self.assertIn("no_dispatch_observed", reasons)
        self.assertEqual(record["dispatch"]["upstream_errors"], 1)
        self.assertFalse(record["reachability"]["reachable"])

    def test_same_ingress_invocation_in_same_boot_is_not_a_restart(self) -> None:
        self.run_capture(ingress=unit("ing-2", 30, 50_000_000), tunnel_before=unit("tun-1", 20, 12_000_000))
        record = self.run_capture(ingress=unit("ing-2", 30, 50_000_000), tunnel_before=unit("tun-1", 20, 12_000_000))
        self.assertIn("ingress_not_restarted", record["assessment"]["reasons"])

    def test_restart_during_observation_is_recorded_not_swallowed(self) -> None:
        clock = Clock()
        tunnel = unit("tun-1", 20, 12_000_000)
        # ingress reads: capture#1 start, poll (still ing-1), poll (now ing-2),
        # run() check (ing-2), capture#2 start, run() check (ing-2).
        ingress_reads = [
            unit("ing-1", 10, 9_000_000),
            unit("ing-1", 10, 9_000_000),
            unit("ing-2", 30, 50_000_000),
            unit("ing-2", 30, 50_000_000),
            unit("ing-2", 30, 50_000_000),
            unit("ing-2", 30, 50_000_000),
        ]
        reads = {"count": 0}

        def properties(name: str) -> dict[str, str]:
            if name == capture_module.INGRESS:
                return ingress_reads.pop(0) if len(ingress_reads) > 1 else ingress_reads[0]
            return tunnel

        def messages(_since: int) -> list[str]:
            reads["count"] += 1
            # No dispatch while the boot record waits; the restarted ingress
            # dispatches at once.
            return [capture_module.FORWARDED] if reads["count"] > 2 else []

        records = capture_module.run(
            state_dir=self.state,
            port=18180,
            reach_deadline=3,
            dispatch_deadline=900,
            properties=properties,
            probe=lambda _port: 404,
            messages=messages,
            sleep=clock.sleep,
            clock=clock,
            boot=lambda: BOOT,
            now=lambda: 2_000_000.0,
        )
        self.assertEqual([r["ingress"]["invocation_id"] for r in records], ["ing-1", "ing-2"])
        self.assertTrue(records[0]["dispatch"]["interrupted_by_ingress_restart"])
        self.assertIn("ingress_restarted_during_observation", records[0]["assessment"]["reasons"])
        self.assertTrue(records[1]["assessment"]["qualifying_natural_restart"], records[1]["assessment"])
        self.assertLess(clock.value - 1000.0, 120)
        self.assertEqual(len((self.state / "records.jsonl").read_text().splitlines()), 2)

    def test_dispatch_from_a_replacement_ingress_is_not_credited(self) -> None:
        clock = Clock()
        tunnel = unit("tun-1", 20, 12_000_000)
        # capture#1 start sees ing-2; by the first poll ing-3 has replaced it
        # and already dispatched.
        ingress_reads = [unit("ing-2", 30, 50_000_000)] + [unit("ing-3", 31, 70_000_000)] * 10

        def properties(name: str) -> dict[str, str]:
            if name == capture_module.INGRESS:
                return ingress_reads.pop(0) if len(ingress_reads) > 1 else ingress_reads[0]
            return tunnel

        records = capture_module.run(
            state_dir=self.state,
            port=18180,
            reach_deadline=3,
            dispatch_deadline=900,
            properties=properties,
            probe=lambda _port: 404,
            messages=lambda _since: [capture_module.FORWARDED],
            sleep=clock.sleep,
            clock=clock,
            boot=lambda: BOOT,
            now=lambda: 2_000_000.0,
        )
        self.assertEqual([r["ingress"]["invocation_id"] for r in records], ["ing-2", "ing-3"])
        self.assertFalse(records[0]["assessment"]["qualifying_natural_restart"])
        self.assertIn("ingress_restarted_during_observation", records[0]["assessment"]["reasons"])
        self.assertTrue(records[1]["assessment"]["qualifying_natural_restart"], records[1]["assessment"])

    def test_loopback_probe_reads_only_the_status_line(self) -> None:
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                pass

            def do_GET(self) -> None:
                self.send_response(404)
                self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.handle_request, daemon=True)
        thread.start()
        try:
            self.assertEqual(capture_module.loopback_http_status(server.server_address[1]), 404)
        finally:
            thread.join(5)
            server.server_close()
        self.assertIsNone(capture_module.loopback_http_status(1, timeout=0.2))


if __name__ == "__main__":
    unittest.main()
