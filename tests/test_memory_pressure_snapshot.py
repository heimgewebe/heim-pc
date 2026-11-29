from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "memory_pressure_snapshot", ROOT / "scripts/memory_pressure_snapshot.py"
)
assert SPEC and SPEC.loader
snapshot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(snapshot)


class MemoryPressureSnapshotTests(unittest.TestCase):
    def _run_snapshot(
        self,
        root: Path,
        *,
        mem_available: int = 500,
        mem_total: int = 1000,
        swap_total: int = 1000,
        swap_free: int = 1000,
        meminfo_values: dict[str, int] | None = None,
        some_avg10: float = 0.0,
        full_avg10: float = 0.0,
        pressure_present: bool = True,
        root_events_text: str = "",
        controllers_text: str = "cpu memory io\n",
        cgroup_rows_result: tuple[list[dict[str, object]], int, bool] | None = None,
        operator_readable: bool = False,
    ) -> dict:
        state = root / "state"
        history = state / "history.jsonl"
        latest = state / "latest.json"
        if operator_readable:
            state.mkdir(mode=0o750)
            state.chmod(0o750)
        mem_values = (
            meminfo_values
            if meminfo_values is not None
            else {
                "MemTotal": mem_total,
                "MemAvailable": mem_available,
                "SwapTotal": swap_total,
                "SwapFree": swap_free,
            }
        )
        pressure = (
            {
                "some": {"avg10": some_avg10, "avg60": 0.0, "avg300": 0.0, "total": 0},
                "full": {"avg10": full_avg10, "avg60": 0.0, "avg300": 0.0, "total": 0},
            }
            if pressure_present
            else {}
        )
        kernel_text = {
            Path("/sys/fs/cgroup/memory.events"): root_events_text,
            Path("/sys/fs/cgroup/cgroup.controllers"): controllers_text,
        }
        with (
            patch.object(snapshot, "STATE_DIR", state),
            patch.object(snapshot, "HISTORY", history),
            patch.object(snapshot, "LATEST", latest),
            patch.object(
                snapshot,
                "meminfo",
                return_value=mem_values,
            ),
            patch.object(snapshot, "pressure", return_value=pressure),
            patch.object(snapshot, "process_rows", return_value=[]),
            patch.object(
                snapshot,
                "cgroup_rows",
                return_value=cgroup_rows_result or ([], 0, False),
            ),
            patch.object(snapshot, "read_text", side_effect=kernel_text.__getitem__),
        ):
            self.assertEqual(snapshot.main(operator_readable=operator_readable), 0)
        self.assertEqual(state.stat().st_mode & 0o777, 0o750 if operator_readable else 0o700)
        self.assertEqual(history.stat().st_mode & 0o777, 0o640 if operator_readable else 0o600)
        self.assertEqual(latest.stat().st_mode & 0o777, 0o640 if operator_readable else 0o600)
        return json.loads(latest.read_text(encoding="utf-8"))

    def test_runtime_identity_missing_or_invalid_is_explicit(self):
        with tempfile.TemporaryDirectory() as temporary:
            boot = Path(temporary) / "boot-id"
            link = Path(temporary) / "missing"
            self.assertEqual(snapshot.runtime_identity(boot, link),
                             {"boot_id": None, "system_closure": None})
            boot.write_text("invalid")
            self.assertIsNone(snapshot.runtime_identity(boot, link)["boot_id"])
            boot.write_text("9e4003cc-4095-4c8f-a142-5b13c01f9f92\n")
            self.assertEqual(snapshot.runtime_identity(boot, link)["boot_id"],
                             "9e4003cc-4095-4c8f-a142-5b13c01f9f92")

    def test_explicit_operator_readable_snapshot_remains_nonwritable(self):
        with tempfile.TemporaryDirectory() as temporary:
            payload = self._run_snapshot(Path(temporary), operator_readable=True)
        self.assertTrue(payload["observation_complete"])

    def test_operator_readable_rejects_unexpected_directory_mode(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            state.mkdir(mode=0o700)
            state.chmod(0o700)
            with patch.object(snapshot, "STATE_DIR", state):
                with self.assertRaisesRegex(RuntimeError, "exact mode and service group"):
                    snapshot.main(operator_readable=True)
            self.assertEqual(list(state.iterdir()), [])

    def test_critical_memory_or_swap_pressure_is_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            payload = self._run_snapshot(
                Path(temporary),
                mem_available=40,
                swap_free=50,
            )
        self.assertEqual(payload["severity"], "critical")
        self.assertEqual(payload["memory"]["available_ratio"], 0.04)
        self.assertEqual(payload["memory"]["swap_used_ratio"], 0.95)

    def test_warning_psi_is_recorded_without_process_effects(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            payload = self._run_snapshot(
                Path(temporary),
                mem_available=500,
                some_avg10=10.0,
            )
        self.assertEqual(payload["severity"], "warning")
        self.assertEqual(payload["top_processes"], [])
        self.assertEqual(payload["top_cgroups"], [])
        self.assertTrue(payload["observation_complete"])
        self.assertEqual(payload["observation_errors"], [])
        self.assertEqual(payload["bounds"]["history_samples"], 240)
        self.assertEqual(payload["bounds"]["history_bytes"], snapshot.MAX_HISTORY_BYTES)
        self.assertEqual(payload["cgroup_scan"], {"scanned": 0, "truncated": False})

    def test_process_rows_keeps_only_the_exact_top_set(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            for offset, rss_kb in enumerate((5, 1, 8, 3, 7, 2, 6, 4), start=100):
                entry = proc / str(offset)
                entry.mkdir()
                (entry / "status").write_text(
                    (
                        f"Name:\tp{offset}\n"
                        f"VmRSS:\t{rss_kb} kB\n"
                        "VmSwap:\t0 kB\n"
                        "Uid:\t1000 1000 1000 1000\n"
                    ),
                    encoding="utf-8",
                )
                (entry / "cgroup").write_text(
                    f"0::/user.slice/test-{offset}.scope\n",
                    encoding="utf-8",
                )

            with patch.object(snapshot, "TOP_PROCESSES", 3):
                rows = snapshot.process_rows(proc)

        self.assertEqual(len(rows), 3)
        self.assertEqual(
            [row["rss_bytes"] for row in rows],
            [8 * 1024, 7 * 1024, 6 * 1024],
        )

    def test_process_scan_starts_before_full_proc_enumeration(self) -> None:
        proc = Path("/test-proc")
        consumed = 0
        first_status_read = False

        def entries(path):
            nonlocal consumed
            self.assertEqual(Path(path), proc)
            consumed += 1
            yield SimpleNamespace(name="100", path=str(proc / "100"))
            consumed += 1
            self.assertTrue(first_status_read)

        class Scan:
            def __init__(self, path):
                self.entries = entries(path)

            def __iter__(self):
                return self

            def __next__(self):
                return next(self.entries)

            def __enter__(self):
                return self

            def __exit__(self, *exception):
                self.entries.close()

        def read(path: Path) -> str:
            nonlocal first_status_read
            if path == proc / "100" / "status":
                first_status_read = True
                return (
                    "Name:\tp100\n"
                    "VmRSS:\t1 kB\n"
                    "VmSwap:\t0 kB\n"
                    "Uid:\t1000 1000 1000 1000\n"
                )
            if path == proc / "100" / "cgroup":
                return "0::/test.scope\n"
            return ""

        with (
            patch.object(snapshot.os, "scandir", side_effect=Scan),
            patch.object(snapshot, "read_text", side_effect=read),
        ):
            rows = snapshot.process_rows(proc)

        self.assertEqual(consumed, 2)
        self.assertTrue(first_status_read)
        self.assertEqual([row["pid"] for row in rows], [100])

    def test_cgroup_scan_does_not_enumerate_the_entire_child_fanout(self) -> None:
        root = Path("/test-cgroups")
        cap = 4
        consumed = 0
        closed = []

        def entries(path):
            nonlocal consumed
            if Path(path) == root:
                for number in range(100_000):
                    consumed += 1
                    self.assertLessEqual(consumed, cap)
                    yield SimpleNamespace(
                        name=f"child-{number}",
                        path=str(root / f"child-{number}"),
                        is_dir=lambda follow_symlinks=False: True,
                        is_symlink=lambda: False,
                    )

        class Scan:
            def __init__(self, path):
                self.path = path
                self.entries = entries(path)

            def __iter__(self):
                return self

            def __next__(self):
                return next(self.entries)

            def __enter__(self):
                return self

            def __exit__(self, *exception):
                self.entries.close()
                closed.append(self.path)

        with (
            patch.object(snapshot, "MAX_CGROUPS", cap),
            patch.object(snapshot.os, "scandir", side_effect=Scan),
            patch.object(snapshot, "read_int", return_value=1),
            patch.object(snapshot, "read_text", return_value=""),
        ):
            rows, scanned, truncated = snapshot.cgroup_rows(root)

        self.assertEqual((scanned, truncated, consumed), (cap, True, cap))
        self.assertEqual(len(rows), cap)
        self.assertEqual(len(closed), cap)

    def test_cgroup_breakdown_is_only_read_for_selected_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, usage in (("low", 1), ("middle", 2), ("high", 3)):
                entry = root / name
                entry.mkdir()
                (entry / "memory.current").write_text(str(usage))
                (entry / "memory.stat").write_text(
                    "anon 10\nfile 20\nkernel 30\nslab_reclaimable 4\n"
                    "slab_unreclaimable 2\ninactive_file 15\nshmem 1\n"
                    "unrelated_counter 99\n"
                )
            original = snapshot.read_text
            reads = []
            def observed_read(path):
                if path.name == "memory.stat":
                    reads.append(path.parent.name)
                return original(path)
            with (
                patch.object(snapshot, "TOP_CGROUPS", 2),
                patch.object(snapshot, "read_text", side_effect=observed_read),
            ):
                rows, scanned, truncated = snapshot.cgroup_rows(root)
            self.assertEqual((scanned, truncated), (4, False))
            self.assertEqual(reads, ["high", "middle"])
            self.assertEqual([r["path"] for r in rows], ["/high", "/middle"])
            self.assertEqual(rows[0]["memory_breakdown"], {
                "status": "complete", "anon_bytes": 10, "file_bytes": 20,
                "kernel_bytes": 30, "slab_reclaimable_bytes": 4,
                "slab_unreclaimable_bytes": 2, "inactive_file_bytes": 15,
                "shmem_bytes": 1,
            })

    def test_cgroup_breakdown_distinguishes_missing_partial_and_zero(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            entry = Path(temporary)
            self.assertEqual(snapshot.cgroup_memory_breakdown(entry), {
                "status": "unavailable",
            })
            (entry / "memory.stat").write_text(
                "anon 0\nfile -1\nkernel malformed\n"
                "slab_reclaimable 18446744073709551616\n"
            )
            self.assertEqual(snapshot.cgroup_memory_breakdown(entry), {
                "status": "partial", "anon_bytes": 0,
            })

    def test_cgroup_scan_at_the_exact_cap_is_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "a").mkdir()
            (root / "b").mkdir()
            with patch.object(snapshot, "MAX_CGROUPS", 3):
                rows, scanned, truncated = snapshot.cgroup_rows(root)
        self.assertEqual((rows, scanned, truncated), ([], 3, False))

    def test_cgroup_scan_budget_includes_queued_siblings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "a" / "child").mkdir(parents=True)
            (root / "b" / "child").mkdir(parents=True)
            with patch.object(snapshot, "MAX_CGROUPS", 3):
                rows, scanned, truncated = snapshot.cgroup_rows(root)
        self.assertEqual((rows, scanned, truncated), ([], 3, True))

    def test_cgroup_scan_error_is_incomplete_evidence(self) -> None:
        with patch.object(snapshot.os, "scandir", side_effect=PermissionError):
            rows, scanned, truncated = snapshot.cgroup_rows(Path("/test-cgroups"))
        self.assertEqual((rows, scanned, truncated), ([], 1, True))

    def test_cgroup_scan_does_not_follow_directory_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "real").mkdir()
            (root / "link").symlink_to(root / "real", target_is_directory=True)
            rows, scanned, truncated = snapshot.cgroup_rows(root)
        self.assertEqual((rows, scanned, truncated), ([], 2, False))

    def test_cgroup_scan_cap_is_reported_as_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("a", "b"):
                entry = root / name
                entry.mkdir()
                (entry / "memory.current").write_text("1\n", encoding="ascii")
                (entry / "memory.swap.current").write_text("0\n", encoding="ascii")
                (entry / "memory.events").write_text("oom 0\noom_kill 0\n", encoding="ascii")
                (entry / "cgroup.events").write_text("populated 1\n", encoding="ascii")

            with patch.object(snapshot, "MAX_CGROUPS", 2):
                rows, scanned, truncated = snapshot.cgroup_rows(root)

        self.assertLessEqual(len(rows), snapshot.TOP_CGROUPS)
        self.assertEqual(scanned, 2)
        self.assertTrue(truncated)

        with tempfile.TemporaryDirectory() as temporary:
            payload = self._run_snapshot(
                Path(temporary),
                cgroup_rows_result=([], snapshot.MAX_CGROUPS, True),
            )
        self.assertFalse(payload["observation_complete"])
        self.assertEqual(payload["severity"], "unknown")
        self.assertIn("cgroup_scan_truncated", payload["observation_errors"])
        self.assertEqual(
            payload["cgroup_scan"],
            {"scanned": snapshot.MAX_CGROUPS, "truncated": True},
        )

        with tempfile.TemporaryDirectory() as temporary:
            critical = self._run_snapshot(
                Path(temporary),
                mem_available=40,
                cgroup_rows_result=([], snapshot.MAX_CGROUPS, True),
            )
        self.assertFalse(critical["observation_complete"])
        self.assertEqual(critical["severity"], "critical")

    def test_absent_root_events_are_normal_on_a_healthy_host(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            payload = self._run_snapshot(Path(temporary), mem_available=500)
        self.assertTrue(payload["observation_complete"])
        self.assertEqual(payload["observation_errors"], [])
        self.assertEqual(payload["severity"], "ok")
        self.assertFalse(payload["root_memory_events_available"])
        self.assertEqual(payload["root_memory_events"], {})

    def test_available_root_events_are_retained_as_optional_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            payload = self._run_snapshot(
                Path(temporary), mem_available=500,
                root_events_text="oom 2\noom_kill 1\n",
            )
        self.assertTrue(payload["observation_complete"])
        self.assertTrue(payload["root_memory_events_available"])
        self.assertEqual(payload["root_memory_events"], {"oom": 2, "oom_kill": 1})

    def test_unavailable_memory_controller_is_not_a_healthy_observation(self) -> None:
        for controllers in ("", "cpu io\n"):
            with self.subTest(controllers=controllers), tempfile.TemporaryDirectory() as temporary:
                payload = self._run_snapshot(
                    Path(temporary), mem_available=500, controllers_text=controllers,
                )
            self.assertFalse(payload["observation_complete"])
            self.assertEqual(payload["severity"], "unknown")
            self.assertEqual(
                payload["observation_errors"], ["cgroup_memory_controller_unavailable"]
            )

    def test_history_is_bounded_to_240_samples(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / "state"
            state.mkdir(mode=0o700)
            history = state / "history.jsonl"
            history.write_text(
                "".join(f'{{"sample":{index}}}\n' for index in range(300)),
                encoding="utf-8",
            )
            history.chmod(0o600)
            self._run_snapshot(root, mem_available=500)
            lines = history.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 240)
        self.assertEqual(json.loads(lines[0]), {"sample": 61})
        self.assertEqual(json.loads(lines[-1])["schema_version"], 1)

    def test_history_is_bounded_by_serialized_bytes(self) -> None:
        for text in ("x" * 22_000, "ä" * 12_000):
            with self.subTest(multibyte=text.startswith("ä")):
                line = json.dumps({"sample": text}, ensure_ascii=False, separators=(",", ":"))
                result = snapshot.bounded_history([line] * 239, line)
                self.assertLessEqual(len(result.encode("utf-8")), snapshot.MAX_HISTORY_BYTES)
                self.assertLess(len(result.splitlines()), 240)
                self.assertEqual(json.loads(result.splitlines()[-1]), json.loads(line))

    def test_oversized_regular_history_recovers_on_next_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / "state"
            state.mkdir(mode=0o700)
            history = state / "history.jsonl"
            line = json.dumps({"sample": "x" * 22_000}, separators=(",", ":"))
            history.write_text((line + "\n") * 240, encoding="utf-8")
            history.chmod(0o600)
            self.assertGreater(history.stat().st_size, snapshot.MAX_HISTORY_BYTES)
            self.assertLess(history.stat().st_size, snapshot.MAX_HISTORY_RECOVERY_BYTES)

            payload = self._run_snapshot(root, mem_available=500)
            self.assertTrue(payload["observation_complete"])
            self.assertLessEqual(history.stat().st_size, snapshot.MAX_HISTORY_BYTES)
            self.assertLess(len(history.read_text(encoding="utf-8").splitlines()), 240)
            # Recovery must also leave the following tick able to update latest.
            next_payload = self._run_snapshot(root, mem_available=600)
            self.assertEqual(next_payload["memory"]["available_bytes"], 600)
            self.assertLessEqual(history.stat().st_size, snapshot.MAX_HISTORY_BYTES)
            self.assertEqual(
                json.loads(history.read_text(encoding="utf-8").splitlines()[-1]),
                next_payload,
            )

    def test_incomplete_required_sources_never_report_ok(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            payload = self._run_snapshot(
                Path(temporary),
                mem_available=500,
                pressure_present=False,
                controllers_text="",
            )
        self.assertFalse(payload["observation_complete"])
        self.assertEqual(payload["severity"], "unknown")
        self.assertIn("memory_psi_incomplete", payload["observation_errors"])
        self.assertIn("cgroup_memory_controller_unavailable", payload["observation_errors"])

    def test_missing_meminfo_is_unknown_without_false_zero_pressure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            payload = self._run_snapshot(
                Path(temporary),
                meminfo_values={},
            )
        self.assertFalse(payload["observation_complete"])
        self.assertEqual(payload["severity"], "unknown")
        self.assertIsNone(payload["memory"]["total_bytes"])
        self.assertIsNone(payload["memory"]["available_bytes"])
        self.assertIsNone(payload["memory"]["available_ratio"])
        self.assertIsNone(payload["memory"]["swap_total_bytes"])
        self.assertIsNone(payload["memory"]["swap_used_bytes"])
        self.assertIsNone(payload["memory"]["swap_used_ratio"])

    def test_missing_memtotal_is_unknown_without_false_critical(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            payload = self._run_snapshot(
                Path(temporary),
                meminfo_values={
                    "MemAvailable": 500,
                    "SwapTotal": 1000,
                    "SwapFree": 1000,
                },
            )
        self.assertEqual(payload["severity"], "unknown")
        self.assertIn("meminfo_missing:MemTotal", payload["observation_errors"])
        self.assertIsNone(payload["memory"]["total_bytes"])
        self.assertIsNone(payload["memory"]["available_ratio"])

    def test_missing_memavailable_is_unknown_without_false_critical(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            payload = self._run_snapshot(
                Path(temporary),
                meminfo_values={
                    "MemTotal": 1000,
                    "SwapTotal": 1000,
                    "SwapFree": 1000,
                },
            )
        self.assertEqual(payload["severity"], "unknown")
        self.assertIn("meminfo_missing:MemAvailable", payload["observation_errors"])
        self.assertIsNone(payload["memory"]["available_bytes"])
        self.assertIsNone(payload["memory"]["available_ratio"])

    def test_missing_swap_fields_differ_from_valid_no_swap(self) -> None:
        for missing in ("SwapTotal", "SwapFree"):
            values = {
                "MemTotal": 1000,
                "MemAvailable": 500,
                "SwapTotal": 0,
                "SwapFree": 0,
            }
            del values[missing]
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as temporary:
                payload = self._run_snapshot(
                    Path(temporary),
                    meminfo_values=values,
                )
            self.assertEqual(payload["severity"], "unknown")
            self.assertIn(f"meminfo_missing:{missing}", payload["observation_errors"])
            self.assertIsNone(payload["memory"]["swap_used_ratio"])

        with tempfile.TemporaryDirectory() as temporary:
            no_swap = self._run_snapshot(
                Path(temporary),
                meminfo_values={
                    "MemTotal": 1000,
                    "MemAvailable": 500,
                    "SwapTotal": 0,
                    "SwapFree": 0,
                },
            )
        self.assertTrue(no_swap["observation_complete"])
        self.assertEqual(no_swap["severity"], "ok")
        self.assertEqual(no_swap["memory"]["swap_total_bytes"], 0)
        self.assertEqual(no_swap["memory"]["swap_used_bytes"], 0)
        self.assertEqual(no_swap["memory"]["swap_used_ratio"], 0.0)

    def test_incomplete_meminfo_preserves_independent_pressure_alarm(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            warning = self._run_snapshot(
                Path(temporary),
                meminfo_values={
                    "SwapTotal": 1000,
                    "SwapFree": 1000,
                },
                some_avg10=10.0,
            )
        self.assertFalse(warning["observation_complete"])
        self.assertEqual(warning["severity"], "warning")

        with tempfile.TemporaryDirectory() as temporary:
            critical = self._run_snapshot(
                Path(temporary),
                meminfo_values={
                    "MemTotal": 1000,
                    "SwapTotal": 1000,
                    "SwapFree": 50,
                },
            )
        self.assertFalse(critical["observation_complete"])
        self.assertEqual(critical["severity"], "critical")
        self.assertIn("meminfo_missing:MemAvailable", critical["observation_errors"])

    def test_invalid_meminfo_values_are_unknown_when_no_valid_alarm_exists(self) -> None:
        cases = (
            (
                {
                    "MemTotal": 0,
                    "MemAvailable": 0,
                    "SwapTotal": 0,
                    "SwapFree": 0,
                },
                "meminfo_invalid:MemTotal",
                "available_ratio",
            ),
            (
                {
                    "MemTotal": 1000,
                    "MemAvailable": -1,
                    "SwapTotal": 0,
                    "SwapFree": 0,
                },
                "meminfo_invalid:MemAvailable",
                "available_ratio",
            ),
            (
                {
                    "MemTotal": 1000,
                    "MemAvailable": 500,
                    "SwapTotal": 0,
                    "SwapFree": 1,
                },
                "meminfo_invalid:SwapFree",
                "swap_used_ratio",
            ),
        )
        for values, error, ratio_field in cases:
            with self.subTest(error=error), tempfile.TemporaryDirectory() as temporary:
                payload = self._run_snapshot(
                    Path(temporary),
                    meminfo_values=values,
                )
            self.assertEqual(payload["severity"], "unknown")
            self.assertIn(error, payload["observation_errors"])
            self.assertIsNone(payload["memory"][ratio_field])

    def test_unsafe_history_symlink_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / "state"
            state.mkdir(mode=0o700)
            target = root / "target"
            target.write_text("{}\n", encoding="utf-8")
            history = state / "history.jsonl"
            history.symlink_to(target)
            with (
                patch.object(snapshot, "STATE_DIR", state),
                patch.object(snapshot, "HISTORY", history),
                patch.object(snapshot, "LATEST", state / "latest.json"),
                self.assertRaisesRegex(RuntimeError, "unsafe"),
            ):
                snapshot.validate_history()

    def test_unsafe_history_hardlink_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            target.write_text("{}\n", encoding="utf-8")
            history = root / "history.jsonl"
            history.hardlink_to(target)
            with (
                patch.object(snapshot, "HISTORY", history),
                self.assertRaisesRegex(RuntimeError, "unsafe"),
            ):
                snapshot.validate_history()
            self.assertEqual(target.read_text(encoding="utf-8"), "{}\n")


if __name__ == "__main__":
    unittest.main()
