"""Regression tests for the complete unprivileged NixOS recovery refresh client."""
import importlib.util
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "nixos/system/modules/grabowski-recovery-mcp-refresh.py"
MODULE = ROOT / "nixos/system/modules/grabowski-production.nix"
spec = importlib.util.spec_from_file_location("nixos_recovery_refresh", SCRIPT)
refresh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(refresh)
NOW = 1_793_900_000


def current_status():
    return {
        "ready_for_privileged_actions": True,
        "checks": {
            "audit_chain": True,
            "deployment_provenance": True,
            "local_backup_fresh": True,
            "backup_timer_enabled": True,
            "backup_timer_active": True,
            "server_recovery_fresh": True,
            "server_recovery_source_current": True,
            "kill_switch_clear": True,
            "privileged_broker_ready": True,
        },
        "local_backup": {"valid": True, "snapshot_id": "deadbeef"},
        "server_recovery": {
            "valid": True, "snapshot_id": "deadbeef",
            "generated_at_unix": NOW - 60,
        },
        "server_recovery_source_publication": {"current": True},
    }


class DecisionTests(unittest.TestCase):
    def test_valid_recent_proof_is_reused(self):
        self.assertEqual(refresh.decide(current_status(), now=NOW), "skip")

    def test_new_completed_backup_defeats_recent_proof(self):
        status = current_status()
        proof_time = status["server_recovery"]["generated_at_unix"]
        self.assertEqual(
            refresh.decide(status, now=NOW, latest_backup_finished_unix=proof_time + 1),
            "refresh",
        )
        self.assertEqual(
            refresh.decide(status, now=NOW, latest_backup_finished_unix=proof_time),
            "skip",
        )

    def test_new_backup_invalidates_local_marker_even_if_old_canonical_is_intact(self):
        s = current_status()
        s["local_backup"] = {
            "valid": False,
            "error": "NixOS recovery snapshot lacks matching completed backup invocation",
        }
        generated = s["server_recovery"]["generated_at_unix"]
        self.assertEqual(
            refresh.decide(s, now=NOW, latest_backup_finished_unix=generated + 4),
            "refresh",
        )
        # If there was no later successful backup, preserve the old intact
        # recovery proof instead of overwriting it during a failed upload.
        self.assertEqual(
            refresh.decide(s, now=NOW, latest_backup_finished_unix=None),
            "skip",
        )

    def test_refresh_before_24_hour_expiry(self):
        s = current_status()
        s["server_recovery"]["generated_at_unix"] = NOW - 11 * 60 * 60
        self.assertEqual(refresh.decide(s, now=NOW), "refresh")

    def test_unpublished_proof_retriggers_broker_publication(self):
        s = current_status()
        s["server_recovery_source_publication"]["current"] = False
        self.assertEqual(refresh.decide(s, now=NOW), "refresh")

    def test_root_proof_missing_but_native_backup_valid(self):
        s = current_status()
        s["ready_for_privileged_actions"] = False
        s["server_recovery"] = {"valid": False}
        self.assertEqual(refresh.decide(s, now=NOW), "refresh")

    def test_boot_after_interrupted_refresh_without_unit_exit_timestamp(self):
        # The already-triggered calendar run was interrupted by a reboot.
        # Its old source marker remains historical, both root proofs are gone,
        # and the new boot has no in-memory successful backup exit timestamp.
        # The root probe must authenticate the prior completed backup itself.
        status = current_status()
        status["ready_for_privileged_actions"] = False
        for key in ("local_backup_fresh", "server_recovery_fresh",
                    "server_recovery_source_current"):
            status["checks"][key] = False
        status["local_backup"]["valid"] = False
        status["server_recovery"]["valid"] = False
        status["server_recovery_source_publication"]["current"] = False
        self.assertEqual(
            refresh.decide(status, now=NOW, latest_backup_finished_unix=None),
            "refresh",
        )
        self.assertEqual(
            refresh.decide(current_status(), now=NOW,
                           latest_backup_finished_unix=None),
            "skip",
        )

    def test_invalid_previous_marker_allows_new_native_backup_probe(self):
        s = current_status()
        s["ready_for_privileged_actions"] = False
        s["checks"]["local_backup_fresh"] = False
        s["checks"]["server_recovery_fresh"] = False
        s["checks"]["server_recovery_source_current"] = False
        s["local_backup"] = {
            "valid": False,
            "snapshot_id": "f30f8e22",
            "error": "NixOS recovery snapshot lacks matching completed backup invocation",
        }
        s["server_recovery"] = {"valid": False, "snapshot_id": "f30f8e22"}
        s["server_recovery_source_publication"] = {"current": False}
        # The old marker cannot attest the new run; root probe validates the
        # new systemd invocation and snapshot before writing a fresh marker.
        self.assertEqual(refresh.decide(s, now=NOW), "refresh")

    def test_failed_or_running_backup_cannot_destroy_intact_old_proof(self):
        for value in (False, None):
            s = current_status()
            s["server_recovery"]["generated_at_unix"] = NOW - 12 * 60 * 60
            s["local_backup"]["valid"] = value
            with self.subTest(value=value):
                self.assertEqual(refresh.decide(s, now=NOW), "skip")

    def test_invalid_marker_still_requires_native_timer_and_rootbroker(self):
        for key in refresh.PREREQUISITE_CHECKS:
            s = current_status()
            s["ready_for_privileged_actions"] = False
            s["checks"][key] = False
            s["local_backup"]["valid"] = False
            s["server_recovery"]["valid"] = False
            with self.subTest(key=key), self.assertRaisesRegex(
                RuntimeError, "rootbroker is not ready"
            ):
                refresh.decide(s, now=NOW)

    def test_unready_timer_rootbroker_or_killswitch_rejected(self):
        for key in refresh.PREREQUISITE_CHECKS:
            s = current_status()
            s["server_recovery"]["generated_at_unix"] = NOW - 12 * 60 * 60
            s["checks"][key] = False
            with self.subTest(key=key), self.assertRaisesRegex(
                RuntimeError, "rootbroker is not ready"
            ):
                refresh.decide(s, now=NOW)

    def test_malformed_evidence_rejected(self):
        for status, now in ((None, NOW), ({}, NOW), (current_status(), True),
                            (current_status(), 0)):
            with self.subTest(value=status, now=now), self.assertRaises(RuntimeError):
                refresh.decide(status, now=now)

    def test_clock_future_proof_is_not_misclassified_as_fresh(self):
        s = current_status()
        s["server_recovery"]["generated_at_unix"] = NOW + 60
        self.assertEqual(refresh.decide(s, now=NOW), "refresh")


class NativeBackupReadTests(unittest.TestCase):
    @staticmethod
    def result(**fields):
        values = {
            "LoadState": "loaded", "ActiveState": "inactive",
            "Result": "success", "ExecMainCode": "1", "ExecMainStatus": "0",
            "ExecMainExitTimestamp": f"@{NOW - 10}",
        }
        values.update(fields)
        return Mock(returncode=0, stdout="\n".join(
            f"{key}={value}" for key, value in values.items()
        ) + "\n")

    def test_completed_backup_timestamp_uses_fixed_readonly_query(self):
        with patch.object(refresh.subprocess, "run", return_value=self.result()) as run:
            self.assertEqual(refresh.latest_completed_backup_unix(now=NOW), NOW - 10)
        args, kwargs = run.call_args
        self.assertEqual(args[0][:5], [
            "/run/current-system/sw/bin/systemctl", "--system",
            "--timestamp=unix", "show", "restic-backups-heim-pc.service",
        ])
        self.assertFalse(kwargs["check"])
        self.assertNotIn("shell", kwargs)

    def test_failed_running_unavailable_and_future_are_not_evidence(self):
        for values in (
            {"ActiveState": "activating"}, {"Result": "exit-code"},
            {"ExecMainStatus": "1"}, {"ExecMainCode": "2"},
            {"ExecMainExitTimestamp": ""}, {"LoadState": "not-found"},
            {"ExecMainExitTimestamp": f"@{NOW+55}"},
        ):
            with self.subTest(fields=values), patch.object(
                refresh.subprocess, "run", return_value=self.result(**values)
            ):
                self.assertIsNone(refresh.latest_completed_backup_unix(now=NOW))
        with patch.object(refresh.subprocess, "run", side_effect=OSError):
            self.assertIsNone(refresh.latest_completed_backup_unix(now=NOW))


class PublishedProofTests(unittest.TestCase):
    @staticmethod
    def valid():
        return {
            "restore_probe_valid": True,
            "repository_check_valid": True,
            "snapshot_id": "abcd1234",
            "root_proof": {"validated": True},
            "canonical_recovery": {"valid": True, "snapshot_id": "abcd1234"},
            "source_recovery": {"valid": True},
            "publication": {"success": True},
        }

    def test_accepts_nixos_proof_without_remote_only_marker_valid(self):
        self.assertEqual(refresh.require_published_proof(self.valid()), "abcd1234")

    def test_missing_root_or_publication_is_rejected(self):
        variants = (
            ("root", "root_proof", None),
            ("canonical", "canonical_recovery", {"valid": False}),
            ("source", "source_recovery", {"valid": False}),
            ("publish", "publication", {"success": False}),
            ("backup", "repository_check_valid", False),
            ("restore", "restore_probe_valid", False),
            ("snapshot", "snapshot_id", "wrong-id"),
        )
        for label, key, value in variants:
            proof = self.valid()
            proof[key] = value
            with self.subTest(kind=label), self.assertRaisesRegex(
                RuntimeError, "canonical publication not proven"
            ):
                refresh.require_published_proof(proof)


class TransportProbeTests(unittest.IsolatedAsyncioTestCase):
    class Session:
        def __init__(self, *results):
            self.results = list(results)
            self.calls = []

        async def call_tool(self, name, arguments, **kwargs):
            self.calls.append((name, arguments, kwargs))
            if not self.results:
                raise AssertionError("unplanned duplicate MCP call")
            return self.results.pop(0)

    @staticmethod
    def begin(challenge="a" * 64):
        return SimpleNamespace(
            isError=False,
            structuredContent={"status": "passed", "output": {
                "challenge_receipt_sha256": challenge,
            }},
        )

    @staticmethod
    def executed(*, target_result=None, error=None, state="executed",
                 status="passed", is_error=False):
        return SimpleNamespace(
            isError=is_error,
            structuredContent={
                "status": status,
                "output": {
                    "state": state,
                    "application_result_observed": status == "passed",
                    "target_result": target_result,
                    "target_error": error,
                },
            },
        )

    async def test_exact_zero_argument_target_has_bound_begin_and_execute(self):
        proof = PublishedProofTests.valid()
        for field in (None, "structuredContent", "structured_content"):
            with self.subTest(field=field):
                target_result = proof if field is None else {field: proof}
                session = self.Session(self.begin(),
                    self.executed(target_result=target_result))
                result = await refresh._call(
                    session, "grabowski_recovery_server_probe",
                    timeout=refresh.TOOL_TIMEOUT,
                )
                self.assertEqual(result, proof)
                self.assertEqual(len(session.calls), 2)
                first, last = session.calls
                self.assertEqual([call[0] for call in session.calls],
                                 ["grip_run", "grip_run"])
                for call in (first, last):
                    self.assertEqual(call[1]["name"], "transport-roundtrip")
                    self.assertTrue(call[1]["allow_mutation"])
                    self.assertEqual(call[1]["parameters"]["target_tool_name"],
                                     "grabowski_recovery_server_probe")
                    self.assertEqual(call[1]["parameters"]["target_arguments"], {})
                self.assertEqual(first[1]["parameters"]["action"], "begin")
                self.assertEqual(last[1]["parameters"]["action"], "execute")
                self.assertEqual(last[1]["parameters"]["challenge_receipt_sha256"],
                                 "a" * 64)

    async def test_busy_retry_only_for_exact_target_error(self):
        session = self.Session(self.begin(), self.executed(
            status="failed", state="target_failed",
            error={"type": "RuntimeError",
                   "message": "local recovery repository operation is busy"},
        ))
        with self.assertRaises(refresh.RecoveryRepositoryBusy):
            await refresh._call(session, "grabowski_recovery_server_probe",
                                timeout=refresh.TOOL_TIMEOUT)
        self.assertEqual(len(session.calls), 2)
        failed = self.Session(self.begin(), self.executed(
            status="failed", state="target_failed",
            error={"type": "RuntimeError", "message": "repository integrity failed"},
        ))
        with self.assertRaisesRegex(RuntimeError, "integrity failed"):
            await refresh._call(failed, "grabowski_recovery_server_probe",
                                timeout=refresh.TOOL_TIMEOUT)
        self.assertEqual(len(failed.calls), 2)

    async def test_missing_challenge_or_ambiguous_result_never_retries(self):
        invalid_challenge = self.Session(self.begin(challenge="not a digest"))
        with self.assertRaisesRegex(RuntimeError, "challenge receipt"):
            await refresh._call(invalid_challenge, "grabowski_recovery_server_probe",
                                timeout=refresh.TOOL_TIMEOUT)
        self.assertEqual(len(invalid_challenge.calls), 1)
        for returned in (
            SimpleNamespace(isError=False, structuredContent=None),
            self.executed(target_result={}, is_error=True),
            self.executed(target_result={}),
            self.executed(target_result={"structured_content": None}),
        ):
            with self.subTest(returned=returned):
                session = self.Session(self.begin(), returned)
                with self.assertRaises(RuntimeError):
                    await refresh._call(session, "grabowski_recovery_server_probe",
                                        timeout=refresh.TOOL_TIMEOUT)
                self.assertEqual(len(session.calls), 2)

    async def test_readonly_recovery_status_bypasses_mutating_handshake(self):
        status = current_status()
        session = self.Session(SimpleNamespace(
            isError=False, structuredContent=status))
        self.assertIs(await refresh._call(
            session, "grabowski_recovery_status", timeout=refresh.STATUS_TIMEOUT),
            status)
        self.assertEqual(session.calls[0][0], "grabowski_recovery_status")


class BusyProbeTests(unittest.IsolatedAsyncioTestCase):
    async def test_other_worker_published_latest_proof_without_duplicate_probe(self):
        done = current_status()
        done["server_recovery"]["generated_at_unix"] = NOW - 5
        with patch.object(refresh, "_call", new=AsyncMock(side_effect=[
            refresh.RecoveryRepositoryBusy("busy"), done
        ])) as call, patch.object(refresh.asyncio, "sleep",
                                   new=AsyncMock()) as sleep, patch.object(
            refresh, "latest_completed_backup_unix", return_value=NOW - 20
        ), patch.object(refresh.time, "time", return_value=NOW):
            proof, status = await refresh._probe_or_wait(
                object(), deadline=refresh.time.monotonic() + refresh.REFRESH_BUDGET_SECONDS
            )
        self.assertIsNone(proof)
        self.assertIs(status, done)
        self.assertEqual(call.await_count, 2)
        sleep.assert_awaited_once_with(refresh.BUSY_RETRY_INTERVAL_SECONDS)

    async def test_stale_or_unready_concurrent_proof_is_not_accepted(self):
        stale = current_status()
        stale["server_recovery"]["generated_at_unix"] = NOW - 80
        result = {"snapshot_id": "freshabcd"}
        with patch.object(refresh, "_call", new=AsyncMock(side_effect=[
            refresh.RecoveryRepositoryBusy("busy"), stale, result
        ])) as call, patch.object(refresh.asyncio, "sleep",
                                   new=AsyncMock()), patch.object(
            refresh, "latest_completed_backup_unix", return_value=NOW - 20
        ), patch.object(refresh.time, "time", return_value=NOW):
            proof, status = await refresh._probe_or_wait(
                object(), deadline=refresh.time.monotonic() + refresh.REFRESH_BUDGET_SECONDS
            )
        self.assertIs(proof, result)
        self.assertIsNone(status)
        self.assertEqual(call.await_count, 3)

    async def test_busy_exhaustion_fails_closed(self):
        with patch.object(refresh, "BUSY_RETRY_ATTEMPTS", 1), patch.object(
            refresh, "_call", new=AsyncMock(side_effect=[
                refresh.RecoveryRepositoryBusy("busy"), current_status(),
                refresh.RecoveryRepositoryBusy("busy")
            ])
        ), patch.object(refresh.asyncio, "sleep", new=AsyncMock()), patch.object(
            refresh, "latest_completed_backup_unix", return_value=NOW - 20
        ), patch.object(refresh.time, "time", return_value=NOW):
            with self.assertRaisesRegex(RuntimeError, "remains busy"):
                await refresh._probe_or_wait(
                    object(), deadline=refresh.time.monotonic() + refresh.REFRESH_BUDGET_SECONDS
                )

    async def test_late_busy_window_reduces_eventual_probe_timeout(self):
        clock = [100.0]
        deadline = clock[0] + refresh.REFRESH_BUDGET_SECONDS
        calls = []
        result = {"snapshot_id": "freshabcd"}

        async def call(_session, name, *, timeout):
            calls.append((name, timeout.total_seconds(), clock[0]))
            self.assertLess(clock[0], deadline)
            if name == "grabowski_recovery_status":
                clock[0] += 50
                return {}
            if len(calls) == 1:
                # A late lock conflict after a long initial request.
                clock[0] += 2000
                raise refresh.RecoveryRepositoryBusy("busy")
            return result

        async def sleep(seconds):
            clock[0] += seconds

        with patch.object(refresh.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(refresh, "_call", side_effect=call), \
                patch.object(refresh.asyncio, "sleep", side_effect=sleep):
            proof, status = await refresh._probe_or_wait(object(), deadline=deadline)
        self.assertIs(proof, result)
        self.assertIsNone(status)
        self.assertEqual(calls[0][1], refresh.TOOL_TIMEOUT.total_seconds())
        self.assertEqual(calls[-1][1], deadline - clock[0] - 50)
        self.assertLess(calls[-1][1], refresh.TOOL_TIMEOUT.total_seconds())

    async def test_budget_exhaustion_bounds_sleep_status_and_stops_probe(self):
        for remaining in (0, 50, 70, 120):
            with self.subTest(remaining=remaining):
                clock = [100.0]
                deadline = clock[0] + remaining
                calls = []
                sleeps = []

                async def call(_session, name, *, timeout):
                    self.assertLess(clock[0], deadline)
                    seconds = timeout.total_seconds()
                    self.assertLessEqual(seconds, deadline - clock[0])
                    calls.append((name, seconds))
                    if name == "grabowski_recovery_server_probe":
                        raise refresh.RecoveryRepositoryBusy("busy")
                    clock[0] += seconds
                    return {}

                async def sleep(seconds):
                    sleeps.append(seconds)
                    clock[0] += seconds + 10

                with patch.object(refresh.time, "monotonic", side_effect=lambda: clock[0]), \
                        patch.object(refresh, "_call", side_effect=call), \
                        patch.object(refresh.asyncio, "sleep", side_effect=sleep):
                    with self.assertRaisesRegex(RuntimeError, "time budget exhausted"):
                        await refresh._probe_or_wait(object(), deadline=deadline)
                if remaining <= 50:
                    self.assertEqual(calls, [])
                    self.assertEqual(sleeps, [])
                else:
                    self.assertEqual(sleeps, [min(60, remaining - 50)])
                    self.assertEqual(calls, [
                        ("grabowski_recovery_server_probe", remaining - 50),
                        ("grabowski_recovery_status", min(50, remaining - sleeps[0] - 10)),
                    ])

    async def test_other_probe_failures_do_not_trigger_retry(self):
        with patch.object(refresh, "_call", new=AsyncMock(
            side_effect=RuntimeError("repository integrity failed")
        )) as call, patch.object(refresh.asyncio, "sleep",
                                 new=AsyncMock()) as sleep:
            with self.assertRaisesRegex(RuntimeError, "integrity failed"):
                await refresh._probe_or_wait(
                    object(), deadline=refresh.time.monotonic() + refresh.REFRESH_BUDGET_SECONDS
                )
        call.assert_awaited_once()
        sleep.assert_not_awaited()


class DeclarationTests(unittest.TestCase):
    def test_active_nonroot_operator_path_is_used(self):
        module = MODULE.read_text()
        marker = 'systemd.services."grabowski-recovery-refresh" = lib.mkIf admit'
        self.assertIn(marker, module)
        self.assertIn('systemd.timers."grabowski-recovery-refresh" = lib.mkIf admit', module)
        service = module.split(marker, 1)[1].split("systemd.timers.", 1)[0]
        self.assertIn('User = "alex";', service)
        self.assertIn('ExecStart = "${nativeReleaseRunner} active recovery";', service)
        self.assertIn('recovery = "${./grabowski-recovery-mcp-refresh.py}";', module)
        self.assertIn('NoNewPrivileges = true;', service)
        self.assertIn('RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" ];', service)
        self.assertIn('CapabilityBoundingSet = [ ];', service)

    def test_calendar_recovery_and_boot_catchup_share_one_service(self):
        module = MODULE.read_text()
        self.assertIn('OnCalendar = "*-*-* 09,21:15:00";', module)
        # A persistent prior trigger can suppress an elapsed OnBootSec on
        # late activation. Keep the catchup relative to timer activation.
        self.assertIn('OnActiveSec = "5min";', module)
        timer = module.split('systemd.timers."grabowski-recovery-refresh"', 1)[1]
        self.assertNotIn('OnBootSec =', timer)
        self.assertIn('RandomizedDelaySec = "10m";', module)
        self.assertIn('Persistent = true;', module)
        self.assertIn('Unit = "grabowski-recovery-refresh.service";', module)
        self.assertEqual(refresh.REFRESH_AFTER_SECONDS, 11 * 60 * 60)

    def test_only_complete_mcp_publication_method_is_invoked(self):
        source = SCRIPT.read_text()
        self.assertIn('"grabowski_recovery_server_probe"', source)
        self.assertIn('"grabowski_recovery_status"', source)
        self.assertNotIn('127.0.0.1:18181/mcp', source)
        self.assertIn('_SIGNED_SNAPSHOT_INGRESS_MCP_URL', source)
        self.assertIn('"--timestamp=unix"', source)
        self.assertNotIn('shell=True', source)
        self.assertNotIn('sudo ', source)
        self.assertNotIn('restic restore', source)
        self.assertIn('all(v is True for v in after["checks"].values())', source)
        self.assertIn('while isinstance(exc, BaseExceptionGroup)', source)


class ContinuationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.before = current_status()
        self.before["resume_root_sha256_supported"] = True
        self.before["server_recovery"]["generated_at_unix"] = NOW - 200
        self.after = current_status()
        self.after["server_recovery"].update(root_proof_sha256="b"*64,
            target="disk", configured_target="disk", source_record_sha256="d"*64)
        self.after["server_recovery_source"] = dict(valid=True, target="disk",
            target_matches_configured=True, snapshot_id="deadbeef", source_record_sha256="d"*64)
        self.proof = PublishedProofTests.valid()
        self.proof["root_proof"]["mode"] = "reuse"
        self.proof["snapshot_id"] = self.proof["canonical_recovery"]["snapshot_id"] = "deadbeef"
        self.deadline = refresh.time.monotonic() + 200
        self.session = TransportProbeTests.Session(
            TransportProbeTests.begin(), TransportProbeTests.executed(target_result=self.proof))
        from contextlib import asynccontextmanager
        @asynccontextmanager
        async def connect(deadline):
            yield self.session
        for obj, name, value in (
            (refresh.time, "time", Mock(return_value=NOW)),
            (refresh, "latest_completed_backup_unix", Mock(return_value=NOW - 100)),
            (refresh, "_unit_field", Mock(side_effect=lambda _, key: "success" if key == "Result" else "inactive")),
            (refresh, "_operator", Mock(return_value="a"*32)),
            (refresh, "_root_binding", Mock(return_value=("b"*64, "deadbeef"))),
            (refresh, "_connect", Mock(side_effect=connect)),
            (refresh, "_status", AsyncMock(side_effect=[self.before, self.after])),
            (refresh.asyncio, "sleep", AsyncMock()),
        ):
            self.enterContext(patch.object(obj, name, value))

    async def test_lost_reply_reconnects_and_only_reuses_after_completion(self):
        refresh._unit_field.side_effect = ["activating", "inactive", "success"]
        with patch.object(refresh, "_call", AsyncMock(return_value=self.before)), patch.object(
            refresh, "_watch", AsyncMock(side_effect=ConnectionError())
        ) as probe:
            await refresh.refresh()
        probe.assert_awaited_once()
        self.assertEqual(refresh._connect.call_count, 2)
        self.assertEqual(refresh._status.await_count, 2)
        self.assertEqual(len(self.session.calls), 2)
        for _, call, _ in self.session.calls:
            self.assertEqual(call["parameters"]["target_arguments"], {"resume_root_sha256": "b"*64})

    def prior_boot(self):
        refresh.latest_completed_backup_unix.return_value = None
        for status in (self.before, self.after):
            status["local_backup"]["latest_completed_backup"] = dict(
                service_exit_unix=NOW - 100, backup_invocation_id="c"*32, snapshot_id="deadbeef")
        return refresh._completion(self.before, NOW)

    async def test_prior_boot_reconnect_only_reuses_verified_root(self):
        self.prior_boot()
        await self.test_lost_reply_reconnects_and_only_reuses_after_completion()

    async def test_prior_boot_requires_unchanged_identity(self):
        for change in (dict(backup_invocation_id="e"*32), dict(snapshot_id="feedbeef"),
                       dict(service_exit_unix=NOW-99), dict(service_exit_unix=True),
                       dict(backup_invocation_id=None), dict(snapshot_id="")):
            end, binding = self.prior_boot()
            self.before["local_backup"]["latest_completed_backup"].update(change)
            refresh._status.side_effect = [self.before]
            with self.assertRaises(RuntimeError):
                await refresh._resume(self.deadline, end, binding)
        end, binding = self.prior_boot()
        self.before["local_backup"].clear()
        refresh._status.side_effect = [self.before]
        with self.assertRaises(RuntimeError):
            await refresh._resume(self.deadline, end, binding)
        self.assertFalse(self.session.calls)

    async def test_prior_boot_rejects_wrong_root_and_new_native_run(self):
        end, binding = self.prior_boot()
        refresh._root_binding.return_value = ("b"*64, "feedbeef")
        with self.assertRaises(RuntimeError):
            await refresh._resume(self.deadline, end, binding)
        refresh.latest_completed_backup_unix.return_value = NOW - 90
        with self.assertRaises(RuntimeError):
            refresh._completion(self.before, NOW)
        self.assertFalse(self.session.calls)

    async def test_prior_boot_checks_binding_after_reuse(self):
        end, binding = self.prior_boot()
        self.after["local_backup"]["latest_completed_backup"]["backup_invocation_id"] = "e"*32
        with self.assertRaisesRegex(RuntimeError, "readback mismatch"):
            await refresh._resume(self.deadline, end, binding)
        self.assertEqual(len(self.session.calls), 2)

    async def test_published_proof_after_timeout_only_reads(self):
        refresh._status.side_effect = [self.after]
        await refresh._resume(self.deadline, NOW - 100)
        self.assertFalse(self.session.calls)

    async def test_failed_or_changed_proof_and_legacy_operator_stop(self):
        for state, supported, finished in (("failed", True, NOW-100),
                                            ("inactive", False, NOW-100),
                                            ("inactive", True, NOW-110)):
            refresh._unit_field.side_effect = lambda _, key: "success" if key == "Result" else state
            refresh._status.side_effect = [dict(self.before, resume_root_sha256_supported=supported)]
            with self.assertRaises(RuntimeError):
                await refresh._resume(self.deadline, finished)
            self.assertFalse(self.session.calls)

    async def test_reconnect_waits_for_available_operator_and_refuses_failed_root(self):
        refresh._operator.side_effect = [ConnectionError(), "a"*32, "a"*32]
        refresh._status.side_effect = [self.after]
        await refresh._resume(self.deadline, NOW - 100)
        self.assertEqual(refresh._operator.call_count, 3)
        refresh._unit_field.side_effect = ["inactive", "exit-code"]
        with self.assertRaisesRegex(RuntimeError, "root unit did not succeed"):
            await refresh._resume(self.deadline, NOW - 100)
        self.assertFalse(self.session.calls)

    async def test_invocation_before_mcp_ready_retries_only_observation(self):
        from contextlib import asynccontextmanager
        @asynccontextmanager
        async def unready(deadline):
            raise ConnectionRefusedError()
            yield
        connect = refresh._connect.side_effect
        refresh._connect.side_effect = [unready(0), connect(0), connect(0)]
        refresh._status.side_effect = [TimeoutError(), self.before, self.after]
        await refresh._resume(self.deadline, NOW - 100)
        self.assertEqual(refresh._connect.call_count, 3)
        self.assertEqual(refresh._status.await_count, 3)
        self.assertEqual([call[1]["parameters"]["action"] for call in self.session.calls],
                         ["begin", "execute"])

    async def test_lost_continuation_execute_never_reenters_observation(self):
        original = self.session.call_tool
        async def lose(*args, **kwargs):
            result = await original(*args, **kwargs)
            if len(self.session.calls) == 2:
                raise ConnectionResetError()
            return result
        self.session.call_tool = lose
        with self.assertRaises(ConnectionResetError):
            await refresh._resume(self.deadline, NOW - 100)
        self.assertEqual(refresh._connect.call_count, 1)
        self.assertEqual(len(self.session.calls), 2)

    async def test_changed_operator_after_begin_prevents_execute(self):
        refresh._operator.side_effect = ["a"*32, "a"*32, "b"*32]
        with self.assertRaises(ConnectionError):
            await refresh._resume(self.deadline, NOW - 100)
        self.assertEqual(len(self.session.calls), 1)

    async def test_mismatched_canonical_readback_fails_without_replay(self):
        self.after["server_recovery"]["root_proof_sha256"] = "c"*64
        with self.assertRaisesRegex(RuntimeError, "readback mismatch"):
            await refresh._resume(self.deadline, NOW - 100)
        self.assertEqual(len(self.session.calls), 2)

    async def test_stalled_session_is_abandoned_after_operator_change(self):
        async def stalled(*args, **kwargs):
            await refresh.asyncio.Event().wait()
        with patch.object(refresh, "_probe_or_wait", stalled), patch.object(
            refresh.asyncio, "wait", AsyncMock()
        ):
            with self.assertRaises(ConnectionError):
                await refresh._watch(self.session, self.deadline, "b"*32)
        self.assertFalse(self.session.calls)

    async def test_total_budget_bounds_reconnect(self):
        with patch.object(refresh, "REFRESH_BUDGET_SECONDS", 0.02), patch.object(
            refresh, "_call", AsyncMock(return_value=self.before)
        ), patch.object(refresh, "_watch", AsyncMock(side_effect=TimeoutError())), patch.object(
            refresh, "_resume", new_callable=AsyncMock
        ) as resume:
            async def waiting(*args):
                await refresh.asyncio.Event().wait()
            resume.side_effect = waiting
            with self.assertRaises(TimeoutError):
                await refresh.refresh()
            resume.assert_awaited_once()


class SignedIngressTests(unittest.IsolatedAsyncioTestCase):
    async def test_owner_identity_is_required_before_connecting(self):
        import sys
        from unittest.mock import Mock, patch

        connect = Mock(side_effect=ConnectionRefusedError)
        read = Mock(side_effect=[PermissionError, "test-capability"])
        snapshot = SimpleNamespace(
            AUTO_REFRESH_CONNECTOR_TOKEN_PATH=object(),
            TRANSPORT_INGRESS_AUTH_HEADER="X-Grabowski-Ingress-Auth",
            _SIGNED_SNAPSHOT_INGRESS_MCP_URL="http://127.0.0.1:18180/mcp",
            _read_transport_connector_capability=read,
        )
        with patch.dict(sys.modules, {
            "grabowski_client_snapshot": snapshot,
            "mcp": SimpleNamespace(ClientSession=object),
            "mcp.client.streamable_http": SimpleNamespace(streamablehttp_client=connect),
        }):
            with self.assertRaises(PermissionError):
                await refresh.refresh()
            connect.assert_not_called()
            with self.assertRaises(ConnectionRefusedError):
                await refresh.refresh()
        self.assertEqual(read.call_args.args, (snapshot.AUTO_REFRESH_CONNECTOR_TOKEN_PATH,))
        connect.assert_called_once()
        self.assertEqual(connect.call_args.args, ("http://127.0.0.1:18180/mcp",))
        self.assertEqual(connect.call_args.kwargs["headers"],
                         {"X-Grabowski-Ingress-Auth": "test-capability"})


if __name__ == "__main__":
    unittest.main()
