"""Native app convergence timer, with no live mutation or provider call."""
from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock

SOURCE = Path(__file__).resolve().parents[1] / "nixos/system/modules/grabowski-native-app-release-refresh.py"
spec = importlib.util.spec_from_file_location("native_app_refresh", SOURCE)
assert spec is not None and spec.loader is not None
refresh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(refresh)

REVISION = "a" * 40


def response(payload):
    return SimpleNamespace(isError=False, structuredContent=payload)


def operation_result(status, *, success=False, **fields):
    return {"operation": refresh.OPERATION, "operator_revision": REVISION,
            "reboot_requested": False, "system_activation_requested": False,
            "status": status, "success": success, **fields}


class RefreshTests(unittest.IsolatedAsyncioTestCase):
    def session(self, result=None, *, supported=True):
        calls = [response({"operations": {refresh.OPERATION: {"parameters": ["automatic (optional)"]}} if supported else {}})]
        if supported:
            calls.append(response({"status": "passed", "output": {
                "challenge_receipt_sha256": "b" * 64}}))
            calls.append(response({"status": "passed", "output": {
                "state": "executed", "application_result_observed": True,
                "target_result": {"structured_content": result}}}))
        return SimpleNamespace(call_tool=AsyncMock(side_effect=calls))

    async def test_fixed_target_no_retry_no_revision_relay(self):
        session = self.session(operation_result("already_current", success=True, effect_started=False))
        result, code = await refresh.converge(session)
        self.assertEqual((result["status"], code), ("already_current", 0))
        calls = session.call_tool.await_args_list
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0].args[0], "grabowski_operation_list")
        begin = calls[1].args[1]["parameters"]
        execute = calls[2].args[1]["parameters"]
        self.assertEqual(begin["target_tool_name"], refresh.TOOL)
        self.assertEqual(begin["target_arguments"], {"operation": refresh.OPERATION,
            "parameters": {"automatic": "true"}, **refresh.CONTEXT})
        self.assertEqual(execute["target_arguments"], begin["target_arguments"])
        self.assertEqual(execute["challenge_receipt_sha256"], "b" * 64)
        self.assertEqual(execute["action"], "execute")

    async def test_pending_and_conflicting_states_are_not_success(self):
        for status in sorted(refresh.DEFERRED):
            with self.subTest(status=status):
                session = self.session(operation_result(status))
                result, code = await refresh.converge(session)
                self.assertEqual((result["status"], code), (status, 75))
                self.assertEqual(session.call_tool.await_count, 3)

    async def test_failed_or_uncertain_task_is_not_replayed(self):
        for status in ("build_reconciliation_required", "release_reconciliation_required",
                       "native_profile_runtime_mismatch", "build_receipt_required"):
            with self.subTest(status=status):
                session = self.session(operation_result(status))
                self.assertEqual((await refresh.converge(session))[1], 1)
                self.assertEqual(session.call_tool.await_count, 3)

    async def test_postboot_promotion_is_not_application_success_or_replayed(self):
        session = self.session(operation_result("day2_promotion_completed", effect_started=True))
        result, code = await refresh.converge(session)
        self.assertEqual((result["status"], code), ("day2_promotion_completed", 75))
        self.assertEqual(session.call_tool.await_count, 3)
        blocked = self.session(operation_result("day2_promotion_blocked", effect_started=None,
            promotion={"status": "promotion_unconfirmed", "reconciliation_required": True}))
        result, code = await refresh.converge(blocked)
        self.assertEqual(code, 1)
        self.assertEqual(result["promotion_status"], "promotion_unconfirmed")
        self.assertTrue(result["reconciliation_required"])
        self.assertEqual(blocked.call_tool.await_count, 3)

    async def test_older_fallback_does_not_dispatch(self):
        session = self.session(supported=False)
        self.assertEqual(await refresh.converge(session), ({"status": "unsupported"}, 75))
        self.assertEqual(session.call_tool.await_count, 1)

    async def test_older_manual_only_operation_does_not_dispatch(self):
        session = SimpleNamespace(call_tool=AsyncMock(side_effect=[
            response({"operations": {refresh.OPERATION: {"parameters": ["retry_reason (optional)"]}}}),
        ]))
        self.assertEqual(await refresh.converge(session),
                         ({"status": "automatic_mode_unsupported"}, 75))
        self.assertEqual(session.call_tool.await_count, 1)

    async def test_failed_challenge_never_dispatches(self):
        session = SimpleNamespace(call_tool=AsyncMock(side_effect=[
            response({"operations": {refresh.OPERATION: {"parameters": ["automatic (optional)"]}}}),
            response({"status": "blocked"}),
        ]))
        with self.assertRaises(refresh.RefreshError) as failure:
            await refresh.converge(session)
        self.assertEqual(refresh.failure_label(failure.exception),
                         "native release transport not admitted")
        self.assertEqual(session.call_tool.await_count, 2)

    async def test_target_failure_does_not_log_provider_details_or_replay(self):
        session = self.session()
        calls = list(session.call_tool.side_effect)
        calls[-1].structuredContent["output"]["target_result"] = {
            "isError": True, "message": "private provider detail",
        }
        session.call_tool.side_effect = calls
        with self.assertRaises(refresh.RefreshError) as failure:
            await refresh.converge(session)
        self.assertEqual(session.call_tool.await_count, 3)
        self.assertEqual(refresh.failure_label(failure.exception), "native release target failed")
        self.assertEqual(refresh.failure_label(RuntimeError("private provider detail")), "RuntimeError")

    async def test_lost_execute_response_never_retries(self):
        session = SimpleNamespace(call_tool=AsyncMock(side_effect=[
            response({"operations": {refresh.OPERATION: {"parameters": ["automatic (optional)"]}}}),
            response({"status": "passed", "output": {"challenge_receipt_sha256": "b" * 64}}),
            ConnectionError("operator restarted"),
        ]))
        with self.assertRaises(ConnectionError):
            await refresh.converge(session)
        self.assertEqual(session.call_tool.await_count, 3)
        # A later timer tick observes independently through the canonical
        # operation; it never resubmits the old transport challenge.
        next_session = self.session(operation_result("already_current", success=True, effect_started=False))
        self.assertEqual((await refresh.converge(next_session))[1], 0)

    async def test_failure_line_names_stage_without_provider_text(self):
        refresh.PROGRESS.update(stage="start", result=None)
        session = SimpleNamespace(call_tool=AsyncMock(side_effect=[
            response({"operations": {refresh.OPERATION: {"parameters": ["automatic (optional)"]}}}),
            response({"status": "passed", "output": {"challenge_receipt_sha256": "b" * 64}}),
            RuntimeError("private provider detail"),
        ]))
        with self.assertRaises(RuntimeError) as failure:
            await refresh.converge(session)
        line = refresh.failure_line(failure.exception)
        self.assertEqual(line, "native-app-release-refresh-failed: RuntimeError stage=transport_execute")
        self.assertNotIn("private", line)

    def test_failure_line_prefers_local_cause_over_transport_teardown(self):
        refresh.PROGRESS.update(stage="transport_execute", result=None)
        group = ExceptionGroup("tg", [
            RuntimeError("cancel scope private"),
            ExceptionGroup("inner", [refresh.RefreshError("native release target failed")]),
        ])
        self.assertEqual(
            refresh.failure_line(group),
            "native-app-release-refresh-failed: native release target failed "
            "stage=transport_execute exceptions=RuntimeError,RefreshError",
        )

    def test_failure_line_keeps_result_lost_in_teardown(self):
        refresh.PROGRESS.update(stage="teardown", result={"status": "build_pending"})
        try:
            self.assertEqual(
                refresh.failure_line(RuntimeError("x")),
                "native-app-release-refresh-failed: RuntimeError stage=teardown "
                "result_before_failure=build_pending",
            )
        finally:
            refresh.PROGRESS.update(stage="start", result=None)

    async def test_wrong_operation_or_system_effect_is_rejected(self):
        for key, value in (("operator_revision", "invalid"), ("operation", "other"),
                           ("system_activation_requested", True), ("reboot_requested", True)):
            with self.subTest(key=key):
                result = operation_result("already_current", success=True, effect_started=False)
                result[key] = value
                with self.assertRaises(RuntimeError):
                    await refresh.converge(self.session(result))

    async def test_missing_success_or_effect_observation_fails(self):
        session = self.session(operation_result("already_current", success=True))
        self.assertEqual((await refresh.converge(session))[1], 1)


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
