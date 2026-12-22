"""Chronik release convergence timer client, with no live mutation or provider call."""
from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock

SOURCE = Path(__file__).resolve().parents[1] / "nixos/system/modules/grabowski-chronik-release-converge.py"
spec = importlib.util.spec_from_file_location("chronik_release_converge", SOURCE)
assert spec is not None and spec.loader is not None
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)

OLD = "1" * 40
NEW = "2" * 40


def response(payload):
    return SimpleNamespace(isError=False, structuredContent=payload)


def tick(status, **fields):
    return {"operation": client.OPERATION, "current_revision": OLD, "target_revision": NEW,
            "dry_run": False, "status": status, **fields}


class ConvergeClientTests(unittest.IsolatedAsyncioTestCase):
    def session(self, result=None, *, supported=True):
        calls = [response({"operations": {client.OPERATION: {"parameters": []}} if supported else {}})]
        if supported:
            calls.append(response({"status": "passed", "output": {
                "challenge_receipt_sha256": "b" * 64}}))
            calls.append(response({"status": "passed", "output": {
                "state": "executed", "application_result_observed": True,
                "target_result": {"structured_content": result}}}))
        return SimpleNamespace(call_tool=AsyncMock(side_effect=calls))

    async def test_parameterless_operation_through_single_roundtrip(self):
        session = self.session(tick("no-change"))
        result, code = await client.converge(session)
        self.assertEqual((result["status"], code), ("no-change", 0))
        calls = session.call_tool.await_args_list
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0].args[0], "grabowski_operation_list")
        begin = calls[1].args[1]["parameters"]
        execute = calls[2].args[1]["parameters"]
        self.assertEqual(begin["target_tool_name"], client.TOOL)
        self.assertEqual(begin["target_arguments"], {"operation": client.OPERATION,
                                                     "parameters": {}, **client.CONTEXT})
        self.assertEqual(execute["target_arguments"], begin["target_arguments"])
        self.assertEqual(execute["challenge_receipt_sha256"], "b" * 64)

    async def test_status_exit_codes(self):
        cases = {"no-change": 0, "compatibility-dispatched": 0, "release-dispatched": 0,
                 "deferred": 75, "compatibility-pending": 75, "existing-task": 75,
                 "compatibility-failed": 1, "release-failed": 1, "release-blocked": 1}
        self.assertEqual(set(cases), client.STARTED | client.DEFERRED | client.FAILED)
        for status, expected in cases.items():
            with self.subTest(status=status):
                result, code = await client.converge(self.session(
                    tick(status, reason_code="resources_busy", task_id="c" * 24,
                         detail="free text must not be relayed")))
                self.assertEqual((result["status"], code), (status, expected))
                self.assertNotIn("detail", result)
                self.assertEqual(result["task_id"], "c" * 24)

    async def test_older_operator_without_operation_is_tempfail(self):
        session = self.session(supported=False)
        result, code = await client.converge(session)
        self.assertEqual((result, code), ({"status": "unsupported"}, 75))
        self.assertEqual(len(session.call_tool.await_args_list), 1)

    async def test_invalid_identity_or_status_is_failure(self):
        for result in (tick("no-change", operation="other"), tick("no-change", dry_run=True),
                       tick("no-change", target_revision="main"), tick("mystery")):
            with self.subTest(result=result):
                with self.assertRaises(client.ConvergeError):
                    await client.converge(self.session(result))

    async def test_unadmitted_transport_never_executes(self):
        session = SimpleNamespace(call_tool=AsyncMock(side_effect=[
            response({"operations": {client.OPERATION: {"parameters": []}}}),
            response({"status": "blocked", "output": {}}),
        ]))
        with self.assertRaises(client.ConvergeError):
            await client.converge(session)
        self.assertEqual(len(session.call_tool.await_args_list), 2)

    def test_failure_line_has_no_provider_text(self):
        client.PROGRESS.update(stage="transport_execute", result=None)
        line = client.failure_line(RuntimeError("secret provider detail"))
        self.assertEqual(line, "chronik-release-converge-failed: RuntimeError stage=transport_execute")


if __name__ == "__main__":
    unittest.main()
