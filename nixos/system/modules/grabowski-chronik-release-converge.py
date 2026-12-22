#!/usr/bin/env python3
"""One native systemd tick of the Grabowski Chronik outbox release convergence.

The serving operator owns the decision (protected main vs. active release),
the isolated compatibility task, the release task, leases and rollback. This
client only wakes the parameterless operation through the existing primary
transport roundtrip. It holds no candidate, retry or privilege state.
"""
from __future__ import annotations

import asyncio
from datetime import timedelta
import json
import re
import sys

OPERATION = "native-chronik-outbox-converge"
TOOL = "grabowski_operation_run"
TIMEOUT = timedelta(seconds=180)
# Work started in this tick: success.
STARTED = frozenset({"no-change", "compatibility-dispatched", "release-dispatched"})
# Expected waiting states: EX_TEMPFAIL, not failure and not success.
DEFERRED = frozenset({"deferred", "compatibility-pending", "existing-task"})
# Never retried by Grabowski until main changes; the operator already queued
# one deduplicated ntfy alert. Exit 1 keeps the unit visibly failed.
FAILED = frozenset({"compatibility-failed", "release-failed", "release-blocked"})
CONTEXT = {
    "reason": "Converge Chronik outbox release to protected main",
    "user_intent": "Deploy merged Chronik changes without a manual agent request",
}
REVISION = re.compile(r"[0-9a-f]{40}\Z")
CODE = re.compile(r"[a-z][a-z0-9_]{0,79}\Z")


class ConvergeError(RuntimeError):
    """Only locally defined messages may reach the timer journal."""


PROGRESS = {"stage": "start", "result": None}


def failure_label(exc):
    if type(exc) is ConvergeError:
        return str(exc)
    return type(exc).__name__


def leaf_exceptions(exc):
    if isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        for inner in exc.exceptions:
            yield from leaf_exceptions(inner)
    else:
        yield exc


def failure_line(exc):
    leaves = list(leaf_exceptions(exc))[:8]
    primary = next((leaf for leaf in leaves if type(leaf) is ConvergeError), leaves[0])
    line = "chronik-release-converge-failed: " + failure_label(primary)
    line += " stage=" + PROGRESS["stage"]
    if len(leaves) > 1:
        line += " exceptions=" + ",".join(type(leaf).__name__ for leaf in leaves)
    result = PROGRESS["result"]
    if isinstance(result, dict) and isinstance(result.get("status"), str):
        line += " result_before_failure=" + result["status"]
    return line


def mapping(result):
    value = getattr(result, "structuredContent", None)
    if getattr(result, "isError", True) or not isinstance(value, dict):
        raise ConvergeError("native operation response unavailable")
    return value


async def converge(session):
    PROGRESS["stage"] = "operation_list"
    available = mapping(await session.call_tool(
        "grabowski_operation_list", dict(CONTEXT), read_timeout_seconds=TIMEOUT
    )).get("operations")
    if not isinstance(available, dict):
        raise ConvergeError("native operation inventory unavailable")
    # The serving operator may predate the convergence operation.
    if not isinstance(available.get(OPERATION), dict):
        return {"status": "unsupported"}, 75

    arguments = {"operation": OPERATION, "parameters": {}, **CONTEXT}
    binding = {"target_tool_name": TOOL, "target_arguments": arguments}
    envelope = {"name": "transport-roundtrip", "profile": "operator",
                "allow_mutation": True, **CONTEXT}
    PROGRESS["stage"] = "transport_begin"
    begun = mapping(await session.call_tool(
        "grip_run", {**envelope, "parameters": {"action": "begin", **binding}},
        read_timeout_seconds=TIMEOUT,
    ))
    output = begun.get("output")
    challenge = output.get("challenge_receipt_sha256") if isinstance(output, dict) else None
    if (begun.get("status") != "passed" or not isinstance(challenge, str)
            or re.fullmatch(r"[0-9a-f]{64}", challenge) is None):
        raise ConvergeError("native convergence transport not admitted")
    PROGRESS["stage"] = "transport_execute"
    executed = mapping(await session.call_tool(
        "grip_run", {**envelope, "parameters": {
            "action": "execute", "challenge_receipt_sha256": challenge, **binding,
        }}, read_timeout_seconds=TIMEOUT,
    ))
    output = executed.get("output")
    if (executed.get("status") != "passed" or not isinstance(output, dict)
            or output.get("state") != "executed"
            or output.get("application_result_observed") is not True):
        raise ConvergeError("native convergence outcome not observed")
    target = output.get("target_result")
    if not isinstance(target, dict) or target.get("isError") or target.get("is_error"):
        raise ConvergeError("native convergence target failed")
    result = target.get("structured_content", target.get("structuredContent", target))
    if not isinstance(result, dict):
        raise ConvergeError("native convergence result unavailable")
    PROGRESS["stage"] = "classify"
    return classify(result)


def classify(result):
    if result.get("operation") != OPERATION or result.get("dry_run") is not False:
        raise ConvergeError("native convergence result identity invalid")
    summary = {}
    for field in ("current_revision", "target_revision"):
        value = result.get(field)
        if not isinstance(value, str) or REVISION.fullmatch(value) is None:
            raise ConvergeError("native convergence result identity invalid")
        summary[field] = value
    status = result.get("status")
    if not isinstance(status, str):
        raise ConvergeError("native convergence status invalid")
    summary["status"] = status
    # Only fixed codes and task identifiers reach the journal, never details.
    reason = result.get("reason_code")
    if isinstance(reason, str) and CODE.fullmatch(reason):
        summary["reason_code"] = reason
    task_id = result.get("task_id")
    if isinstance(task_id, str) and re.fullmatch(r"[0-9a-f]{24}", task_id):
        summary["task_id"] = task_id
    if status in STARTED:
        return summary, 0
    if status in DEFERRED:
        return summary, 75
    if status in FAILED:
        return summary, 1
    raise ConvergeError("native convergence status invalid")


async def refresh():
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    from grabowski_client_snapshot import (
        AUTO_REFRESH_CONNECTOR_TOKEN_PATH, TRANSPORT_INGRESS_AUTH_HEADER,
        _SIGNED_SNAPSHOT_INGRESS_MCP_URL, _read_transport_connector_capability,
    )

    PROGRESS["stage"] = "credential"
    credential = _read_transport_connector_capability(AUTO_REFRESH_CONNECTOR_TOKEN_PATH)
    PROGRESS["stage"] = "connect"
    async with streamablehttp_client(
        _SIGNED_SNAPSHOT_INGRESS_MCP_URL,
        headers={TRANSPORT_INGRESS_AUTH_HEADER: credential},
        timeout=12, sse_read_timeout=TIMEOUT.total_seconds()
    ) as (reader, writer, _):
        async with ClientSession(reader, writer, read_timeout_seconds=TIMEOUT) as session:
            PROGRESS["stage"] = "initialize"
            await asyncio.wait_for(session.initialize(), timeout=30)
            outcome = await converge(session)
            PROGRESS["result"] = outcome[0]
            PROGRESS["stage"] = "teardown"
            return outcome


def main():
    if len(sys.argv) != 1:
        raise RuntimeError("fixed Chronik convergence client accepts no arguments")
    result, exit_code = asyncio.run(refresh())
    print(json.dumps(result, sort_keys=True), flush=True)
    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        # Never replay a transport execute inside this invocation.
        print(failure_line(exc), file=sys.stderr, flush=True)
        sys.exit(1)
