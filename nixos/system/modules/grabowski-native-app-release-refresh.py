#!/usr/bin/env python3
"""One native systemd tick of the existing Grabowski application convergence.

The serving operator owns build/task identity and the existing root unit owns
activation/rollback. This client has no candidate, privilege or retry state.
"""
from __future__ import annotations

import asyncio
from datetime import timedelta
import json
import re
import sys

OPERATION = "native-nix-app-release"
TOOL = "grabowski_operation_run"
TIMEOUT = timedelta(seconds=180)
DEFERRED = frozenset({
    "build_pending", "release_pending", "release_observation_required",
    "release_target_changed", "resources_busy", "approved_system_required",
    "staged_system_executor_required", "build_budget_blocked", "rollback_held",
    "day2_promotion_completed", "day2_promotion_waiting",
    "day2_owner_bootstrap_required", "day2_auto_promotion_disabled",
})
CONTEXT = {
    "reason": "Converge native Grabowski application release",
    "user_intent": "Keep the application profile current independently of NixOS",
}


class RefreshError(RuntimeError):
    """Only locally defined messages may reach the timer journal."""


# Last step entered in this tick, and the classified result if convergence
# finished before the transport was torn down. Both are local, fixed values.
PROGRESS = {"stage": "start", "result": None}


def failure_label(exc):
    if type(exc) is RefreshError:
        return str(exc)
    return type(exc).__name__


def leaf_exceptions(exc):
    if isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        for inner in exc.exceptions:
            yield from leaf_exceptions(inner)
    else:
        yield exc


def failure_line(exc):
    """One journal line naming what failed, where, without provider text."""
    leaves = list(leaf_exceptions(exc))[:8]
    # A teardown error of the transport can sit beside the real cause in the
    # same group; a locally raised RefreshError is the more precise label.
    primary = next((leaf for leaf in leaves if type(leaf) is RefreshError), leaves[0])
    line = "native-app-release-refresh-failed: " + failure_label(primary)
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
        raise RefreshError("native operation response unavailable")
    return value


async def converge(session):
    # A compatible system fallback can predate the native application operation.
    PROGRESS["stage"] = "operation_list"
    available = mapping(await session.call_tool(
        "grabowski_operation_list", dict(CONTEXT), read_timeout_seconds=TIMEOUT
    )).get("operations")
    if not isinstance(available, dict):
        raise RefreshError("native operation inventory unavailable")
    operation = available.get(OPERATION)
    if not isinstance(operation, dict):
        return {"status": "unsupported"}, 75
    # A previous compatible application may know the ordinary release
    # operation but not its rollback-safe automatic mode. Never fall back
    # to the manual update request in that case.
    parameters = operation.get("parameters")
    if not isinstance(parameters, list) or not any(
        isinstance(value, str) and value.split(" ", 1)[0] == "automatic"
        for value in parameters
    ):
        return {"status": "automatic_mode_unsupported"}, 75

    # Keep the existing single-use challenge bound to the exact operation.
    arguments = {"operation": OPERATION, "parameters": {"automatic": "true"}, **CONTEXT}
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
        raise RefreshError("native release transport not admitted")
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
        raise RefreshError("native release outcome not observed")
    target = output.get("target_result")
    if not isinstance(target, dict) or target.get("isError") or target.get("is_error"):
        raise RefreshError("native release target failed")
    result = target.get("structured_content", target.get("structuredContent", target))
    if not isinstance(result, dict):
        raise RefreshError("native release result unavailable")
    PROGRESS["stage"] = "classify"
    return classify(result)


def classify(result):
    revision = result.get("operator_revision")
    if (result.get("operation") != OPERATION
            or not isinstance(revision, str)
            or re.fullmatch(r"[0-9a-f]{40}", revision) is None
            or result.get("reboot_requested") is not False
            or result.get("system_activation_requested") is not False):
        raise RefreshError("native release result identity invalid")
    status = result.get("status")
    if status == "already_current" and result.get("success") is True and result.get("effect_started") is False:
        return {"status": status, "operator_revision": revision}, 0
    if status in DEFERRED and result.get("success") is False:
        return {"status": status, "operator_revision": revision}, 75
    # Failed/reconciliation-required tasks are not retried by this client.
    # A later tick only invokes the same convergence operation without any
    # retry_reason; its existing task owner observes the prior effect.
    if isinstance(status, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,79}", status):
        summary = {"status": status, "operator_revision": revision}
        if status == "day2_promotion_blocked":
            promotion = result.get("promotion")
            detail = promotion.get("status") if isinstance(promotion, dict) else None
            if isinstance(detail, str) and re.fullmatch(r"[a-z_]{1,80}", detail):
                summary["promotion_status"] = detail
            # Unknown effect is intentionally not converted to failure-before-effect.
            if isinstance(promotion, dict) and promotion.get("reconciliation_required") is True:
                summary["reconciliation_required"] = True
            elif result.get("reconciliation_required") is True:
                summary["reconciliation_required"] = True
        return summary, 1
    raise RefreshError("native release status invalid")


async def refresh():
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    from grabowski_client_snapshot import (
        AUTO_REFRESH_CONNECTOR_TOKEN_PATH, TRANSPORT_INGRESS_AUTH_HEADER,
        _SIGNED_SNAPSHOT_INGRESS_MCP_URL, _read_transport_connector_capability,
    )

    # This fixed timer runs under the same UID as the snapshot client.
    # Fail before connecting if its private identity cannot be verified.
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
        raise RuntimeError("fixed native app release client accepts no arguments")
    result, exit_code = asyncio.run(refresh())
    print(json.dumps(result, sort_keys=True), flush=True)
    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        # Never replay a transport execute inside this invocation. The next
        # systemd tick starts with operation discovery and domain reconciliation.
        print(failure_line(exc), file=sys.stderr, flush=True)
        sys.exit(1)
