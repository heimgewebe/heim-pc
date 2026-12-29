#!/usr/bin/env python3
"""Refresh the native NixOS recovery proof through the running Grabowski MCP MainPID.

The fixed loopback MCP method delegates the root-owned Restic restore, source
marker and canonical publication to the already-authorized operator/broker.
This executable has no privileged command, secret input or variable target.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import hashlib
from datetime import timedelta
import json
import re
import subprocess
import sys
import time

REFRESH_AFTER_SECONDS = 11 * 60 * 60
TOOL_TIMEOUT = timedelta(minutes=90)
BUSY_RETRY_INTERVAL_SECONDS = 60
BUSY_RETRY_ATTEMPTS = 25
# Leave two minutes below TimeoutStartSec=100min for context-manager cleanup.
REFRESH_BUDGET_SECONDS = 98 * 60
STATUS_TIMEOUT = timedelta(seconds=50)
PREREQUISITE_CHECKS = (
    "backup_timer_enabled",
    "backup_timer_active",
    "privileged_broker_ready",
    "kill_switch_clear",
)
TOOL_ARGUMENTS = {
    "reason": "Refresh verified NixOS Restic recovery after native backup",
    "user_intent": "Keep the root restore, source marker and canonical record current",
}


def latest_completed_backup_unix(*, now: int) -> int | None:
    """Read an immutable systemd success outcome, without starting a backup.

    The root probe later authenticates the source snapshot independently.
    Missing/GC'ed or still-running unit evidence cannot supersede a valid proof.
    """
    try:
        result = subprocess.run(
            [
                "/run/current-system/sw/bin/systemctl", "--system",
                "--timestamp=unix", "show", "restic-backups-heim-pc.service",
                "-p", "LoadState", "-p", "ActiveState", "-p", "Result",
                "-p", "ExecMainCode", "-p", "ExecMainStatus",
                "-p", "ExecMainExitTimestamp",
            ], capture_output=True, text=True, timeout=8, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0 or len(result.stdout) > 4096:
        return None
    lines = result.stdout.splitlines()
    if any(line.count("=") != 1 for line in lines):
        return None
    fields = dict(line.split("=", 1) for line in lines)
    if (
        len(lines) != len(fields) or len(fields) != 6
        or fields.get("LoadState") != "loaded"
        or fields.get("ActiveState") != "inactive"
        or fields.get("Result") != "success"
        or fields.get("ExecMainCode") != "1"
        or fields.get("ExecMainStatus") != "0"
    ):
        return None
    stamp = fields.get("ExecMainExitTimestamp", "")
    if re.fullmatch(r"@[0-9]+", stamp) is None:
        return None
    finished = int(stamp[1:])
    return finished if 0 < finished <= now + 2 else None


def decide(status: dict, *, now: int, latest_backup_finished_unix: int | None = None) -> str:
    """Reuse intact proof or request a new root-validated recovery proof."""
    if not isinstance(status, dict) or type(now) is not int or now <= 0:
        raise RuntimeError("recovery status is malformed")
    checks = status.get("checks")
    if not isinstance(checks, dict):
        raise RuntimeError("recovery checks are unavailable")
    canonical = status.get("server_recovery")
    publication = status.get("server_recovery_source_publication")
    verified_at = canonical.get("generated_at_unix") if isinstance(canonical, dict) else None
    newer_backup_completed = (
        type(verified_at) is int
        and type(latest_backup_finished_unix) is int
        and latest_backup_finished_unix > verified_at
    )
    if (
        status.get("ready_for_privileged_actions") is True
        and isinstance(canonical, dict)
        and canonical.get("valid") is True
        and isinstance(publication, dict)
        and publication.get("current") is True
    ):
        if (
            type(verified_at) is int
            and 0 <= now - verified_at < REFRESH_AFTER_SECONDS
            and not newer_backup_completed
        ):
            return "skip"
    if any(checks.get(key) is not True for key in PREREQUISITE_CHECKS):
        raise RuntimeError("native backup timer or rootbroker is not ready")
    backup = status.get("local_backup")
    if not isinstance(backup, dict) or backup.get("valid") is not True:
        # An intact old proof must not be displaced by a failed/running
        # backup. But the old source marker necessarily becomes invalid after
        # a *new* completed backup, before this refresh publishes its proof.
        if (
            isinstance(canonical, dict)
            and canonical.get("valid") is True
            and isinstance(publication, dict)
            and publication.get("current") is True
            and not newer_backup_completed
        ):
            return "skip"
        # Native root probe alone checks the latest completed systemd backup
        # invocation, matching Restic snapshot, byte restore and repository
        # integrity before publishing; never use the old marker as admission.
    return "refresh"


def require_published_proof(proof: dict) -> str:
    """Require the actual NixOS-local Rootbroker publication result."""
    if not isinstance(proof, dict):
        raise RuntimeError("native recovery tool returned malformed proof")
    root = proof.get("root_proof")
    canonical = proof.get("canonical_recovery")
    source = proof.get("source_recovery")
    publication = proof.get("publication")
    snapshot_id = proof.get("snapshot_id")
    if not (
        proof.get("restore_probe_valid") is True
        and proof.get("repository_check_valid") is True
        and isinstance(snapshot_id, str)
        and len(snapshot_id) >= 8
        and isinstance(root, dict)
        and root.get("validated") is True
        and isinstance(canonical, dict)
        and canonical.get("valid") is True
        and canonical.get("snapshot_id") == snapshot_id
        and isinstance(source, dict)
        and source.get("valid") is True
        and isinstance(publication, dict)
        and publication.get("success") is True
    ):
        raise RuntimeError("root restore or canonical publication not proven")
    return snapshot_id


class RecoveryRepositoryBusy(RuntimeError):
    """Only the exact server-side exclusive Restic operation-lock conflict."""


async def _call_verified_recovery_probe(
    session, *, timeout: timedelta, resume_root_sha256: str | None = None, operator: str | None = None,
) -> dict:
    """Bind the normal probe or a proof-only continuation to its exact challenge.

    The loopback timer is a separate MCP client: direct mutating calls are
    refused until a fresh intent-bound challenge has been atomically consumed.
    Never retry an ambiguous execute response; the root probe may be running.
    """
    tool = "grabowski_recovery_server_probe"
    target_arguments = ({} if resume_root_sha256 is None
                        else {"resume_root_sha256": resume_root_sha256})
    envelope = {"name": "transport-roundtrip", "profile": "operator",
                "allow_mutation": True}
    begin = await session.call_tool(
        "grip_run",
        {**envelope, "parameters": {
            "action": "begin", "target_tool_name": tool,
            "target_arguments": target_arguments,
        }},
        read_timeout_seconds=min(timeout, STATUS_TIMEOUT),
    )
    begun = getattr(begin, "structuredContent", None)
    if (begin.isError or not isinstance(begun, dict)
            or begun.get("status") != "passed"):
        raise RuntimeError("recovery transport challenge not admitted")
    begin_output = begun.get("output")
    challenge = (begin_output.get("challenge_receipt_sha256")
                 if isinstance(begin_output, dict) else None)
    if not isinstance(challenge, str) or not re.fullmatch(r"[0-9a-f]{64}", challenge):
        raise RuntimeError("recovery transport challenge receipt is invalid")

    if resume_root_sha256 is not None and (not operator or _operator() != operator):
        raise ConnectionError("operator changed before proof publication")
    execute = await session.call_tool(
        "grip_run",
        {**envelope, "parameters": {
            "action": "execute", "challenge_receipt_sha256": challenge,
            "target_tool_name": tool, "target_arguments": target_arguments,
        }},
        read_timeout_seconds=timeout,
    )
    executed = getattr(execute, "structuredContent", None)
    if not isinstance(executed, dict):
        raise RuntimeError("recovery transport execute outcome is unknown")
    output = executed.get("output")
    output = output if isinstance(output, dict) else {}
    if execute.isError or executed.get("status") != "passed":
        error = output.get("target_error")
        message = error.get("message") if isinstance(error, dict) else None
        if isinstance(message, str) and (
                "local recovery repository operation is busy" in message):
            raise RecoveryRepositoryBusy("recovery repository operation is busy")
        # No blind retry: execution may have reached the root broker already.
        raise RuntimeError(
            "verified recovery transport failed: "
            + (message[:180] if isinstance(message, str)
               else str(output.get("state", "unknown"))[:80])
        )
    if (output.get("state") != "executed"
            or output.get("application_result_observed") is not True):
        raise RuntimeError("recovery transport has no successful target result")
    target = output.get("target_result")
    if not isinstance(target, dict) or (
            target.get("isError") is True or target.get("is_error") is True):
        raise RuntimeError("recovery target result is unavailable or failed")
    # The atomic FastMCP dispatcher returns the tool's mapping directly.
    # Allow wrapped ToolResult fields too; require_published_proof validates
    # the complete root/source/canonical structure before acceptance.
    proof = target.get("structured_content")
    if not isinstance(proof, dict):
        proof = target.get("structuredContent")
    if not isinstance(proof, dict) and isinstance(target.get("root_proof"), dict):
        proof = target
    if not isinstance(proof, dict):
        raise RuntimeError("recovery target returned no structured root proof")
    return proof


async def _call(session, name: str, *, timeout: timedelta) -> dict:
    if name == "grabowski_recovery_server_probe":
        return await _call_verified_recovery_probe(session, timeout=timeout)
    result = await session.call_tool(
        name, dict(TOOL_ARGUMENTS), read_timeout_seconds=timeout,
    )
    if result.isError:
        raise RuntimeError(name + " failed; no verified recovery proof")
    value = result.structuredContent
    if not isinstance(value, dict):
        raise RuntimeError(name + " did not return valid structured evidence")
    return value


def _completion(status, now):
    """Reuse the operator's bound native journal evidence across a boot."""
    finished = latest_completed_backup_unix(now=now)
    backup = status.get("local_backup") if isinstance(status, dict) else None
    latest = backup.get("latest_completed_backup") if isinstance(backup, dict) else None
    if not isinstance(latest, dict):
        return finished, None
    end = latest.get("service_exit_unix")
    invocation = latest.get("backup_invocation_id")
    snapshot = latest.get("snapshot_id")
    if (type(end) is not int or not 0 < end <= now + 2
            or not isinstance(invocation, str) or not re.fullmatch("[0-9a-f]{32}", invocation)
            or not isinstance(snapshot, str) or not re.fullmatch("[0-9a-f]{8,64}", snapshot)
            or (finished is not None and finished != end)):
        raise RuntimeError("inconsistent native backup binding")
    return end, (invocation, snapshot)


def _same_backup(status, finished, binding, snapshot):
    end, current = _completion(status, int(time.time()))
    return (end == finished and (binding is None or
            (current == binding and binding[1][:8] == snapshot)))


def _new_backup_proven(status: dict, *, now: int) -> bool:
    """Accept another worker's proof only after complete canonical readback."""
    if not isinstance(status, dict):
        return False
    finished, binding = _completion(status, now)
    canonical = status.get("server_recovery")
    if (type(finished) is not int or not isinstance(canonical, dict)
            or (binding is not None and binding[1][:8] != canonical.get("snapshot_id"))
            or type(canonical.get("generated_at_unix")) is not int
            or canonical["generated_at_unix"] < finished
            or not isinstance(status.get("checks"), dict)
            or not all(v is True for v in status["checks"].values())):
        return False
    return decide(
        status, now=now, latest_backup_finished_unix=finished
    ) == "skip"


def _remaining_timeout(deadline: float, limit: timedelta, *, reserve: float = 0) -> timedelta:
    remaining = deadline - time.monotonic() - reserve
    if remaining <= 0:
        raise RuntimeError("recovery refresh time budget exhausted")
    return min(limit, timedelta(seconds=remaining))


async def _probe_or_wait(session, *, deadline: float) -> tuple[dict | None, dict | None]:
    """Wait for an existing Restic probe; never bypass its exclusive lock."""
    for attempt in range(BUSY_RETRY_ATTEMPTS + 1):
        try:
            return await _call(
                session, "grabowski_recovery_server_probe", timeout=_remaining_timeout(
                    deadline, TOOL_TIMEOUT, reserve=STATUS_TIMEOUT.total_seconds()
                )
            ), None
        except RecoveryRepositoryBusy:
            if attempt == BUSY_RETRY_ATTEMPTS:
                raise RuntimeError("recovery repository remains busy after bounded wait")
            await asyncio.sleep(_remaining_timeout(
                deadline, timedelta(seconds=BUSY_RETRY_INTERVAL_SECONDS),
                reserve=STATUS_TIMEOUT.total_seconds(),
            ).total_seconds())
            status = await _call(
                session, "grabowski_recovery_status",
                timeout=_remaining_timeout(deadline, STATUS_TIMEOUT)
            )
            if _new_backup_proven(status, now=int(time.time())):
                return None, status
    raise AssertionError("unreachable retry state")


def _unit_field(unit: str, field: str) -> str:
    result = subprocess.run(
        ["/run/current-system/sw/bin/systemctl", "--system", "show",
         unit, "--property=" + field, "--value"],
        capture_output=True, text=True, timeout=5, check=True,
    )
    return result.stdout.strip()


def _operator() -> str:
    value = _unit_field("grabowski-operator.service", "InvocationID")
    if not re.fullmatch(r"[a-f0-9]{32}", value):
        raise ConnectionError("operator invocation unavailable")
    return value


async def _watch(session, deadline, operator):
    # The ingress can keep SSE open after the upstream operator disappeared.
    # Cancel only this client's wait, never the independent root oneshot.
    pending = asyncio.create_task(_probe_or_wait(session, deadline=deadline))
    try:
        while not pending.done():
            await asyncio.wait({pending}, timeout=30)
            if not pending.done() and _operator() != operator:
                raise ConnectionError("operator invocation changed")
        return pending.result()
    finally:
        if not pending.done():
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)


def _root_binding(finished):
    # A hint only. The operator validates ownership, complete contents, target,
    # latest backup and digest under its repository lock before publication.
    with open("/var/lib/heim-pc-restic-recovery-probe/proof.json", "rb") as stream:
        raw = stream.read(8193)
    if len(raw) > 8192:
        raise RuntimeError("root proof oversized")
    proof = json.loads(raw)
    snapshot = proof.get("snapshot_id") if isinstance(proof, dict) else None
    if (not isinstance(proof, dict) or proof.get("schema_version") != 1
            or proof.get("kind") != "heim_pc.nixos_restic_recovery_root_proof"
            or proof.get("repository_check_valid") is not True
            or proof.get("restore_probe_valid") is not True
            or type(finished) is not int or type(proof.get("started_at_unix")) is not int
            or proof["started_at_unix"] < finished
            or not isinstance(snapshot, str) or not re.fullmatch("[0-9a-f]{64}", snapshot)):
        raise RuntimeError("root proof does not match backup")
    return hashlib.sha256(raw).hexdigest(), snapshot[:8]


def _confirmed(status, digest, snapshot, finished, binding=None):
    canonical = status.get("server_recovery") or {}
    source = status.get("server_recovery_source") or {}
    checks = status.get("checks") or {}
    return (
        _new_backup_proven(status, now=int(time.time()))
        and _same_backup(status, finished, binding, snapshot)
        and set(PREREQUISITE_CHECKS).union({
            "audit_chain", "deployment_provenance", "local_backup_fresh",
            "server_recovery_fresh", "server_recovery_source_current",
        }) <= checks.keys()
        and canonical.get("root_proof_sha256") == digest
        and canonical.get("snapshot_id") == source.get("snapshot_id") == snapshot
        and canonical.get("target") == source.get("target") == canonical.get("configured_target")
        and bool(canonical.get("target")) and source.get("valid") is True
        and source.get("target_matches_configured") is True
        and bool(source.get("source_record_sha256"))
        and canonical.get("source_record_sha256") == source["source_record_sha256"]
    )


@asynccontextmanager
async def _observe_ready(deadline):
    """Retry only the read-only prefix. An InvocationID can precede MCP readiness."""
    for attempt in range(25):
        observed = False
        try:
            invocation = _operator()
            async with _connect(deadline) as session:
                status = await _status(session, deadline)
                if _operator() != invocation:
                    raise ConnectionError("operator changed during observation")
                # Exceptions from the caller or session cleanup must never
                # re-enter the body, even if a transport exception is wrapped.
                observed = True
                yield session, invocation, status
                return
        except Exception as exc:
            if observed:
                raise
            cause = _failure(exc, "reconnect_status")
            if attempt == 24 or isinstance(cause, (PermissionError, ValueError, RuntimeError)):
                raise
            await asyncio.sleep(_remaining_timeout(deadline, timedelta(seconds=5)).total_seconds())


async def _resume(deadline, finished, binding=None):
    if type(finished) is not int:
        raise RuntimeError("original backup is unknown")
    while True:
        _remaining_timeout(deadline, STATUS_TIMEOUT)
        state = _unit_field("heim-pc-restic-recovery-probe.service", "ActiveState")
        if state == "inactive":
            if _unit_field("heim-pc-restic-recovery-probe.service", "Result") != "success":
                raise RuntimeError("root unit did not succeed")
            break
        if state not in {"activating", "active", "deactivating"}:
            raise RuntimeError("root proof outcome unknown")
        await asyncio.sleep(15)
    digest, snapshot = _root_binding(finished)
    async with _observe_ready(deadline) as (session, invocation, status):
        if not _confirmed(status, digest, snapshot, finished, binding):
            if (status.get("resume_root_sha256_supported") is not True
                    or not _same_backup(status, finished, binding, snapshot)
                    or any(status["checks"].get(k) is not True for k in PREREQUISITE_CHECKS)):
                raise RuntimeError("proof-only continuation unavailable")
            proof = await _call_verified_recovery_probe(
                session, timeout=_remaining_timeout(deadline, STATUS_TIMEOUT),
                resume_root_sha256=digest, operator=invocation,
            )
            if (require_published_proof(proof) != snapshot
                    or proof["root_proof"].get("mode") != "reuse"):
                raise RuntimeError("unexpected recovery continuation result")
            status = await _status(session, deadline)
            if not _confirmed(status, digest, snapshot, finished, binding):
                raise RuntimeError("continued recovery readback mismatch")
        print(json.dumps({"status": "verified_after_reconnect", "snapshot_id": snapshot,
                          "root_proof_sha256": digest, "checks": len(status["checks"])}), flush=True)


async def _status(session, deadline):
    return await _call(session, "grabowski_recovery_status",
                       timeout=_remaining_timeout(deadline, STATUS_TIMEOUT))


@asynccontextmanager
async def _connect(deadline):
    # Keep one authenticated service entrypoint. The already running Grabowski
    # systemd MainPID, never this unprivileged timer client, talks to Rootbroker.
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    from grabowski_client_snapshot import (
        AUTO_REFRESH_CONNECTOR_TOKEN_PATH, TRANSPORT_INGRESS_AUTH_HEADER,
        _SIGNED_SNAPSHOT_INGRESS_MCP_URL, _read_transport_connector_capability,
    )

    # This fixed timer runs under the same UID as the snapshot client.
    # Fail before connecting if its private identity cannot be verified.
    credential = _read_transport_connector_capability(AUTO_REFRESH_CONNECTOR_TOKEN_PATH)
    async with streamablehttp_client(
        _SIGNED_SNAPSHOT_INGRESS_MCP_URL,
        headers={TRANSPORT_INGRESS_AUTH_HEADER: credential},
        timeout=12, sse_read_timeout=TOOL_TIMEOUT.total_seconds()
    ) as (reader, writer, _):
        async with ClientSession(
            reader, writer, read_timeout_seconds=TOOL_TIMEOUT
        ) as session:
            await asyncio.wait_for(
                session.initialize(),
                timeout=_remaining_timeout(deadline, STATUS_TIMEOUT).total_seconds(),
            )
            yield session


def _failure(exc, phase):
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    error = getattr(exc, "error", None)
    code = getattr(error, "code", None)
    message = getattr(error, "message", "")
    limit = ("mcp_request" if code == 408 and isinstance(message, str) and
             message.startswith("Timed out while waiting for response")
             else "unconfirmed")
    print(json.dumps({"phase": phase, "error_type": type(exc).__name__,
                      "mcp_code": code if type(code) is int else None,
                      "timeout_source": limit}), file=sys.stderr, flush=True)
    return exc


async def _refresh(deadline):
    phase = "connect_or_status"
    try:
        async with _connect(deadline) as session:
            before = await _call(
                session, "grabowski_recovery_status",
                timeout=_remaining_timeout(deadline, STATUS_TIMEOUT)
            )
            now = int(time.time())
            finished, binding = _completion(before, now)
            decision = decide(
                before, now=now,
                latest_backup_finished_unix=finished,
            )
            if decision == "skip":
                print(json.dumps({
                    "status": "current", "source": "canonical-restic-recovery",
                    "snapshot_id": before.get("server_recovery", {}).get("snapshot_id"),
                }, sort_keys=True), flush=True)
                return
            invocation = _operator()
            phase = "probe"
            proof, concurrent = await _watch(session, deadline, invocation)
            phase = "readback"
            if concurrent is not None:
                print(json.dumps({
                    "status": "current", "source": "concurrent-verified-recovery",
                    "snapshot_id": concurrent["server_recovery"]["snapshot_id"],
                }, sort_keys=True), flush=True)
                return
            require_published_proof(proof)
            after = await _call(
                session, "grabowski_recovery_status",
                timeout=_remaining_timeout(deadline, STATUS_TIMEOUT)
            )
            canonical = after.get("server_recovery")
            source = after.get("server_recovery_source_publication")
            if not (
                after.get("ready_for_privileged_actions") is True
                and isinstance(canonical, dict)
                and canonical.get("valid") is True
                and canonical.get("snapshot_id") == proof["snapshot_id"]
                and isinstance(source, dict)
                and source.get("current") is True
                and isinstance(after.get("checks"), dict)
                and all(v is True for v in after["checks"].values())
            ):
                raise RuntimeError("root/source/canonical recovery readback mismatch")
            print(json.dumps({
                "status": "verified_and_published",
                "snapshot_id": proof["snapshot_id"],
                "checks": len(after["checks"]),
            }, sort_keys=True), flush=True)
    except Exception as exc:
        cause = _failure(exc, phase)
        if phase == "connect_or_status" or isinstance(cause, (RuntimeError, ValueError, PermissionError)):
            raise
        # The original call may have taken effect. Never send it again.
        # Allow PID 1 to finish the handoff before opening a fresh session.
        await asyncio.sleep(5)
        try:
            await _resume(deadline, finished, binding)
        except Exception as resume_error:
            _failure(resume_error, "resume")
            raise


async def refresh() -> None:
    deadline = time.monotonic() + REFRESH_BUDGET_SECONDS
    budget = asyncio.timeout(REFRESH_BUDGET_SECONDS)
    try:
        async with budget:
            await _refresh(deadline)
    finally:
        if budget.expired():
            print("recovery-refresh timeout_source=total_budget", file=sys.stderr, flush=True)


def main() -> int:
    if len(sys.argv) != 1:
        raise RuntimeError("fixed scheduled NixOS recovery client accepts no arguments")
    asyncio.run(refresh())
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        # MCP/AnyIO context managers wrap application errors in nested
        # ExceptionGroups. Show the root cause in systemd's journal.
        while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
            exc = exc.exceptions[0]
        print("recovery-refresh-failed: " + type(exc).__name__,
              file=sys.stderr, flush=True)
        sys.exit(1)
