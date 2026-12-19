#!/usr/bin/env python3
"""Record tunnel continuity across a natural Grabowski ingress (re)start.

Started by systemd whenever grabowski-transport-ingress.service starts
(boot, NixOS activation, release refresh, Restart=on-failure). It only
observes: it never starts, stops, restarts or signals either unit and sends
no credential to the ingress. One JSON record per ingress invocation is
appended to the state directory and mirrored to the journal.

A record is production acceptance for grabowski#1624 only if the tunnel
became active before this ingress invocation (at boot the order is the
reverse), kept its invocation and main PID through the observation window,
the ingress answered on loopback, and the tunnel dispatched at least one MCP
command after the restart. A previous record of the same boot must not show
the same ingress invocation or another tunnel identity. Everything else is recorded, but labelled
non-qualifying with explicit reasons.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from typing import Any, Callable

INGRESS = "grabowski-transport-ingress.service"
TUNNEL = "tunnel-client-grabowski.service"
PROPERTIES = (
    "MainPID",
    "InvocationID",
    "ActiveState",
    "SubState",
    "Result",
    "NRestarts",
    "ActiveEnterTimestamp",
    "ActiveEnterTimestampMonotonic",
)
FORWARDED = "dispatcher forwarded command to MCP server"
UPSTREAM_ERROR = "dispatcher received MCP upstream error"
DEFAULT_STATE = Path.home() / ".local/state/grabowski/ingress-continuity"


def unit_properties(unit: str) -> dict[str, str]:
    completed = subprocess.run(
        ["systemctl", "--user", "show", unit, "--no-pager", *(f"--property={name}" for name in PROPERTIES)],
        text=True,
        capture_output=True,
        check=False,
        timeout=10,
    )
    values: dict[str, str] = {}
    for line in completed.stdout.splitlines():
        key, _, value = line.partition("=")
        values[key] = value
    return values


def unit_identity(values: dict[str, str]) -> dict[str, Any]:
    def number(key: str) -> int | None:
        try:
            return int(values.get(key, ""))
        except ValueError:
            return None

    return {
        "main_pid": number("MainPID"),
        "invocation_id": values.get("InvocationID") or None,
        "active_state": values.get("ActiveState") or None,
        "sub_state": values.get("SubState") or None,
        "result": values.get("Result") or None,
        "n_restarts": number("NRestarts"),
        "active_enter": values.get("ActiveEnterTimestamp") or None,
        "active_enter_monotonic_us": number("ActiveEnterTimestampMonotonic"),
    }


def boot_id() -> str | None:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except OSError:
        return None


def loopback_http_status(port: int, timeout: float = 2.0) -> int | None:
    """Send one anonymous GET; any HTTP status line proves the listener serves."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
            line = sock.recv(64).split(b"\r\n", 1)[0].decode("ascii", "replace")
    except OSError:
        return None
    parts = line.split()
    if len(parts) >= 2 and parts[0].startswith("HTTP/") and parts[1].isdigit():
        return int(parts[1])
    return None


def wait_reachable(
    port: int, *, deadline_seconds: float, probe: Callable[[int], int | None], sleep: Callable[[float], None], clock: Callable[[], float]
) -> dict[str, Any]:
    start = clock()
    attempts = 0
    while True:
        attempts += 1
        status = probe(port)
        if status is not None:
            return {"reachable": True, "http_status": status, "attempts": attempts, "seconds": round(clock() - start, 3)}
        if clock() - start >= deadline_seconds:
            return {"reachable": False, "http_status": None, "attempts": attempts, "seconds": round(clock() - start, 3)}
        sleep(1.0)


def tunnel_messages(since_realtime_us: int) -> list[str]:
    completed = subprocess.run(
        [
            "journalctl", "--user", "-u", TUNNEL, "--no-pager", "-o", "cat",
            f"--since=@{since_realtime_us / 1_000_000:.6f}",
        ],
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    messages = []
    for line in completed.stdout.splitlines():
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and isinstance(value.get("msg"), str):
            messages.append(value["msg"])
    return messages


def wait_dispatch(
    *,
    deadline_seconds: float,
    read: Callable[[], list[str]],
    sleep: Callable[[float], None],
    clock: Callable[[], float],
    poll_seconds: float = 15.0,
    interrupted: Callable[[], bool] = lambda: False,
) -> dict[str, Any]:
    start = clock()
    while True:
        messages = read()
        forwarded = sum(1 for message in messages if message == FORWARDED)
        errors = sum(1 for message in messages if message.startswith(UPSTREAM_ERROR))
        # Check identity on every poll, also when a dispatch is present: a
        # dispatch from a replacement invocation must not be credited here.
        restarted = interrupted()
        if forwarded or restarted or clock() - start >= deadline_seconds:
            return {
                "forwarded_commands": forwarded,
                "upstream_errors": errors,
                "first_dispatch_within_seconds": round(clock() - start, 3) if forwarded else None,
                "interrupted_by_ingress_restart": restarted,
            }
        sleep(poll_seconds)


def assess(
    *,
    previous: dict[str, Any] | None,
    boot: str | None,
    ingress: dict[str, Any],
    tunnel_before: dict[str, Any],
    tunnel_after: dict[str, Any],
    reachability: dict[str, Any],
    dispatch: dict[str, Any],
) -> dict[str, Any]:
    # The monotonic order is the primary proof: at boot the ingress starts
    # before the tunnel, so a tunnel older than this ingress invocation that
    # keeps its identity through the window survived an ingress restart.
    # A previous record of the same boot is only a cross-check.
    reasons: list[str] = []
    same_boot = previous is not None and previous.get("boot_id") == boot and boot is not None
    if same_boot and previous.get("ingress", {}).get("invocation_id") == ingress.get("invocation_id"):
        reasons.append("ingress_not_restarted")
    tunnel_keys = ("invocation_id", "main_pid")
    if tunnel_before.get("active_state") != "active" or not tunnel_before.get("main_pid"):
        reasons.append("tunnel_not_active")
    if any(tunnel_before.get(key) != tunnel_after.get(key) for key in tunnel_keys):
        reasons.append("tunnel_changed_during_observation")
    if same_boot and any(
        previous.get("tunnel_after", {}).get(key) != tunnel_before.get(key) for key in tunnel_keys
    ):
        reasons.append("tunnel_restarted_with_ingress")
    enter_tunnel = tunnel_before.get("active_enter_monotonic_us")
    enter_ingress = ingress.get("active_enter_monotonic_us")
    if not (isinstance(enter_tunnel, int) and isinstance(enter_ingress, int) and enter_tunnel < enter_ingress):
        reasons.append("tunnel_not_older_than_ingress")
    if not reachability.get("reachable"):
        reasons.append("ingress_unreachable")
    if dispatch.get("interrupted_by_ingress_restart"):
        reasons.append("ingress_restarted_during_observation")
    elif not dispatch.get("forwarded_commands"):
        reasons.append("no_dispatch_observed")
    return {
        "qualifying_natural_restart": not reasons,
        "reasons": reasons,
        "does_not_establish": [
            "cause_of_the_ingress_restart",
            "tunnel_behaviour_for_other_restart_paths",
            "remote_client_view_beyond_dispatch",
        ],
    }


def capture(
    *,
    state_dir: Path,
    port: int,
    reach_deadline: float = 30.0,
    dispatch_deadline: float = 900.0,
    properties: Callable[[str], dict[str, str]] = unit_properties,
    probe: Callable[[int], int | None] = loopback_http_status,
    messages: Callable[[int], list[str]] = tunnel_messages,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    boot: Callable[[], str | None] = boot_id,
    now: Callable[[], float] = time.time,
) -> dict[str, Any]:
    latest_path = state_dir / "latest.json"
    try:
        previous = json.loads(latest_path.read_text(encoding="utf-8"))
        if not isinstance(previous, dict):
            previous = None
    except (OSError, json.JSONDecodeError):
        previous = None
    ingress = unit_identity(properties(INGRESS))
    tunnel_before = unit_identity(properties(TUNNEL))
    reachability = wait_reachable(port, deadline_seconds=reach_deadline, probe=probe, sleep=sleep, clock=clock)
    # Count only tunnel messages after this ingress invocation became active.
    enter_mono = ingress.get("active_enter_monotonic_us") or 0
    since_realtime_us = int(now() * 1_000_000 - (clock() * 1_000_000 - enter_mono)) if enter_mono else int(now() * 1_000_000)
    invocation = ingress.get("invocation_id")

    def ingress_replaced() -> bool:
        return (properties(INGRESS).get("InvocationID") or invocation) != invocation

    # A newer ingress invocation ends this record early and disqualifies it;
    # run() then records the new invocation, so no restart is swallowed.
    dispatch = wait_dispatch(
        deadline_seconds=dispatch_deadline,
        read=lambda: messages(since_realtime_us),
        sleep=sleep,
        clock=clock,
        interrupted=ingress_replaced,
    )
    tunnel_after = unit_identity(properties(TUNNEL))
    if not dispatch["interrupted_by_ingress_restart"] and ingress_replaced():
        dispatch["interrupted_by_ingress_restart"] = True
    current_boot = boot()
    record: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_ingress_continuity_record",
        "issue": "heimgewebe/grabowski#1624",
        "recorded_at_unix": int(now()),
        "boot_id": current_boot,
        "ingress": ingress,
        "tunnel_before": tunnel_before,
        "tunnel_after": tunnel_after,
        "reachability": reachability,
        "dispatch": dispatch,
        "previous_ingress_invocation_id": (previous or {}).get("ingress", {}).get("invocation_id"),
        "mutations_performed": [],
    }
    record["assessment"] = assess(
        previous=previous,
        boot=current_boot,
        ingress=ingress,
        tunnel_before=tunnel_before,
        tunnel_after=tunnel_after,
        reachability=reachability,
        dispatch=dispatch,
    )
    record["record_sha256"] = hashlib.sha256(
        json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    line = json.dumps(record, sort_keys=True)
    with (state_dir / "records.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    temporary = state_dir / f".latest.{os.getpid()}.tmp"
    temporary.write_text(line + "\n", encoding="utf-8")
    os.replace(temporary, latest_path)
    return record


def run(*, max_records: int = 6, properties: Callable[[str], dict[str, str]] = unit_properties, **kwargs: Any) -> list[dict[str, Any]]:
    """Record the current ingress invocation and every newer one seen meanwhile.

    systemd only starts this unit when the ingress starts; a restart while
    the observer is still running does not start a second instance. Looping
    until the observed invocation is stable closes that gap.
    """
    records: list[dict[str, Any]] = []
    for _ in range(max_records):
        record = capture(properties=properties, **kwargs)
        records.append(record)
        current = properties(INGRESS).get("InvocationID") or None
        if current is None or current == record["ingress"]["invocation_id"]:
            break
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--port", type=int, default=18180)
    parser.add_argument("--reach-deadline", type=float, default=30.0)
    parser.add_argument("--dispatch-deadline", type=float, default=900.0)
    args = parser.parse_args()
    for record in run(
        state_dir=args.state_dir,
        port=args.port,
        reach_deadline=args.reach_deadline,
        dispatch_deadline=args.dispatch_deadline,
    ):
        print(
            json.dumps(
                {
                    "ingress_invocation_id": record["ingress"]["invocation_id"],
                    "assessment": record["assessment"],
                    "record_sha256": record["record_sha256"],
                },
                sort_keys=True,
            )
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
